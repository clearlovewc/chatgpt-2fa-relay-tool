"""Exercise the existing-account path in Chrome with all traffic intercepted."""
import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from copy import deepcopy
from itertools import count
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pyotp
from playwright.async_api import Error as BrowserError, TimeoutError as BrowserTimeout, async_playwright
import account_setup_browser as module
from registration_mail import RegistrationError
from scripts.check_registration_browser import form, Mailbox, SECRET


async def scenario(engine, *, mode='success', checkpoint=None):
    task = {'email':'member@example.test', 'password':'Saved-Synthetic-Password-24',
            'inbox_url':'https://mail.example.test/private', 'mode':'account_setup',
            'checkpoint':deepcopy(checkpoint or {})}
    counts=Counter(); sessions={}; stages=[]; launches=[]
    enabled=bool(task['checkpoint'].get('mfa_activated')) or mode in ('existing_mfa','uncertain_mfa')
    saved_password=task['password'] if task['checkpoint'].get('password_update_submitted') or task['checkpoint'].get('password_registered') or enabled else 'PreviouslyUnknownPassword'
    if mode=='stale_password':
        saved_password='ChangedOutsideThisTool'
    enrolled=False

    async def intercept(route):
        nonlocal enabled, saved_password, enrolled
        request=route.request;p=urlsplit(request.url)
        assert p.hostname in {'chatgpt.com','auth.openai.com'}, 'Unexpected network destination'
        counts[(request.method,p.path)]+=1
        ctx=sessions.setdefault(request.frame.page.context,{'email':None,'logged_in':False})
        if p.path=='/api/auth/csrf':
            ctx['csrf']='synthetic-csrf'
            return await route.fulfill(json={'csrfToken':ctx['csrf']})
        if p.path=='/api/auth/signin/openai':
            assert parse_qs(request.post_data)['csrfToken']==[ctx['csrf']]
            assert parse_qs(p.query)['login_hint']==[task['email']]
            ctx['initialized']=True
            return await route.fulfill(json={'url':'https://auth.openai.com/log-in'})
        if p.path=='/auth/login':
            return await route.fulfill(content_type='text/html',body='<a href="https://auth.openai.com/log-in">Log in</a>')
        if p.path=='/log-in':
            assert ctx.get('initialized'), 'Login must reuse the existing NextAuth initialization'
            target='/create-account/password' if mode=='unregistered' else '/log-in/password'
            return await route.fulfill(content_type='text/html',body=form('<input type="email" name="email">','/api/accounts/authorize/continue',target))
        if p.path=='/api/accounts/authorize/continue':
            ctx['email']=request.post_data_json['email']
            return await route.fulfill(json={'ok':True})
        if p.path=='/create-account/password':
            return await route.fulfill(content_type='text/html',body=form('<input type="password" name="password">','/api/accounts/user/register','/'))
        if p.path=='/log-in/password':
            target='/mfa-challenge' if enabled else 'https://chatgpt.com/'
            html=form('<input type="password" name="password" autocomplete="current-password">','/api/accounts/password/verify',target)
            html+='<a href="/email-verification">Use a one-time code</a>'
            return await route.fulfill(content_type='text/html',body=html)
        if p.path=='/email-verification':
            return await route.fulfill(content_type='text/html',body=form('<input name="code" autocomplete="one-time-code">','/api/accounts/email-otp/validate','https://chatgpt.com/'))
        if p.path=='/api/accounts/email-otp/validate':
            assert request.post_data_json['code']=='246810'
            ctx['logged_in']=True
            return await route.fulfill(json={'ok':True})
        if p.path=='/api/accounts/password/verify':
            if mode=='stale_password':
                return await route.fulfill(status=401,json={'error':{'code':'invalid_password'}})
            assert request.post_data_json['password']==saved_password, 'Unknown generated password submitted before it was set'
            ctx['password_verified']=True
            ctx['logged_in']=not enabled
            return await route.fulfill(json={'ok':True})
        if p.path=='/mfa-challenge':
            return await route.fulfill(content_type='text/html',body=form('<input name="code" autocomplete="one-time-code">','/api/accounts/mfa/verify','https://chatgpt.com/'))
        if p.path=='/api/accounts/mfa/verify':
            assert pyotp.TOTP(SECRET).verify(request.post_data_json['code'])
            ctx['logged_in']=True
            return await route.fulfill(json={'ok':True})
        if p.path=='/':
            return await route.fulfill(content_type='text/html',body='<h1>ChatGPT</h1><textarea id="prompt-textarea"></textarea><div><span>Password</span><button onclick="location.href=\'https://auth.openai.com/manage-password\'">Update</button></div>')
        if p.path=='/api/auth/session':
            email='different@example.test' if mode=='wrong_account' else ctx['email']
            return await route.fulfill(json={'accessToken':'synthetic-session','user':{'email':email}} if ctx['logged_in'] else {})
        if p.path=='/manage-password':
            return await route.fulfill(content_type='text/html',body=form('<input type="password" name="new_password" autocomplete="new-password"><input type="password" name="confirm_password" autocomplete="new-password">','/api/accounts/password/change','https://chatgpt.com/',label='Save'))
        if p.path=='/api/accounts/password/change':
            assert task['checkpoint'].get('password_update_submitted'), 'Password intent must be durable before submit'
            assert request.post_data_json['new_password']==request.post_data_json['confirm_password']==task['password']
            saved_password=task['password']
            return await route.fulfill(json={'ok':True})
        if p.path=='/backend-api/accounts/mfa_info':
            return await route.fulfill(json={'mfa_enabled_v2':enabled})
        if p.path=='/backend-api/accounts/mfa/enroll':
            assert task['checkpoint'].get('password_registered'), 'Password must be verified before enrolling MFA'
            if not ctx.get('password_verified'):
                return await route.fulfill(status=409,json={'error':'current_password_login_missing'})
            assert not enabled
            enrolled=True
            return await route.fulfill(json={'secret':SECRET,'factor':{'id':'synthetic-factor'},'session_id':'synthetic-enrollment'})
        if p.path=='/backend-api/accounts/mfa/user/activate_enrollment':
            assert enrolled and task['checkpoint']['enrollment']['secret']==SECRET
            assert pyotp.TOTP(SECRET).verify(request.post_data_json['code'])
            enabled=True
            return await route.fulfill(json={'ok':True})
        await route.abort()

    async def launch(**kwargs):
        assert kwargs['channel']=='chrome' and kwargs['locale']=='en-US'
        assert kwargs['proxy']=={'server':'http://127.0.0.1:65530','username':'fixture-user','password':'fixture-pass'}
        assert kwargs['user_data_dir'] not in [value['user_data_dir'] for value in launches]
        launches.append(kwargs)
        context=await engine.chromium.launch_persistent_context(
            user_data_dir=kwargs['user_data_dir'],channel='chrome',headless=True,
            viewport=kwargs['viewport'],locale=kwargs['locale'],service_workers='block')
        await context.route('**/*',intercept)
        return context
    class Engine:
        async def __aenter__(self):return SimpleNamespace(chromium=SimpleNamespace(launch_persistent_context=launch))
        async def __aexit__(self,*args):pass
    def checkpoint_save(values):task['checkpoint'].update(deepcopy(values))
    with patch.object(module,'async_playwright',return_value=Engine()),patch.object(module,'MailboxReader',side_effect=lambda _:Mailbox()),patch.object(module,'configured_proxy',return_value='http://fixture-user:fixture-pass@127.0.0.1:65530'):
        try:
            result=await module.run_account_setup(task,lambda stage,message:stages.append(stage),checkpoint_save,lambda:False)
        except RegistrationError as exc:
            if mode not in ('existing_mfa','wrong_account','unregistered','stale_password'):
                raise
            expected={'existing_mfa':'existing_mfa','wrong_account':'session','unregistered':'account_not_registered','stale_password':'password'}[mode]
            assert exc.stage==expected,(exc.stage,expected)
            assert counts[('POST','/api/accounts/password/change')]==0
            assert counts[('POST','/backend-api/accounts/mfa/enroll')]==0
            assert counts[('POST','/backend-api/accounts/mfa/user/activate_enrollment')]==0
            result=None
    assert counts[('POST','/api/accounts/user/register')]==0
    assert counts[('POST','/api/accounts/create_account')]==0
    assert counts[('GET','/auth/login')]==0
    assert counts[('POST','/api/auth/signin/openai')]==len(sessions)
    assert all(not Path(value['user_data_dir']).exists() for value in launches)
    if mode=='success':
        assert result['password_verified'] and result['totp_verified'] and result['secret']==SECRET
        assert counts[('POST','/api/accounts/email-otp/validate')]==1
        assert counts[('POST','/api/accounts/password/change')]==1
        assert counts[('POST','/backend-api/accounts/mfa/enroll')]==1
        assert len(sessions)==3
    if mode=='resume':
        assert result['password_verified'] and result['totp_verified']
        assert counts[('POST','/api/accounts/password/change')]==0
        assert counts[('POST','/api/accounts/email-otp/validate')]==0
        assert counts[('POST','/backend-api/accounts/mfa/enroll')]==0
    if mode in ('uncertain_password','known_password','uncertain_mfa'):
        assert result['password_verified'] and result['totp_verified']
        assert counts[('POST','/api/accounts/password/change')]==0
        assert counts[('POST','/api/accounts/email-otp/validate')]==0
    if mode=='uncertain_mfa':
        assert counts[('POST','/backend-api/accounts/mfa/enroll')]==0
        assert counts[('POST','/backend-api/accounts/mfa/user/activate_enrollment')]==0
        assert len(sessions)==1
        assert task['checkpoint']['mfa_activated'] is True
    print('PASS:',mode,'(intercepted browser; no real accounts)',flush=True)
    return task


async def check_settings_navigation(engine):
    browser = await engine.chromium.launch(channel="chrome", headless=True, args=["--disable-background-networking"])
    try:
        context = await browser.new_context(service_workers="block")
        documents = []

        async def intercept(route):
            request = route.request
            if urlsplit(request.url).hostname not in {"chatgpt.com", "auth.openai.com"}:
                await route.abort()
                return
            if request.is_navigation_request():
                documents.append(request.url)
            await route.fulfill(content_type="text/html", body="<h1>Settings navigation fixture</h1>")

        await context.route("**/*", intercept)
        page = await context.new_page()
        landing = "https://chatgpt.com/?fixture=landing"
        await page.goto(landing)
        for section in ("Account", "Security"):
            await module.open_settings(page, section)
            await page.wait_for_url(f"{landing}#settings/{section}", timeout=5000)
        assert documents == [landing], "Settings navigation reloaded the login callback page"

        await page.goto("https://auth.openai.com/other")
        try:
            await module.open_settings(page, "Account")
        except RegistrationError:
            assert page.url == "https://auth.openai.com/other"
        else:
            raise AssertionError("Settings opened outside the expected ChatGPT origin")
    finally:
        await browser.close()
    print("PASS: settings use the existing document and preserve the landing query", flush=True)


async def check_settings_wait(mode):
    page = Mock(url="https://chatgpt.com/")
    page.context.pages = [page]
    page.is_closed.return_value = False
    stages, saved = [], {}
    trace = module.RegistrationTrace(saved.update)
    closed_error = BrowserError("Target page, context or browser has been closed")
    navigation_error = BrowserError("Execution context was destroyed, most likely because of a navigation")
    field = SimpleNamespace(fill=AsyncMock())
    reads = 0
    form_visible = False

    async def read_body(**_kwargs):
        nonlocal reads, form_visible
        reads += 1
        if reads == 1:
            return "Just a moment"
        if mode == "closed":
            page.is_closed.return_value = True
            raise closed_error
        if mode == "timeout":
            page.url = f"https://chatgpt.com/?fixture=transition-{reads}"
            raise navigation_error
        if reads == 2:
            page.url = "https://auth.openai.com/manage-password"
            raise navigation_error
        if reads == 3:
            raise BrowserTimeout("Fixture body is temporarily unavailable")
        if reads == 4:
            return ""
        form_visible = True
        return "Set a password"

    locators = {"body": SimpleNamespace(inner_text=read_body), "iframe": SimpleNamespace(count=AsyncMock(return_value=0))}
    page.locator.side_effect = locators.__getitem__

    @asynccontextmanager
    async def expect_response(_match, *, timeout):
        result = asyncio.get_running_loop().create_future()
        result.set_result(SimpleNamespace(status=200, headers={}, json=AsyncMock(return_value={})))
        yield SimpleNamespace(value=result)

    page.expect_response = expect_response
    fake_asyncio = SimpleNamespace(sleep=AsyncMock(), wait_for=asyncio.wait_for)
    fake_time = SimpleNamespace(monotonic=count().__next__)

    with (
        patch.object(module, "asyncio", fake_asyncio),
        patch.object(module, "time", fake_time),
        patch.object(module, "open_settings", new_callable=AsyncMock) as open_settings,
        patch.object(module, "password_fields", AsyncMock(side_effect=lambda _: [(field, "new-password")] if form_visible else [])),
        patch.object(module, "code_fields", AsyncMock(return_value=None)),
        patch.object(module, "password_control", AsyncMock(return_value=None)),
        patch.object(module, "submit_form", new_callable=AsyncMock) as submit,
    ):
        try:
            await module.set_password(
                page, {"password": "Fixture-Password-24"}, Mailbox(),
                lambda stage, _message: stages.append(stage), saved.update,
                lambda: mode == "stopped" and "website_verification" in stages, trace,
            )
        except RegistrationError as exc:
            assert mode in {"stopped", "timeout"}, exc
            expected = ("needs_verification", "website_verification") if mode == "timeout" else ("interrupted", "password_settings")
            assert (exc.status, exc.stage) == expected
        except BrowserError as exc:
            assert mode == "closed" and exc is closed_error
        else:
            assert mode == "completed"
            assert reads >= 5 and saved["password_update_accepted"]
            assert not trace.data["website_verification_pending"]

        open_settings.assert_awaited_once_with(page, "Account")
        assert stages.count("website_verification") == 1
        if mode == "completed":
            submit.assert_awaited_once_with(page, field)
            field.fill.assert_awaited_once_with("Fixture-Password-24")
        else:
            submit.assert_not_awaited()
            field.fill.assert_not_awaited()
    print(f"PASS: settings verification {mode}", flush=True)


async def main():
    async with async_playwright() as engine:
        if '--settings-only' in sys.argv:
            await check_settings_navigation(engine)
            for mode in ('completed', 'timeout', 'stopped', 'closed'):
                await check_settings_wait(mode)
            return
        if '--recovery-only' in sys.argv:
            await scenario(engine,mode='known_password',checkpoint={'password_registered':True})
            await scenario(engine,mode='stale_password',checkpoint={'password_registered':True})
            await scenario(engine,mode='uncertain_mfa',checkpoint={'password_registered':True,'enrollment':{'secret':SECRET,'factor_id':'synthetic-factor','session_id':'synthetic-enrollment'}})
            return
        completed=await scenario(engine)
        await scenario(engine,mode='resume',checkpoint=completed['checkpoint'])
        await scenario(engine,mode='uncertain_password',checkpoint={'password_update_submitted':True})
        for mode in ('existing_mfa','wrong_account','unregistered'):
            await scenario(engine,mode=mode)


if __name__=='__main__':
    asyncio.run(main())
