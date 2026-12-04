"""Full form sequence in Chrome with every external request intercepted."""
import asyncio
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pyotp
from playwright.async_api import async_playwright
import registration_browser as module
from registration_mail import RegistrationError

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
CALLBACK_CODE = "synthetic-callback-code-never-record"
CALLBACK = "https://chatgpt.com/api/auth/callback/openai?code=" + CALLBACK_CODE


def form(fields, endpoint, target, *, label='Continue', split=False):
    return '<main><h1>Continue</h1><form id="other"><button>Unrelated submit</button></form><form id="step">' + fields + '<button name="provider" value="google" type="submit">Continue with Google</button><button type="submit">'+label+'</button></form></main>' + '''<script>
    document.querySelector('#other').addEventListener('submit',event=>{event.preventDefault();fetch('/unexpected-form',{method:'POST'})});
    document.querySelector('#step').addEventListener('submit',async event=>{
      event.preventDefault();const body=Object.fromEntries(new FormData(event.target));
      if(SPLIT) { body.code=[...event.target.querySelectorAll('input')].map(el=>el.value).join('');for(const key of Object.keys(body))if(key.startsWith('digit'))delete body[key]; }
      if(location.pathname.includes('mfa'))body.type='totp';
      const result=await fetch(ENDPOINT,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      if(result.ok)setTimeout(()=>location.href=TARGET,850);
    });</script>'''.replace('ENDPOINT', json.dumps(endpoint)).replace('TARGET', json.dumps(target)).replace('SPLIT',json.dumps(split))


class Mailbox:
    async def baseline(self):
        return {"digest":"old","codes":[]}
    async def wait_new(self, baseline, stopped):
        return "246810"
    async def close(self):
        pass


async def check():
    requests = Counter()
    contexts = {}
    enrollment_saved = False
    existing = False
    navigation_race_injected = False
    challenge_detected = asyncio.Queue()
    stages = []
    task = {"email":"new@example.test", "password":"Synthetic-Password-Only-24", "inbox_url":"https://mail.example.test/private",
            "profile":{"name":"SyntheticMember","birthdate":"1990-01-01"}, "checkpoint":{}}

    async def intercept(route):
        nonlocal enrollment_saved
        request=route.request
        parsed=urlsplit(request.url)
        assert parsed.hostname in ("chatgpt.com", "auth.openai.com"), "Unexpected network destination"
        path=parsed.path
        requests[(request.method,path)]+=1
        if request.method=='POST' or request.is_navigation_request():
            print('fixture:',request.method,path,flush=True)
        context=request.frame.page.context
        state=contexts.setdefault(context,{"logged_in":False,"email":None})
        if path=="/auth/login":
            return await route.fulfill(content_type="text/html",body='<main><a href="https://auth.openai.com/create-account">Sign up</a><a href="https://auth.openai.com/log-in">Log in</a></main>')
        if path in ("/create-account", "/log-in"):
            target="/create-account/password" if path=="/create-account" and not existing else "/log-in/password"
            return await route.fulfill(content_type="text/html",body=form('<input type="email" name="email">', '/api/accounts/authorize/continue', target))
        if path=="/api/accounts/authorize/continue":
            state["email"]=request.post_data_json["email"]
            return await route.fulfill(json={"ok":True})
        if path in ("/create-account/password", "/log-in/password"):
            creating=path.startswith('/create')
            return await route.fulfill(content_type="text/html",body=form('<input type="password" name="password">',
                '/api/accounts/user/register' if creating else '/api/accounts/password/verify',
                '/email-verification' if creating else '/mfa-challenge',label='Create account' if creating else 'Log in'))
        if path in ("/api/accounts/user/register", "/api/accounts/password/verify"):
            assert request.post_data_json['password']==task['password']
            return await route.fulfill(json={"ok":True})
        if path in ("/email-verification", "/mfa-challenge"):
            mfa=path.startswith('/mfa')
            if not mfa and not state.get('synthetic_challenge_complete'):
                if parsed.query == 'synthetic_complete=1':
                    state['synthetic_challenge_complete'] = True
                else:
                    return await route.fulfill(content_type='text/html; charset=utf-8', body='<h1>正在进行安全验证</h1><button onclick="location.href=\'/email-verification?synthetic_complete=1\'">Simulate user completion</button>')
            fields = ''.join(f'<input name="digit{i}" inputmode="numeric" maxlength="1">' for i in range(6)) if not mfa else '<input name="code" autocomplete="one-time-code">'
            return await route.fulfill(content_type="text/html",body=form(fields,
                '/api/accounts/mfa/verify' if mfa else '/api/accounts/email-otp/validate',
                CALLBACK if mfa else '/about-you',split=not mfa))
        if path=="/api/accounts/email-otp/validate":
            assert request.post_data_json['code']=='246810'
            return await route.fulfill(json={"ok":True})
        if path=="/about-you":
            return await route.fulfill(content_type="text/html",body=form('<input name="fullName"><input type="date" name="birthdate">',
                '/api/accounts/create_account',CALLBACK))
        if path=="/api/accounts/create_account":
            assert request.post_data_json=={'fullName':task['profile']['name'],'birthdate':task['profile']['birthdate']}
            state['logged_in']=True
            return await route.fulfill(json={"ok":True})
        if path=="/api/accounts/mfa/verify":
            assert pyotp.TOTP(SECRET).verify(request.post_data_json['code'])
            state['logged_in']=True
            return await route.fulfill(json={"ok":True})
        if path=="/api/auth/callback/openai":
            if len(contexts) <= 2:
                headers = {'cf-mitigated': 'challenge'} if len(contexts) == 2 else {}
                widget = '<iframe title="Widget containing a Cloudflare security challenge" srcdoc="<p>正在进行安全验证</p>"></iframe>' if len(contexts) == 1 else ''
                return await route.fulfill(content_type='text/html; charset=utf-8', headers=headers,
                    body='<title>请稍候</title><h1>ChatGPT</h1>' + widget + '<button onclick="location.href=\'/\'">Simulate user completion</button>')
            return await route.fulfill(content_type='text/html', body='<script>location.replace("/")</script>')
        if path=="/":
            return await route.fulfill(content_type="text/html",body='<main><h1>ChatGPT</h1><textarea id="prompt-textarea"></textarea><iframe style="display:none" title="Widget containing a Cloudflare security challenge" srcdoc="hidden"></iframe><div style="opacity:0"><iframe title="Widget containing a Cloudflare security challenge" srcdoc="transparent"></iframe></div></main>')
        if path=="/api/auth/session":
            print('fixture session:',state['logged_in'],bool(state['email']),flush=True)
            return await route.fulfill(json={"accessToken":"synthetic-session", "user":{"email":state['email']}} if state['logged_in'] else {})
        if path=="/backend-api/accounts/mfa_info":
            return await route.fulfill(json={"mfa_enabled_v2":False})
        if path=="/backend-api/accounts/mfa/enroll":
            return await route.fulfill(json={"secret":SECRET,"factor":{"id":"synthetic-factor"},"session_id":"synthetic-enrollment"})
        if path=="/backend-api/accounts/mfa/user/activate_enrollment":
            assert enrollment_saved, "Activation occurred before durable checkpoint"
            assert pyotp.TOTP(SECRET).verify(request.post_data_json['code'])
            return await route.fulfill(json={"ok":True})
        await route.abort()

    async with async_playwright() as engine:
        async def launch(**kwargs):
            browser=await engine.chromium.launch(channel='chrome',headless=True)
            async def new_context():
                context=await browser.new_context()
                await context.route('**/*',intercept)
                return context
            return SimpleNamespace(new_context=new_context,close=browser.close)
        class Engine:
            async def __aenter__(self):
                return SimpleNamespace(chromium=SimpleNamespace(launch=launch))
            async def __aexit__(self,*args):
                pass
        def checkpoint(values):
            nonlocal enrollment_saved
            task['checkpoint'].update(deepcopy(values))
            if values.get('enrollment'):
                enrollment_saved=True
        original_session_for = module.session_for
        async def session_with_navigation(page, email):
            nonlocal navigation_race_injected
            if not navigation_race_injected:
                navigation_race_injected = True
                await page.goto('https://auth.openai.com/create-account')
            return await original_session_for(page, email)
        def progress(stage, message):
            stages.append(stage)
            if stage == 'website_verification':
                challenge_detected.put_nowait(stage)
        async def finish_synthetic_challenges():
            for episode, expected_contexts in enumerate((1, 1, 2), 1):
                await asyncio.wait_for(challenge_detected.get(), 15)
                before = dict(requests)
                resume_count = stages.count('resuming')
                await asyncio.sleep(1.2)
                assert dict(requests) == before, 'Runner made requests while waiting for user verification'
                assert len(contexts) == expected_contexts, 'Runner replaced the browser context during verification'
                page = list(contexts)[-1].pages[0]
                original_body = await page.locator('body').inner_html()
                await page.locator('body').evaluate('(body) => body.replaceChildren()')
                await asyncio.sleep(1.4)
                assert stages.count('resuming') == resume_count, 'Blank challenge page was mistaken for completed verification'
                assert dict(requests) == before, 'Runner made requests during a blank challenge transition'
                await page.locator('body').evaluate('(body, html) => { body.innerHTML = html; }', original_body)
                await asyncio.sleep(1.2)
                assert stages.count('website_verification') == episode, 'A single unresolved challenge was counted again'
                # This button exists only on the intercepted synthetic page.
                await page.get_by_role('button', name='Simulate user completion', exact=True).click()
        with patch.object(module,'async_playwright',Engine), patch.object(module,'MailboxReader',lambda url:Mailbox()), patch.object(module, 'session_for', session_with_navigation):
            user_completion = asyncio.create_task(finish_synthetic_challenges())
            registration = asyncio.create_task(module.run_registration(task,progress,checkpoint,lambda:False))
            try:
                result, _ = await asyncio.wait_for(asyncio.gather(registration, user_completion), 90)
            finally:
                user_completion.cancel()
                registration.cancel()
                await asyncio.gather(registration, user_completion, return_exceptions=True)
            assert result=={"email":task['email'],"secret":SECRET,"password_verified":True,"totp_verified":True}
            assert requests[('POST','/api/accounts/user/register')]==1
            assert requests[('POST','/unexpected-form')]==0
            assert task['checkpoint']['form_engine']=='turb_playwright_v1'
            assert requests[('POST','/backend-api/accounts/mfa/enroll')]==1
            assert requests[('POST','/backend-api/accounts/mfa/user/activate_enrollment')]==1
            assert len(contexts)==2, "Verification must use a fresh browser context"
            assert navigation_race_injected, "The original session-probe navigation race was not exercised"
            diagnostic = task['checkpoint']['browser_diagnostic']
            assert diagnostic['challenge_waits'] == 3
            assert diagnostic['challenge_responses'] == 1
            assert diagnostic['requests']['GET /api/auth/callback/openai'] == 2
            assert CALLBACK_CODE not in json.dumps(diagnostic), 'Callback credentials leaked to diagnostics'
            result2=await module.run_registration(task,lambda *args:None,checkpoint,lambda:False)
            assert result2==result
            assert requests[('POST','/backend-api/accounts/mfa/enroll')]==1, "Resume re-enrolled factor"
            existing=True
            task['checkpoint']={}
            try:
                await module.run_registration(task,lambda *args:None,checkpoint,lambda:False)
            except RegistrationError as error:
                assert error.stage=='existing_account'
            else:
                raise AssertionError('Existing account was modified')
            assert requests[('POST','/api/accounts/user/register')]==1
    print('PASS: signup forms -> fresh email code -> profile -> durable 2FA -> fresh password/TOTP login')
    print('PASS: resume performs verification without enrolling again; existing account is not overwritten')
    print('PASS: navigation from ChatGPT to signup during a session probe continues instead of failing')
    print('PASS: synthetic Chinese verification waits without requests or browser replacement, then resumes in the same context')
    print('PASS: blank challenge transition never reports verification complete or repeats the waiting episode')
    print('PASS: iframe-only and header-only callback challenges pause without session probes or duplicate actions')
    print('PASS: hidden widgets do not block normal pages; callback query values never enter diagnostics')
    print('All external browser traffic was intercepted; no real account or mailbox was accessed.')


if __name__=='__main__':
    try:
        asyncio.run(asyncio.wait_for(check(), timeout=120))
    except Exception as error:
        import traceback
        traceback.print_exception(error.__context__ or error)
        raise SystemExit(1)
