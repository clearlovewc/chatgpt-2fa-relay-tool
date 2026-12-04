"""Real local UI and API with a synthetic registration runner and no external traffic."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
import threading
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from playwright.sync_api import expect, sync_playwright
from registration_mail import RegistrationError
from relay_desk import RelayDesk
from relay_sites import RelaySiteStore
from web_tool import create_app

ORIGIN='http://127.0.0.1:5033'
SECRET='JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'


def check():
    release=threading.Event()
    calls=[]
    async def runner(task, progress, checkpoint, stopped):
        calls.append(task['email'])
        progress('mailbox','正在等待本次新邮件验证码，旧验证码不会提交。')
        await asyncio.to_thread(release.wait,20)
        if task['email'].startswith('fail'):
            raise RegistrationError('模拟验证码错误。',stage='mailbox')
        return {'email':task['email'],'secret':SECRET,'password_verified':True,'totp_verified':True}
    with tempfile.TemporaryDirectory() as temporary:
        root=Path(temporary)
        desk=RelayDesk(site_store=RelaySiteStore(root/'sites.dpapi'))
        app=create_app(history_path=root/'history.dpapi',result_path=root/'result.txt',checkpoint_dir=root/'checkpoints',
            relay_desk=desk,registration_path=root/'registrations.dpapi',registration_runner=runner)
        with TestClient(app,base_url=ORIGIN) as client, sync_playwright() as engine:
            browser=engine.chromium.launch(channel='chrome',headless=True)
            page=browser.new_page(viewport={'width':1280,'height':900})
            page.set_default_timeout(10000)
            errors=[]
            outdated=True
            page.on('pageerror',lambda error:errors.append(str(error)))
            def intercept(route):
                request=route.request;url=urlsplit(request.url)
                if f'{url.scheme}://{url.netloc}'!=ORIGIN:
                    return route.abort()
                target=url.path+('?' + url.query if url.query else '')
                payload=request.post_data_json if request.method=='POST' else None
                headers={key:value for key,value in request.headers.items() if key in ('x-local-token','origin','sec-fetch-site','sec-fetch-mode')}
                response=client.request(request.method,target,json=payload,headers=headers)
                clean={key:value for key,value in response.headers.items() if key not in ('content-encoding','content-length')}
                if outdated and url.path in ('/api/bootstrap','/api/health'):
                    data=response.json();data['registration_version']=6
                    return route.fulfill(status=response.status_code,body=json.dumps(data),headers=clean)
                route.fulfill(status=response.status_code,body=response.content,headers=clean)
            page.route('**/*',intercept)
            try:
                page.goto(ORIGIN+'/#register')
                expect(page.locator('#registerTitle')).to_have_text('设置密码与 2FA')
                expect(page.locator('#registerNav')).to_have_attribute('aria-current','page')
                page.locator('#registerInput').fill('version@example.test----https://mail.example.test/a')
                expect(page.locator('#registerFeedback')).to_contain_text('后台尚未加载本次账号设置更新')
                expect(page.locator('#registerStart')).to_be_disabled()
                outdated=False
                page.reload()
                field=page.locator('#registerInput')
                field.fill('same@example.test----https://mail.example.test/a\n\nSAME@example.test----https://mail.example.test/b')
                expect(page.locator('#registerInputHint')).to_contain_text('第 3 行')
                expect(page.locator('#registerStart')).to_be_disabled()
                field.fill('fail@example.test----https://mail.example.test/a----b?signature=x%2By\n\nok@example.test----https://mail.example.test/b')
                expect(page.locator('#registerBirthdate')).to_have_count(0)
                expect(page.locator('#registerProfiles')).to_have_count(0)
                expect(page.locator('#registerProfileHint')).to_contain_text('已注册账号')
                expect(page.locator('#registerProfileHint')).to_contain_text('密码自动生成')
                expect(page.locator('#registerStart')).to_be_enabled()
                page.locator('#registerStart').click()
                expect(page.locator('.register-task')).to_have_count(2)
                expect(page.locator('#registerStart')).to_be_disabled()
                outdated=True
                page.evaluate("window.dispatchEvent(new Event('online'))")
                expect(page.locator('#registerFeedback')).to_contain_text('后台尚未加载本次账号设置更新')
                expect(page.get_by_role('button',name='暂停批次',exact=True)).to_be_enabled()
                outdated=False
                page.reload()
                expect(page.locator('.register-task')).to_have_count(2)
                release.set()
                expect(page.locator('.register-task').filter(has_text='ok@example.test')).to_contain_text('已验证',timeout=15000)
                expect(page.locator('.register-task').filter(has_text='fail@example.test')).to_contain_text('模拟验证码错误')
                page.get_by_role('button',name='读取成功结果',exact=True).click()
                expect(page.locator('#registerResultText')).to_have_value(__import__('re').compile(r'^ok@example\.test----.+----'+SECRET+'$'))
                expect(page.locator('#registerResultTitle')).to_have_text('已验证结果')
                page.reload()
                expect(page.locator('.register-task')).to_have_count(2)
                expect(page.locator('#registerResults')).to_be_hidden()
                assert calls==['fail@example.test','ok@example.test']
                stored=app.state.registration._state['batches'][0]['items']
                assert stored[0]['inbox_url']=='https://mail.example.test/a----b?signature=x%2By'
                assert all(item['mode']=='account_setup' and 'profile' not in item for item in stored)
                old = stored[0]
                original_password = old['password']
                legacy_profile = {'name':'Old Member2','birthdate':'1990-01-01'}
                resume = page.locator('.register-task').filter(has_text='fail@example.test').get_by_role('button', name='继续', exact=True)
                expect(resume).to_be_enabled()
                outdated=True
                page.evaluate("window.dispatchEvent(new Event('online'))")
                expect(page.locator('#registerFeedback')).to_contain_text('后台尚未加载本次账号设置更新')
                expect(resume).to_be_disabled()
                posted = resume.evaluate('''button => {
                    const fetch = window.fetch;
                    let posted = false;
                    window.fetch = (path, options) => {
                        if (options?.method === 'POST' && String(path).endsWith('/resume')) {
                            posted = true;
                            return Promise.reject(new Error('Unexpected resume request'));
                        }
                        return fetch(path, options);
                    };
                    try {
                        button.dispatchEvent(new MouseEvent('click', {bubbles: true}));
                        return posted;
                    } finally {
                        window.fetch = fetch;
                    }
                }''')
                assert not posted, 'A stale resume action must not send a POST to v5'
                outdated=False
                page.evaluate("window.dispatchEvent(new Event('online'))")
                expect(resume).to_be_enabled()
                app.state.registration._update(old['id'], mode='registration', profile=legacy_profile)
                resume.click()
                expect(page.locator('.register-task').filter(has_text='fail@example.test')).to_contain_text('模拟验证码错误')
                resumed = app.state.registration._state['batches'][0]['items'][0]
                assert resumed['mode'] == 'account_setup'
                assert resumed['profile'] == legacy_profile
                assert resumed['password'] == original_password
                page.set_viewport_size({'width':390,'height':844})
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 1')
                assert not errors,errors
                preview=Path(__file__).resolve().parents[1]/'.planning/account-setup-20261129/account-setup-preview.png'
                preview.parent.mkdir(parents=True,exist_ok=True)
                page.screenshot(path=str(preview),full_page=True)
                print('PASS: multiline validation, original row numbers, duplicate protection, queue submit and persisted refresh')
                print('PASS: failure continues, verified-only export, history restore, narrow-screen layout, no page errors')
                print('PASS: existing-account entry creates no name or birthday; legacy resume preserves credentials')
                print('PASS: v6 backend blocks new submissions and existing resume actions, including forced clicks; pause remains available')
            finally:
                release.set()
                browser.close()


if __name__=='__main__':
    check()
