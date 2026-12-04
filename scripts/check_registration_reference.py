"""Focused tests of the MIT form adapter; all browser traffic is intercepted."""
import asyncio
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from playwright.async_api import async_playwright
from registration_forms import submit_form, code_fields, fill_profile_fields
from registration_browser import submit_observed
from registration_mail import RegistrationError


class FormAdapterChecks(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.engine = await async_playwright().start()
        self.browser = await self.engine.chromium.launch(channel="chrome", headless=True)
        self.context = await self.browser.new_context(service_workers="block")
        await self.context.route("**/*", lambda route: route.abort())
        self.page = await self.context.new_page()

    async def asyncTearDown(self):
        await self.browser.close()
        await self.engine.stop()

    async def test_form_ownership_excludes_other_and_social_submitters(self):
        await self.page.set_content('''<form><button>Unrelated</button></form>
        <form id="email"><input name="email"><button name="provider" value="google">Google</button></form>
        <button type="submit" form="email" id="correct">Continue</button>
        <script>window.clicks=[];document.addEventListener('submit',e=>{e.preventDefault();clicks.push(e.submitter.id||e.submitter.textContent)});</script>''')
        await submit_form(self.page, self.page.locator('input[name="email"]'))
        self.assertEqual(await self.page.evaluate('clicks'), ['correct'])

    async def test_ambiguous_form_does_not_choose_arbitrarily(self):
        await self.page.set_content('<form><input><button>A</button><button>B</button></form>')
        with self.assertRaises(RegistrationError):
            await submit_form(self.page, self.page.locator('input'))

    async def test_profile_variants_require_a_name_before_submit(self):
        for name in ('name', 'fullName', 'full_name'):
            with self.subTest(name=name):
                await self.page.set_content(f'<form><input name="{name}"><input type="date" name="birthdate"><button>Continue</button></form>')
                anchor = await fill_profile_fields(self.page, {'name':'SyntheticMember','birthdate':'1990-01-01'})
                self.assertEqual(await anchor.input_value(),'SyntheticMember')
                self.assertEqual(await self.page.locator('input[type="date"]').input_value(),'1990-01-01')
        await self.page.set_content('<form><input type="date"><button>Continue</button></form>')
        with self.assertRaises(RegistrationError) as caught:
            await fill_profile_fields(self.page, {'name':'SyntheticMember','birthdate':'1990-01-01'})
        self.assertEqual((caught.exception.status,caught.exception.stage),('needs_info','profile'))

    async def test_split_code_automatic_submit_is_observed_once(self):
        counts=[]
        async def route_handler(route):
            if route.request.method == 'POST':
                counts.append(route.request.post_data_json)
                return await route.fulfill(json={'ok':True})
            html='<form>'+''.join('<input inputmode="numeric" maxlength="1">' for _ in range(6))+'</form>'+'''
            <script>document.querySelectorAll('input')[5].addEventListener('input',async ()=>{
              const code=[...document.querySelectorAll('input')].map(el=>el.value).join('');
              await fetch('/api/accounts/email-otp/validate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});
              document.querySelector('form').remove();
            });</script>'''
            await route.fulfill(content_type='text/html',body=html)
        await self.context.route('https://auth.openai.com/**', route_handler)
        await self.page.goto('https://auth.openai.com/email-verification')
        fields=await code_fields(self.page)
        self.assertEqual(len(fields.fields),6)
        await submit_observed(self.page,fields.anchor,'/api/accounts/email-otp/validate',stage='mailbox',
                              expected={'code':'246810'},prepare=lambda:fields.fill('246810'))
        self.assertEqual(counts,[{'code':'246810'}])

    async def test_rejected_code_is_not_reported_as_success(self):
        async def route_handler(route):
            if route.request.method=='POST':
                return await route.fulfill(status=400,json={'error':{'code':'invalid_code'}})
            await route.fulfill(content_type='text/html',body='''<form><input name="code"><button>Continue</button></form>
            <script>document.querySelector('form').onsubmit=async e=>{e.preventDefault();await fetch('/api/accounts/email-otp/validate',{
            method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:document.querySelector('input').value})})};</script>''')
        await self.context.route('https://auth.openai.com/**',route_handler)
        await self.page.goto('https://auth.openai.com/email-verification')
        fields=await code_fields(self.page)
        with self.assertRaises(RegistrationError) as caught:
            await submit_observed(self.page,fields.anchor,'/api/accounts/email-otp/validate',stage='mailbox',
                                  expected={'code':'246810'},prepare=lambda:fields.fill('246810'))
        self.assertIn('验证码错误或已过期',caught.exception.message)


if __name__ == '__main__':
    unittest.main(verbosity=2)
