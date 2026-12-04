"""Focused checks for navigation races and stable generated signup profiles."""
from datetime import date, datetime, timezone
from itertools import count
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock, Mock, patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from playwright.async_api import Error as BrowserError, TimeoutError as BrowserTimeout
import registration_browser as browser_module
from registration_browser import RegistrationTrace, drive, fill_profile, page_json, session_for
from registration_mail import RegistrationError
from registration_profile import age_on, birthday_bounds, complete_profile, shanghai_today


class Page:
    def __init__(self, url="https://chatgpt.com/auth/login", *, destination=None, error=None, email="member@example.test"):
        self.url, self.destination, self.error, self.email = url, destination, error, email
        self.calls = 0

    def is_closed(self):
        return False

    async def evaluate(self, script, payload):
        self.calls += 1
        assert "location.origin !== 'https://chatgpt.com'" in script
        if self.destination:
            self.url = self.destination
        if self.error:
            raise self.error
        return {"status": 200, "data": {"accessToken": "synthetic", "user": {"email": self.email}}}


class NavigationChecks(unittest.IsolatedAsyncioTestCase):
    async def test_challenge_navigation_failures_still_pause_the_queue(self):
        page = SimpleNamespace(url='https://auth.openai.com/api/accounts/email-otp/send',
            is_closed=lambda: False, goto=AsyncMock())
        text = AsyncMock(side_effect=['正在进行安全验证'] + [BrowserError('Execution context was destroyed')] * 20)
        locator = SimpleNamespace(inner_text=text, all_inner_texts=AsyncMock(return_value=[]))
        page.locator = lambda selector: locator
        ticks = count()
        stages = []
        with patch.object(browser_module, 'time', SimpleNamespace(monotonic=lambda: next(ticks))), \
             patch.object(browser_module, 'asyncio', SimpleNamespace(sleep=AsyncMock())):
            with self.assertRaises(RegistrationError) as captured:
                await drive(page, {'checkpoint': {}}, SimpleNamespace(baseline=AsyncMock(return_value={})),
                    lambda stage, message: stages.append(stage), lambda changes: None, lambda: False,
                    signup=True, timeout=10, verification_timeout=6)
        self.assertEqual((captured.exception.status, captured.exception.stage), ('needs_verification', 'website_verification'))
        self.assertEqual(stages.count('website_verification'), 1)
        self.assertNotIn('resuming', stages)
        page.goto.assert_awaited_once()

    async def test_profile_validation_and_rejection_never_resubmit(self):
        name = SimpleNamespace(fill=AsyncMock())
        invalid = {'name': 'Old Name2', 'birthdate': '1998-05-15'}
        with patch.object(browser_module, 'fill_profile_fields', new=AsyncMock()) as locate:
            with self.assertRaises(RegistrationError) as captured:
                await fill_profile(None, invalid)
            self.assertEqual(captured.exception.stage, 'profile')
            locate.assert_not_awaited()
        failure = RegistrationError('Synthetic HTTP 400', stage='profile')
        with patch.object(browser_module, 'fill_profile_fields', new=AsyncMock(return_value=name)), \
             patch.object(browser_module, 'submit_observed', new=AsyncMock(side_effect=failure)) as observed:
            with self.assertRaises(RegistrationError) as captured:
                await fill_profile(None, {**invalid, 'name': 'ValidName'})
            self.assertIs(captured.exception, failure)
            observed.assert_awaited_once_with(None, name, '/api/accounts/create_account', stage='profile')

    async def test_challenge_blank_transition_and_explicit_rejections(self):
        for following, expected_status, expected_stage in (
            ('', 'needs_verification', 'website_verification'),
            ('Too many requests', 'failed', 'rate_limit'),
            ('Account has been deactivated', 'failed', 'account'),
        ):
            with self.subTest(following=following):
                clock = SimpleNamespace(now=0)
                class Locator:
                    async def inner_text(self, **kwargs):
                        return '正在进行安全验证' if clock.now == 0 else following
                    async def all_inner_texts(self):
                        return []
                    async def count(self):
                        return 0
                class ChallengePage:
                    url = 'https://auth.openai.com/api/accounts/email-otp/send'
                    goto = AsyncMock()
                    def locator(self, *args):
                        return Locator()
                    def is_closed(self):
                        return False
                async def advance(delay):
                    clock.now += delay
                stages = []
                page = ChallengePage()
                fake_time = SimpleNamespace(monotonic=lambda: clock.now)
                with patch.object(browser_module, 'time', fake_time), \
                     patch.object(browser_module.asyncio, 'sleep', side_effect=advance), \
                     patch.object(browser_module, 'session_for', new=AsyncMock(side_effect=AssertionError('Unexpected session probe'))), \
                     patch.object(browser_module, 'submit', new=AsyncMock(side_effect=AssertionError('Unexpected form submission'))):
                    with self.assertRaises(RegistrationError) as captured:
                        await drive(page, {'checkpoint': {}}, SimpleNamespace(baseline=AsyncMock(return_value={})),
                            lambda stage, message: stages.append(stage), lambda changes: None, lambda: False,
                            signup=True, verification_timeout=2)
                self.assertEqual((captured.exception.status, captured.exception.stage), (expected_status, expected_stage))
                self.assertEqual(stages.count('website_verification'), 1)
                self.assertNotIn('resuming', stages)
                page.goto.assert_awaited_once()

    async def test_chinese_website_challenge_is_reported_as_verification(self):
        class Locator:
            async def inner_text(self, **kwargs):
                return '正在进行安全验证 本网站使用安全服务防护恶意自动程序。'
            async def all_inner_texts(self):
                return ['auth.openai.com', '正在进行安全验证']
        class ChallengePage:
            url = 'https://auth.openai.com/api/accounts/email-otp/send'
            async def goto(self, *args, **kwargs):
                pass
            def locator(self, *args):
                return Locator()
        async def baseline():
            return {}
        stages = []
        with self.assertRaises(RegistrationError) as captured:
            await drive(ChallengePage(), {'checkpoint': {}}, SimpleNamespace(baseline=baseline),
                lambda stage, message: stages.append(stage), lambda changes: None, lambda: False,
                signup=True, verification_timeout=0)
        self.assertEqual(captured.exception.status, 'needs_verification')
        self.assertEqual(captured.exception.stage, 'website_verification')
        self.assertIn('website_verification', stages)

    async def test_official_navigation_is_pending_not_failed(self):
        page = Page("https://auth.openai.com/create-account")
        self.assertIsNone(await session_for(page, "member@example.test"))
        self.assertEqual(page.calls, 0)
        page = Page(destination="https://auth.openai.com/create-account", error=BrowserError("Execution context was destroyed"))
        self.assertIsNone(await session_for(page, "member@example.test"))
        page = Page(error=BrowserError("Execution context was destroyed"))
        self.assertIsNone(await session_for(page, "member@example.test"))

    async def test_navigation_discards_stale_session(self):
        page = Page(destination="https://auth.openai.com/create-account")
        self.assertIsNone(await session_for(page, "member@example.test"))

    async def test_wrong_identity_and_untrusted_origins_still_fail(self):
        with self.assertRaisesRegex(RegistrationError, "邮箱与任务不一致"):
            await session_for(Page(email="different@example.test"), "member@example.test")
        for url in ("https://example.test/", "http://chatgpt.com/", "https://chatgpt.com:444/"):
            page = Page(url)
            with self.assertRaises(RegistrationError):
                await session_for(page, "member@example.test")
            self.assertEqual(page.calls, 0)
            with self.assertRaises(RegistrationError):
                await session_for(Page(destination=url), "member@example.test")

    async def test_mutations_and_real_errors_are_not_silently_retried(self):
        page = Page("https://auth.openai.com/create-account")
        with self.assertRaises(RegistrationError):
            await page_json(page, "/backend-api/accounts/mfa/enroll", method="POST", body={})
        self.assertEqual(page.calls, 0)
        with self.assertRaises(ValueError):
            await page_json(Page(), "/backend-api/accounts/mfa/enroll", method="POST", session_probe=True)
        with self.assertRaises(BrowserError):
            await session_for(Page(error=BrowserError("Synthetic connection failure")), "member@example.test")


class RegistrationRecoveryChecks(unittest.IsolatedAsyncioTestCase):
    def fake_page(self, url, *body_text, field_selector=None):
        field = SimpleNamespace(is_visible=AsyncMock(return_value=True),
                                is_enabled=AsyncMock(return_value=True), fill=AsyncMock())
        body = SimpleNamespace(inner_text=AsyncMock(side_effect=body_text))
        heading = SimpleNamespace(all_inner_texts=AsyncMock(return_value=[]))
        empty = SimpleNamespace(count=AsyncMock(return_value=0))
        visible = SimpleNamespace(count=AsyncMock(return_value=1), nth=lambda _: field)

        def locate(selector):
            if selector == 'body':
                return body
            if selector == 'h1,h2,[role="heading"]':
                return heading
            return visible if selector == field_selector else empty

        page = Mock(url=url, goto=AsyncMock(), locator=locate,
                    get_by_role=lambda *_args, **_kwargs: empty,
                    on=lambda *_args: None, is_closed=lambda: False,
                    set_default_timeout=lambda _timeout: None)
        return page, field

    async def run_with_page(self, page, *, saved=None, wait=None, session_error=None):
        from registration_browser import run_registration

        task = {'email': 'member@example.test', 'password': 'SyntheticPassword',
                'inbox_url': 'https://mail.example.test/', 'checkpoint': dict(saved or {})}
        context = SimpleNamespace(new_page=AsyncMock(return_value=page))
        browser = SimpleNamespace(new_context=AsyncMock(return_value=context), close=AsyncMock())
        engine = AsyncMock()
        engine.__aenter__.return_value = SimpleNamespace(chromium=SimpleNamespace(launch=AsyncMock(return_value=browser)))
        mailbox = SimpleNamespace(baseline=AsyncMock(return_value={}), close=AsyncMock())
        stages = []
        unexpected_submit = RegistrationError('Synthetic unexpected form submission', stage='test')
        with patch.object(browser_module, 'async_playwright', return_value=engine), \
             patch.object(browser_module, 'MailboxReader', return_value=mailbox), \
             patch.object(browser_module.asyncio, 'sleep', new=AsyncMock(side_effect=wait)), \
             patch.object(browser_module, 'session_for', new=AsyncMock(side_effect=session_error)) as session, \
             patch.object(browser_module, 'submit_observed', new=AsyncMock(side_effect=unexpected_submit)) as submit:
            with self.assertRaises(RegistrationError) as captured:
                await run_registration(task, lambda stage, _message: stages.append(stage),
                                       task['checkpoint'].update, lambda: False)
        page.goto.assert_awaited_once()
        browser.new_context.assert_awaited_once()
        return captured.exception, task['checkpoint'], stages, session, submit

    async def test_active_website_verification_keeps_its_status_when_the_browser_fails(self):
        for error in (BrowserError('Target page, context or browser has been closed'),
                      BrowserTimeout('Page read timed out'), BrowserError('net::ERR_CONNECTION_RESET')):
            with self.subTest(error=str(error)):
                page, _ = self.fake_page('https://chatgpt.com/api/auth/callback/openai',
                                         '正在进行安全验证', error)
                result, checkpoint, stages, session, submit = await self.run_with_page(page)
                self.assertEqual(stages.count('website_verification'), 1)
                self.assertEqual(checkpoint['browser_diagnostic']['failure']['type'], type(error).__name__)
                session.assert_not_awaited()
                submit.assert_not_awaited()
                self.assertEqual((result.status, result.stage), ('needs_verification', 'website_verification'))

    async def test_close_without_prior_website_verification_still_reports_browser_closed(self):
        page, _ = self.fake_page('https://chatgpt.com/auth/login',
                                 BrowserError('Target page, context or browser has been closed'))
        result, _, stages, _, _ = await self.run_with_page(page)
        self.assertNotIn('website_verification', stages)
        self.assertEqual((result.status, result.stage), ('interrupted', 'browser_closed'))

    async def test_close_after_next_page_does_not_keep_a_resolved_challenge(self):
        page, _ = self.fake_page('https://chatgpt.com/api/auth/callback/openai', '正在进行安全验证', 'ChatGPT',
                                 field_selector='#prompt-textarea, [data-testid="profile-button"]')

        async def navigate(_delay):
            page.url = 'https://chatgpt.com/'

        closed = BrowserError('Target page, context or browser has been closed')
        result, _, stages, session, submit = await self.run_with_page(page, wait=navigate, session_error=closed)
        self.assertEqual(stages[-2:], ['website_verification', 'resuming'])
        session.assert_awaited_once()
        submit.assert_not_awaited()
        self.assertEqual((result.status, result.stage), ('interrupted', 'browser_closed'))

    async def test_resumed_task_cannot_fill_or_submit_the_create_password_form(self):
        for password_registered in (False, True):
            with self.subTest(password_registered=password_registered):
                page, password = self.fake_page('https://auth.openai.com/create-account/password', 'Create account',
                                                field_selector='input[type="password"]')
                saved = {'registration_submitted': True, 'password_registered': password_registered}
                _, checkpoint, _, session, submit = await self.run_with_page(page, saved=saved)
                session.assert_not_awaited()
                self.assertEqual({key: checkpoint[key] for key in saved}, saved)
                self.assertEqual((password.fill.await_count, submit.await_count), (0, 0),
                                 'Resuming an already-submitted task must not create a password again')


class ProfileChecks(unittest.TestCase):
    def test_challenge_headers_track_only_the_main_document_without_query(self):
        class EventPage:
            def __init__(self):
                self.url = 'https://chatgpt.com/api/auth/callback/openai?code=synthetic-private-code'
                self.main_frame = SimpleNamespace(url=self.url)
                self.handlers = {}
            def on(self, name, handler):
                self.handlers[name] = handler
        page = EventPage()
        saved = []
        trace = RegistrationTrace(saved.append)
        trace.attach(page)
        fetch = SimpleNamespace(is_navigation_request=lambda: False)
        navigation = SimpleNamespace(is_navigation_request=lambda: True, frame=page.main_frame)
        response = SimpleNamespace(url=page.url, headers={'cf-mitigated': 'challenge'}, request=fetch)
        page.handlers['response'](response)
        self.assertFalse(trace.document_challenged(page))
        response.request = navigation
        page.handlers['response'](response)
        page.handlers['framenavigated'](page.main_frame)
        self.assertTrue(trace.document_challenged(page))
        self.assertNotIn('synthetic-private-code', str(saved))
        response.headers = {}
        page.handlers['response'](response)
        self.assertFalse(trace.document_challenged(page))

    def test_browser_diagnostics_store_classification_without_private_error_text(self):
        saved = []
        trace = RegistrationTrace(saved.append)
        self.assertEqual(trace.failure(BrowserError('net::ERR_FAILED https://example.test/?secret=private-value')), 'network_error')
        self.assertNotIn('private-value', str(saved))
        self.assertNotIn('example.test', str(saved))
        self.assertEqual(trace.failure(BrowserError('Target page, context or browser has been closed')), 'browser_closed')

    def test_bounds_and_generated_values_across_leap_years(self):
        for today in (date(2026, 11, 28), date(2024, 2, 29), date(2025, 2, 28), date(2025, 3, 1)):
            first, last = birthday_bounds(today)
            self.assertEqual(age_on(first, today), 54)
            self.assertEqual(age_on(last, today), 21)
            for offset, expected in ((0, first), ((last-first).days, last)):
                with patch("registration_profile.secrets.randbelow", return_value=offset):
                    result = complete_profile(today=today)
                self.assertEqual(result["birthdate"], expected.isoformat())
                self.assertTrue(result["name"])
                self.assertFalse(any(char.isdigit() or char.isspace() for char in result["name"]))
            for _ in range(40):
                generated = date.fromisoformat(complete_profile(today=today)["birthdate"])
                self.assertTrue(21 <= age_on(generated, today) <= 54)

    def test_saved_fields_are_preserved_and_only_missing_values_filled(self):
        saved = {"name": "SavedAlias", "birthdate": "1998-05-15"}
        with patch("registration_profile.secrets.choice", side_effect=AssertionError("Name changed")), patch("registration_profile.secrets.randbelow", side_effect=AssertionError("Birthday changed")):
            self.assertEqual(complete_profile(saved), saved)
        missing = {"name": "SavedAlias", "birthdate": ""}
        self.assertEqual(complete_profile(missing)["name"], missing["name"])
        self.assertEqual(missing["birthdate"], "")

    def test_legacy_names_remove_only_digits_and_whitespace(self):
        for before, after in (("Member-a3c08a5c", "Member-acac"), ("Two Words", "TwoWords"),
                              ("李\u3000小２雨", "李小雨"), ("A\tB\nC", "ABC"), ("Élodie", "Élodie")):
            saved = {"name": before, "birthdate": "1998-05-15"}
            self.assertEqual(complete_profile(saved), {**saved, "name": after})
            self.assertEqual(saved["name"], before)
        for name in ("123", " １２３ ", "\t\n", 42):
            with self.subTest(name=name), self.assertRaises(ValueError):
                complete_profile({"name": name, "birthdate": "1998-05-15"})

    def test_shanghai_date_at_utc_midnight_boundary(self):
        class Clock:
            @staticmethod
            def now(tz):
                return datetime(2026, 11, 27, 17, 0, tzinfo=timezone.utc).astimezone(tz)
        with patch("registration_profile.datetime", Clock):
            self.assertEqual(shanghai_today(), date(2026, 11, 28))


if __name__ == "__main__":
    unittest.main(verbosity=2)
