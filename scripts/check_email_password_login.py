"""Check the email verification landing and password continuation in offline Chrome."""
from __future__ import annotations

import argparse
import ast
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from playwright.async_api import async_playwright

from config import Settings
import local_tool
import session_phase as session
from web_tool import public_message


AUTH = "https://auth.openai.com"
LANDING = AUTH + "/email-verification"
PASSWORD = AUTH + "/log-in/password"
MFA = AUTH + "/mfa-challenge/offline"
VERIFY = AUTH + "/api/accounts/mfa/verify"
HOME = "https://chatgpt.com/"
SESSION = HOME + "api/auth/session"
EMAIL = "email-password-check@example.test"
PASSWORD_PAGE = "<form><input type=password required><button type=submit>Continue</button></form>"
ZH_BUTTON = '<button id="password" onclick="openPassword()">使用密码登录</button>'
EN_BUTTON = '<button id="password" onclick="openPassword()">Log in with your password</button>'
COVER = '<div style="position:fixed;inset:0;z-index:9;background:transparent"></div>'
DELAYED_BUTTON = f'<script>setTimeout(() => document.body.insertAdjacentHTML("beforeend", `{ZH_BUTTON}`), 750)</script>'


def email_page(markup):
    return f'''<!doctype html><meta charset="utf-8"><h1>Check your email</h1>
    <input name="code" autocomplete="one-time-code">
    <button onclick="location.href='/unexpected-otp-submit'">Verify code</button>
    <button onclick="location.href='/unexpected-password-reset'">Forgot password?</button>
    {markup}<script>function openPassword() {{ location.href = '/log-in/password'; }}</script>'''


def manual_code_button(destination):
    return f'''<button id="manual" onclick="if (document.querySelector('input').value === '654321')
        location.href = '{destination}'">Confirm</button>'''


async def enter_email_code(page):
    field = page.locator('input[name="code"]')
    assert await field.input_value() == ""
    await field.fill("654321")
    await page.locator("#manual").click()


@asynccontextmanager
async def fixture_page(browser, markup):
    async with await browser.new_context(service_workers="block") as context:
        page = await context.new_page()
        unexpected = []

        async def intercept(route):
            url = route.request.url.rstrip("?")
            if url == LANDING or url == PASSWORD:
                await route.fulfill(content_type="text/html; charset=utf-8",
                                    body=email_page(markup) if url == LANDING else PASSWORD_PAGE)
            else:
                unexpected.append(url)
                await route.abort()

        await context.route("**/*", intercept)
        await page.goto(LANDING)
        yield page
        assert not unexpected


async def legacy_checks(browser, revision):
    source = subprocess.run(["git", "show", f"{revision}:session_phase.py"], cwd=ROOT,
                            capture_output=True, text=True, encoding="utf-8", check=True).stdout
    node = next(node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.AsyncFunctionDef)
                and node.name == "_continue_with_password_from_email_verification")
    original = compile(ast.Module(body=[node], type_ignores=[]), "legacy email login", "exec")

    async def reproduce(label, markup):
        async with fixture_page(browser, markup) as page:
            namespace = dict(page=page, asyncio=asyncio, re=re, time=time, log=lambda _: None,
                             _AUTH_SUBMIT_TIMEOUT_MS=250)
            exec(original, namespace)
            assert not await namespace[node.name]() and page.url == LANDING
            print(f"BASELINE REPRODUCED {label}: password route stays on the email page")

    await asyncio.gather(reproduce("English wording", EN_BUTTON),
                         reproduce("covered Chinese button", ZH_BUTTON + COVER))


async def check_password_route(browser, label, markup):
    async with fixture_page(browser, markup) as page:
        await session._resolve_email_verification_landing(page, lambda _: None, password_timeout=3.0)
        await page.locator('input[type="password"]').wait_for(state="visible", timeout=1500)
        print(f"PASS {label}: reached the password form")


async def checks(browser):
    for label, markup in (
        ("Chinese label", ZH_BUTTON),
        ("English wording", EN_BUTTON),
        ("accessible name", '<span id="label" hidden>使用密码登录</span>'
         '<a href="/log-in/password" aria-labelledby="label"><span aria-hidden="true">→</span></a>'),
        ("submit input", '<form action="/log-in/password"><input type=submit value="使用密码登录"></form>'),
        ("after 32 controls", '<button>Help</button>' * 40 + ZH_BUTTON),
        ("keyboard fallback", ZH_BUTTON + COVER),
        ("late-mounted password button", DELAYED_BUTTON),
    ):
        await check_password_route(browser, label, markup)

    async with fixture_page(browser, manual_code_button(PASSWORD)) as page:
        pending = asyncio.create_task(session._resolve_email_verification_landing(
            page, lambda _: None, allow_manual=True, timeout=3.0, password_timeout=0.2))
        try:
            await asyncio.sleep(0.4)
            assert not pending.done() and page.url == LANDING
            await enter_email_code(page)
            await pending
            await page.locator('input[type="password"]').wait_for(state="visible", timeout=1500)
        finally:
            if not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
        print("PASS manual transition: waits on the email page and continues after user action")

    for reason, markup, allow_manual in (
        ("email_password_option_missing", "", False),
        ("password_route_stalled", '<button>使用密码登录</button>', False),
        ("email_verification_wait_expired", "", True),
        ("browser_window_closed", "", True),
    ):
        async with fixture_page(browser, markup) as page:
            async def close_window():
                await asyncio.sleep(0.35)
                await page.close()

            closer = asyncio.create_task(close_window()) if reason == "browser_window_closed" else None
            try:
                await session._resolve_email_verification_landing(
                    page, lambda _: None, allow_manual=allow_manual, timeout=0.9, password_timeout=0.2)
            except session.SessionError as exc:
                diagnostic = local_tool.safe_diagnostic(exc)
                assert diagnostic["stage"] == "browser_email" and diagnostic["reason"] == reason, diagnostic
                message = local_tool.describe_error(exc)
                assert public_message(message, error=True) == message and "auth.openai.com" not in message
            else:
                raise AssertionError(f"Unexpected completion: {reason}")
            finally:
                if closer is not None:
                    await closer
            print(f"PASS {reason}: reports the actual stopping point")


async def check_login_entry(label, start_steps, *, manual=False, email_after=None):
    """Call the regular browser session entry point over a fully intercepted auth flow."""
    actions, unexpected = [], []
    waiting_for_code = asyncio.Event()
    user_action = None
    manual = manual or email_after is not None
    after_password = LANDING if email_after == "password" else MFA
    after_totp = LANDING if email_after == "totp" else HOME
    after_email_code = HOME if email_after == "totp" else MFA
    password_form = '''<!doctype html><form><input type=password required><button type=submit>Continue</button></form>
    <script>document.querySelector('form').onsubmit = event => {
        event.preventDefault(); location.href = 'NEXT_HREF';
    };</script>'''.replace("NEXT_HREF", after_password)
    mfa_form = '''<!doctype html><form><input name=code inputmode=numeric required><button type=submit>Verify</button></form>
    <script>document.querySelector('form').onsubmit = async event => {
        event.preventDefault(); const code = document.querySelector('input').value;
        const reply = await fetch('/api/accounts/mfa/verify', {method: 'POST',
            headers: {'content-type': 'application/json'}, body: JSON.stringify({type: 'totp', code})});
        if (reply.ok) location.href = 'NEXT_HREF';
    };</script>'''.replace("NEXT_HREF", after_totp)

    async def intercept(route):
        url = route.request.url
        if url in (LANDING, PASSWORD, MFA):
            landing = manual_code_button(after_email_code) if manual else ZH_BUTTON + COVER
            pages = {LANDING: email_page(landing), PASSWORD: password_form, MFA: mfa_form}
            actions.append(url)
            await route.fulfill(content_type="text/html; charset=utf-8", body=pages[url])
        elif url == VERIFY:
            assert route.request.method == "POST"
            assert route.request.post_data_json == {"type": "totp", "code": "123456"}
            actions.append(url)
            await route.fulfill(json={"ok": True})
        elif url == HOME:
            actions.append(url)
            await route.fulfill(content_type="text/html", body='<textarea id="prompt-textarea"></textarea>',
                                headers={"Set-Cookie": "__Secure-next-auth.session-token=offline; Secure; Path=/"})
        elif url == SESSION:
            actions.append(url)
            await route.fulfill(json={"user": {"email": EMAIL}, "accessToken": "offline"})
        else:
            unexpected.append(url)
            await route.abort()

    async def bootstrap(page, **_):
        nonlocal user_action
        await page.context.route("**/*", intercept)
        if manual:
            async def simulate_user():
                await asyncio.wait_for(waiting_for_code.wait(), timeout=15)
                await enter_email_code(page)
            user_action = asyncio.create_task(simulate_user())
        return start_steps[0]

    def progress(message):
        if message == "[session] email verification waiting for user":
            waiting_for_code.set()

    resolve = session._resolve_email_verification_landing

    async def resolve_offline(page, log, **options):
        if manual:
            options.update(allow_manual=True, timeout=5.0, password_timeout=0.2)
        return await resolve(page, log, **options)

    with tempfile.TemporaryDirectory(prefix="email-password-check-") as folder:
        settings = Settings(ROOT, Path(folder), browser_engine="chrome", browser_use_profile_template=False)
        with (patch.object(session, "load_settings", return_value=settings),
              patch.object(session, "bootstrap_authorize_url", side_effect=bootstrap),
              patch.object(session, "_resolve_email_verification_landing", side_effect=resolve_offline),
              patch.object(session, "time_remaining", return_value=20),
              patch.object(session, "generate_code", return_value="123456")):
            try:
                result = await asyncio.wait_for(session.get_session(
                    email=EMAIL, password="offline-password", secret="offline-secret", headless=True,
                    existing_chrome_only=True, log=progress), timeout=30)
                if user_action is not None:
                    await user_action
            finally:
                if user_action is not None and not user_action.done():
                    user_action.cancel()
                    await asyncio.gather(user_action, return_exceptions=True)
    assert result["user"]["email"] == EMAIL and result["__totp_verified"] is True
    expected = [*start_steps, MFA, VERIFY, HOME, SESSION]
    if email_after is not None:
        target = MFA if email_after == "password" else HOME
        expected.insert(expected.index(target), LANDING)
    assert actions == expected and not unexpected
    print(f"PASS regular browser entry ({label}): observed TOTP and confirmed account session")


async def main(baseline):
    async with async_playwright() as driver:
        browser = await driver.chromium.launch(channel="chrome", headless=True)
        try:
            if baseline:
                await legacy_checks(browser, baseline)
            else:
                await checks(browser)
        finally:
            await browser.close()
    if not baseline:
        await check_login_entry("email page then password", (LANDING, PASSWORD))
        await check_login_entry("manual email code directly to TOTP", (LANDING,), manual=True)
        await check_login_entry("direct password page", (PASSWORD,))
        await check_login_entry("manual email code after password", (PASSWORD,), email_after="password")
        await check_login_entry("manual email code after TOTP", (PASSWORD,), email_after="totp")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", metavar="REVISION", help="reproduce the failure with an older Git revision")
    asyncio.run(main(parser.parse_args().baseline))
