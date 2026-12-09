"""Provision credentials for an existing account through its normal website UI."""
from __future__ import annotations

import asyncio
from pathlib import Path
import re
import tempfile
import time
from urllib.parse import urlsplit

from playwright.async_api import async_playwright, Error as BrowserError, TimeoutError as BrowserTimeout

from registration_browser import (
    RegistrationTrace, _EMAIL_LOGIN, _service_error, checked_page_url, code_fields,
    drive, enable_factor, named, navigation_interrupted, page_json, submit_form, submit_observed, visible,
    website_verification_visible,
)
from registration_mail import MailboxReader, RegistrationError
from _browser_retry import parse_proxy_for_playwright
from config import load_settings
from local_tool import configured_proxy

_PASSWORD_ACTION = re.compile(r"^(?:add|set|update|change)(?: a| your)? password$|^(?:添加|新增|设置|設定|设定|修改|更改|更新)密[码碼]$", re.I)
_ROW_ACTION = re.compile(r"^(?:add|set|update|change|manage|添加|新增|设置|設定|设定|修改|更改|更新|管理)$", re.I)
_PASSWORD_LABEL = re.compile(r"^(?:password|密[码碼])$", re.I)


class AccountBrowser:
    """Use the existing Chrome login settings with a separate profile per login."""

    def __init__(self, playwright):
        settings = load_settings()
        proxy = configured_proxy()
        self.playwright = playwright
        self.options = {
            "channel": "chrome", "headless": False,
            "viewport": {"width": settings.browser_viewport_width, "height": settings.browser_viewport_height},
            "locale": "en-US",
        }
        if proxy:
            self.options["proxy"] = parse_proxy_for_playwright(proxy)
        self.profiles = tempfile.TemporaryDirectory(prefix="account-setup-", ignore_cleanup_errors=True)
        self.contexts = []

    async def new_context(self):
        # Profiles belong only to this task; final verification gets a new one.
        profile = Path(self.profiles.name) / str(len(self.contexts) + 1)
        context = await self.playwright.chromium.launch_persistent_context(
            user_data_dir=str(profile), **self.options)
        self.contexts.append(context)
        return context

    async def close(self):
        try:
            for context in self.contexts:
                await context.close()
        finally:
            self.profiles.cleanup()


async def password_control(page):
    direct = await named(page, _PASSWORD_ACTION)
    if direct:
        return direct
    labels = page.get_by_text(_PASSWORD_LABEL, exact=True)
    for index in range(min(await labels.count(), 8)):
        label = labels.nth(index)
        if not await label.is_visible():
            continue
        container = label
        for _ in range(3):
            container = container.locator("xpath=..")
            if len(await container.inner_text()) > 500:
                break
            choices = container.get_by_role("button", name=_ROW_ACTION)
            candidates = [choices.nth(i) for i in range(await choices.count())
                          if await choices.nth(i).is_visible() and await choices.nth(i).is_enabled()]
            if len(candidates) == 1:
                return candidates[0]
    return None


async def password_fields(page):
    fields = page.locator('input[type="password"]')
    result = []
    for index in range(min(await fields.count(), 6)):
        field = fields.nth(index)
        if not await field.is_visible():
            continue
        descriptor = " ".join([(await field.get_attribute(key) or "") for key in
                               ("name", "id", "autocomplete", "placeholder", "aria-label")]).casefold()
        result.append((field, descriptor))
    return result


async def open_settings(page, section):
    parsed = checked_page_url(page)
    if parsed.hostname != "chatgpt.com":
        raise RegistrationError("当前页面尚未回到 ChatGPT，暂时无法打开账号设置。", stage="password_settings")
    # Settings are a route in the current document. Keep its path, query and
    # browser state instead of loading the homepage again after login.
    opened = await page.evaluate("""section => {
        if (location.origin !== 'https://chatgpt.com') return false;
        location.hash = 'settings/' + section;
        return true;
    }""", section)
    if not opened:
        raise RegistrationError("打开设置期间页面发生跳转，请从原任务继续。", stage="password_settings")


async def set_password(page, task, mailbox, progress, checkpoint, stopped, trace, *, timeout=100, verification_timeout=300):
    baseline = await mailbox.baseline()
    progress("password_settings", "正在打开账号设置，添加或更新已保存的密码。")
    await open_settings(page, "Account")
    deadline = time.monotonic() + timeout
    actions = set()
    context = page.context
    previous_pages = set(context.pages)
    challenge_started = None
    challenge_elapsed = 0
    while time.monotonic() < deadline or challenge_started is not None:
        if stopped():
            raise RegistrationError("任务已暂停，已有资料已保存。", status="interrupted", stage="password_settings")
        if challenge_started is not None and challenge_elapsed + time.monotonic() - challenge_started >= verification_timeout:
            raise RegistrationError("账号设置页的网站验证尚未完成，任务与后续队列已暂停。", status="needs_verification", stage="website_verification")
        new_pages = [candidate for candidate in context.pages if candidate not in previous_pages and not candidate.is_closed()]
        if new_pages:
            page = new_pages[-1]
            previous_pages.update(new_pages)
            trace.attach(page)
            if page.url == "about:blank":
                await page.wait_for_url(lambda url: str(url) != "about:blank", timeout=10000)
        document_url = page.url
        try:
            parsed = checked_page_url(page)
            body = await page.locator("body").inner_text(timeout=6000)
            challenge_visible = await website_verification_visible(page, body[:7000], trace)
            fields = [] if challenge_visible else await password_fields(page)
            code = None if challenge_visible else await code_fields(page)
            control = None
            if not challenge_visible and (challenge_started is not None or "open_password" not in actions):
                control = await password_control(page)
        except BrowserError as error:
            # A challenge may replace the document or briefly leave it empty.
            # Retry only observation, while retaining the same window and limits.
            if not page.is_closed() and (isinstance(error, BrowserTimeout)
                    or page.url != document_url or navigation_interrupted(error)):
                checked_page_url(page)
                await asyncio.sleep(.5)
                continue
            raise
        if page.url != document_url:
            continue
        if challenge_visible:
            if challenge_started is None:
                challenge_started = time.monotonic()
                trace.data["challenge_waits"] += 1
                trace.data["website_verification_pending"] = True
                trace.save()
                progress("website_verification", "账号设置页要求网站验证，请在当前 Chrome 窗口完成，工具会等待并继续。")
            await asyncio.sleep(1)
            continue
        if challenge_started is not None:
            # A blank loading document is not evidence of verification completing.
            if not fields and not code and not control:
                await asyncio.sleep(1)
                continue
            waited = time.monotonic() - challenge_started
            challenge_elapsed += waited
            deadline += waited
            challenge_started = None
            trace.data["website_verification_pending"] = False
            trace.save()
            progress("resuming", "官网已显示账号设置页面，正在继续。")
        if code and (parsed.path, "code") not in actions:
            if "mfa" in parsed.path:
                raise RegistrationError("账号设置要求原有 2FA，本任务没有该验证资料，未覆盖已有绑定。", status="needs_info", stage="existing_mfa")
            value = await mailbox.wait_new(baseline, stopped)
            await submit_observed(page, code.anchor, "/api/accounts/email-otp/validate", stage="password_verification",
                                  expected={"code": value}, prepare=lambda: code.fill(value))
            actions.add((parsed.path, "code"))
            await asyncio.sleep(.5)
            continue
        if fields:
            if parsed.hostname != "auth.openai.com" or "/create-account" in parsed.path:
                raise RegistrationError("密码表单不是预期的账号安全设置页面，未提交新密码。", status="needs_info", stage="password_settings")
            current = [field for field, desc in fields if "current" in desc or "当前" in desc or "目前" in desc]
            login_form = "/log-in/password" in parsed.path
            if current or login_form:
                choice = await named(page, _EMAIL_LOGIN)
                if choice and (parsed.path, "email_option") not in actions:
                    baseline = await mailbox.baseline()
                    actions.add((parsed.path, "email_option"))
                    await choice.click(timeout=8000)
                    await asyncio.sleep(.5)
                    continue
                raise RegistrationError("官网要求原密码，当前页面没有邮件验证选项。未猜测原密码，也未提交新密码。", status="needs_info", stage="current_password_required")
            new_fields = [field for field, desc in fields if "new" in desc or "confirm" in desc or "repeat" in desc or "新密" in desc or "确认" in desc or "確認" in desc]
            if not new_fields and ("password" in parsed.path and len(fields) in (1, 2)):
                new_fields = [field for field, _ in fields]
            if not new_fields:
                raise RegistrationError("尚未识别到设置新密码的输入框，未提交密码。", status="needs_info", stage="password_settings")
            for field in new_fields:
                await field.fill(task["password"])

            def matches(response):
                url = urlsplit(response.url)
                return (url.scheme == "https" and url.hostname == "auth.openai.com"
                        and response.request.method == "POST" and "password" in url.path
                        and not url.path.rstrip("/").endswith("/verify"))

            # Save the intent before the only submit; a lost response must resume
            # by testing this saved password, never by silently generating another.
            checkpoint({"password_update_submitted": True})
            try:
                async with page.expect_response(matches, timeout=25000) as pending:
                    await submit_form(page, new_fields[-1])
                response = await pending.value
            except BrowserTimeout:
                raise RegistrationError("密码已提交，但尚未取得确认。已保存该密码；继续时会先验证它，不会重复改写。", status="needs_verification", stage="password_update_uncertain") from None
            if response.headers.get("cf-mitigated") == "challenge":
                raise RegistrationError("密码设置请求需要网站验证，已保留资料并暂停。", status="needs_verification", stage="website_verification")
            data = None
            try:
                data = await asyncio.wait_for(response.json(), timeout=5)
            except Exception:
                pass
            if not 200 <= response.status < 300 or isinstance(data, dict) and data.get("error"):
                checkpoint({"password_update_submitted": False})
                raise _service_error(response.status, data, stage="password_settings")
            checkpoint({"password_update_accepted": True})
            progress("password_saved", "官网已接受密码设置，正在重新登录核对保存的密码。")
            return
        if "open_password" not in actions:
            if control:
                actions.add("open_password")
                await control.click(timeout=8000)
                await asyncio.sleep(.5)
                continue
        if (parsed.hostname == "chatgpt.com" and "open_password" not in actions
                and "security" not in actions and time.monotonic() > deadline - timeout + 12):
            # The website also places Password in Security in some layouts.
            actions.add("security")
            await open_settings(page, "Security")
        await asyncio.sleep(.5)
    raise RegistrationError("未能在官网账号设置中完成密码设置，已有资料已保存。", status="needs_info", stage="password_settings")


async def run_account_setup(task, progress, checkpoint, stopped):
    state = task["checkpoint"]
    checkpoint({"form_engine": "existing_account_shared_chrome_v4"})
    mailbox = MailboxReader(task["inbox_url"])
    trace = RegistrationTrace(checkpoint)
    try:
        async with async_playwright() as playwright:
            browser = AccountBrowser(playwright)
            checkpoint({"browser_configuration": {
                "context": "persistent_task_profile", "login_entry": "shared_nextauth",
                "proxy_configured": "proxy" in browser.options,
            }})
            try:
                async def fresh_page():
                    context = await browser.new_context()
                    page = context.pages[0] if context.pages else await context.new_page()
                    page.set_default_timeout(8000)
                    trace.attach(page)
                    return context, page

                context, page = await fresh_page()
                already_enabled = state.get("mfa_activated") is True
                pending_password = bool(state.get("password_update_submitted"))
                known_password = bool(state.get("password_registered"))
                # A saved legacy flag describes a previous submission, not this
                # login. Verify the saved password before changing MFA.
                use_email = not (pending_password or already_enabled or known_password)
                session, evidence = await drive(page, task, mailbox, progress, checkpoint, stopped,
                    signup=False, verify=already_enabled, trace=trace, email_login=use_email, existing_account=True)
                if already_enabled or (evidence["password_verified"] and evidence["totp_verified"]):
                    # A successful TOTP login also resolves a lost activation
                    # response without sending another activation request.
                    checkpoint({"mfa_activated": True})
                    return {"email": task["email"], "secret": state["enrollment"]["secret"], **evidence}
                info = await page_json(page, "/backend-api/accounts/mfa_info", token=session["accessToken"])
                if info["status"] != 200 or not isinstance(info.get("data"), dict):
                    raise _service_error(info["status"], info.get("data"), stage="mfa")
                if (info["data"].get("mfa_enabled_v2") is True or info["data"].get("mfa_enabled") is True) and not state.get("enrollment", {}).get("secret"):
                    raise RegistrationError("账号已有 2FA，本任务没有对应密钥。已停止，未修改密码或覆盖原有 2FA。", status="needs_info", stage="existing_mfa")
                if use_email and not known_password:
                    await set_password(page, task, mailbox, progress, checkpoint, stopped, trace)
                    await context.close()
                    context, page = await fresh_page()
                    _, evidence = await drive(page, task, mailbox, progress, checkpoint, stopped,
                        signup=False, trace=trace, existing_account=True)
                if evidence["password_verified"]:
                    checkpoint({"password_registered": True})
                if not evidence["password_verified"]:
                    raise RegistrationError("新密码尚未通过登录验证，暂不启用 2FA。", status="needs_verification", stage="password_verification")
                secret = await enable_factor(page, task, checkpoint, progress)
                await context.close()
                context, page = await fresh_page()
                progress("verification", "正在用保存的密码和新 2FA 重新登录验收。")
                _, evidence = await drive(page, task, mailbox, progress, checkpoint, stopped,
                    signup=False, verify=True, trace=trace, existing_account=True)
                return {"email": task["email"], "secret": secret, **evidence}
            finally:
                await browser.close()
    except RegistrationError:
        raise
    except Exception as error:
        reason = trace.failure(error)
        if trace.data.get("website_verification_pending"):
            raise RegistrationError("网站验证尚未完成，期间浏览器连接中断或超时。任务与后续队列已暂停，已有资料已保存。", status="needs_verification", stage="website_verification") from None
        if reason == "browser_closed":
            raise RegistrationError("账号设置浏览器已关闭，任务已暂停，已有资料已保存。", status="interrupted", stage="browser_closed") from None
        if reason == "network_error":
            raise RegistrationError("连接官网时发生网络错误，已有资料已保存，尚未确认完成。", status="interrupted", stage="network") from None
        raise RegistrationError("账号设置的浏览器步骤未完成，已保留进度。", status="interrupted", stage="browser") from None
    finally:
        await mailbox.close()
