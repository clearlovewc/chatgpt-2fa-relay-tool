"""Run the visible signup forms in ordinary Chrome, then verify a fresh login."""
from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from urllib.parse import urlsplit

import pyotp
from playwright.async_api import async_playwright, Error as BrowserError, TimeoutError as BrowserTimeout

from registration_mail import MailboxReader, RegistrationError
from registration_profile import profile_name_error
from registration_forms import (EMAIL_SELECTOR, NAME_SELECTOR, CODE_SELECTOR, SPLIT_CODE_SELECTOR,
                                visible, submit_form, code_fields, fill_profile_fields)
from session_phase import _OnboardingState, _advance_onboarding
from _nextauth_bootstrap import bootstrap_authorize_url


_HOSTS = {"chatgpt.com", "auth.openai.com", "auth0.openai.com"}
_CONTINUE = re.compile(r"^(continue|next|submit|verify|create account|继续|繼續|下一步|提交|验证|驗證|创建账户|创建账号|建立帳戶)$", re.I)
_PASSWORD = re.compile(r"continue with password|use password|使用密码|使用密碼|密码继续|密碼繼續", re.I)
_EMAIL_LOGIN = re.compile(r"(?:use|log in with|sign in with|continue with|send|email).*(?:one.time|email|code)|使用一次性验证码|使用一次性驗證碼|验证码登录|驗證碼登入|发送验证码|寄送驗證碼", re.I)
_SIGNUP = re.compile(r"^(sign up|sign up for free|create account|注册|註冊|免费注册|免費註冊)$", re.I)
_LOGIN = re.compile(r"^(log in|sign in|登录|登入|登錄)$", re.I)
_CHALLENGE = re.compile(r"verify (?:you are|you're) human|verifying you are human|确认您是真人|验证您是人类|验证您是真人|just a moment|正在进行安全验证|正在進行安全驗證|执行安全验证|performing security verification|checking (?:your browser|the security of your connection)", re.I)
_TRACE_PATHS = {
    "/auth/login", "/create-account", "/create-account/password", "/log-in", "/log-in/password",
    "/email-verification", "/about-you", "/mfa-challenge", "/api/accounts/authorize/continue",
    "/api/accounts/user/register", "/api/accounts/password/verify", "/api/accounts/email-otp/send",
    "/api/accounts/email-otp/validate", "/api/accounts/mfa/verify", "/api/accounts/create_account",
    "/api/auth/session", "/backend-api/accounts/mfa_info", "/backend-api/accounts/mfa/enroll",
    "/backend-api/accounts/mfa/user/activate_enrollment", "/api/auth/callback/openai", "/",
    "/api/auth/csrf", "/api/auth/signin/openai", "/oauth/authorize",
}


class RegistrationTrace:
    """Record request counts and known paths, never parameters, bodies or credentials."""
    def __init__(self, checkpoint):
        self.checkpoint = checkpoint
        self.data = {"browser_contexts": 0, "requests": {}, "challenge_responses": 0,
                     "challenge_waits": 0, "website_verification_pending": False}
        self._challenge_documents = {}

    def document_challenged(self, page):
        parsed = urlsplit(page.url)
        return self._challenge_documents.get(page) == (parsed.hostname, parsed.path)

    def save(self):
        self.checkpoint({"browser_diagnostic": self.data.copy()})

    def failure(self, error):
        message = str(error)
        if "has been closed" in message or "Target closed" in message:
            reason = "browser_closed"
        elif "net::ERR_" in message:
            reason = "network_error"
        elif navigation_interrupted(error):
            reason = "navigation_interrupted"
        else:
            reason = "browser_error"
        self.data["failure"] = {"type": type(error).__name__, "reason": reason}
        self.save()
        return reason

    def attach(self, page):
        self.data["browser_contexts"] += 1
        self.save()

        def request_seen(request):
            parsed = urlsplit(request.url)
            if parsed.hostname in _HOSTS and parsed.path in _TRACE_PATHS:
                key = request.method + " " + parsed.path
                self.data["requests"][key] = self.data["requests"].get(key, 0) + 1
                self.save()

        def response_seen(response):
            parsed = urlsplit(response.url)
            if parsed.hostname in _HOSTS:
                challenged = response.headers.get("cf-mitigated") == "challenge"
                request = response.request
                if request.is_navigation_request() and request.frame == page.main_frame:
                    # An unrelated challenged fetch must not mark the main document.
                    self._challenge_documents[page] = (parsed.hostname, parsed.path) if challenged else None
                if challenged:
                    self.data["challenge_responses"] += 1
                    self.save()

        def navigated(frame):
            if frame == page.main_frame:
                parsed = urlsplit(frame.url)
                if self._challenge_documents.get(page) != (parsed.hostname, parsed.path):
                    self._challenge_documents.pop(page, None)
                self.data["last_page"] = (parsed.hostname + (parsed.path if parsed.path in _TRACE_PATHS else "/other")) if parsed.hostname in _HOSTS else "outside_official_site"
                self.save()

        page.on("request", request_seen)
        page.on("response", response_seen)
        page.on("framenavigated", navigated)


async def named(page, pattern):
    for role in ("button", "link"):
        locator = page.get_by_role(role, name=pattern)
        for index in range(min(await locator.count(), 12)):
            item = locator.nth(index)
            if await item.is_visible() and await item.is_enabled():
                return item
    return None


async def submit(page, field=None):
    await submit_form(page, field)


def _service_error(status, payload, *, stage):
    # Only classifications are exposed. Server bodies may contain private data.
    raw = json.dumps(payload, ensure_ascii=False).casefold() if isinstance(payload, (dict, list)) else ""
    if any(word in raw for word in ("account_exists", "user_exists", "already exists", "email_already")):
        return RegistrationError("该邮箱已经有账号，请使用已有账号功能；本次没有重置密码或覆盖 2FA。", stage=stage)
    if any(word in raw for word in ("deactivated", "deleted", "account_disabled", "suspended")):
        return RegistrationError("登录服务返回账号已停用、封禁或删除，不能继续注册。", stage=stage)
    if any(word in raw for word in ("incorrect_code", "invalid_code", "expired_code")):
        return RegistrationError("服务端拒绝了验证码：验证码错误或已过期。", stage=stage)
    if "invalid_password" in raw or "wrong_password" in raw:
        return RegistrationError("保存的密码未通过验证，请核对账号当前状态。", stage=stage)
    if status == 429 or "too_many" in raw:
        return RegistrationError("网站返回请求频率限制，任务已暂停。请稍后从原任务继续。", stage=stage)
    if status == 403:
        return RegistrationError("网站拒绝本次请求（HTTP 403）。尚未确认具体原因，请查看账号及网站验证状态。", stage=stage)
    return RegistrationError(f"网站在当前步骤返回 HTTP {status}，此步骤尚未确认成功。", stage=stage)


async def submit_observed(page, field, path, *, stage, expected=None, prepare=None):
    def matches_request(request):
        parsed = urlsplit(request.url)
        if parsed.scheme != "https" or parsed.hostname != "auth.openai.com" or parsed.path != path or request.method != "POST":
            return False
        if expected:
            try:
                body = request.post_data_json
                return isinstance(body, dict) and all(body.get(key) == value for key, value in expected.items())
            except Exception:
                return False
        return True

    def matches(response):
        return matches_request(response.request)

    submitted = asyncio.Event()
    def request_seen(request):
        if matches_request(request):
            submitted.set()

    if prepare is not None:
        page.on("request", request_seen)
    try:
        async with page.expect_response(matches, timeout=25000) as pending:
            if prepare is not None:
                # Some split-code forms submit on the last digit. Arm observation
                # first, so the response is captured and no second submit is sent.
                await prepare()
                try:
                    await asyncio.wait_for(submitted.wait(), timeout=.4)
                except asyncio.TimeoutError:
                    await submit(page, field)
            else:
                await submit(page, field)
        response = await pending.value
        if response.headers.get("cf-mitigated") == "challenge":
            raise RegistrationError("网站要求完成真人验证。当前任务和后续队列已暂停，已有资料已保存。", status="needs_verification", stage="website_verification")
        if not 200 <= response.status < 300:
            try:
                data = await asyncio.wait_for(response.json(), timeout=8)
            except Exception:
                data = None
            raise _service_error(response.status, data, stage=stage)
        # Navigation can destroy the old document before its response body is
        # readable. Final success still requires a fresh, matching account session.
        return {}
    except BrowserTimeout:
        raise RegistrationError("提交后没有取得可核对的响应，已保存原任务，避免重复创建。", stage=stage) from None
    finally:
        if prepare is not None:
            page.remove_listener("request", request_seen)


def checked_page_url(page):
    try:
        parsed = urlsplit(page.url)
        valid = (parsed.scheme == "https" and parsed.hostname in _HOSTS and parsed.port in (None, 443)
                 and parsed.username is None and parsed.password is None)
    except ValueError:
        valid = False
    if not valid:
        raise RegistrationError("页面跳转到了预期官网之外，已停止填写账号资料。", stage="page")
    return parsed


def navigation_interrupted(error):
    return any(text in str(error) for text in (
        "Execution context was destroyed", "Cannot find context with specified id",
        "most likely because of a navigation",
    ))


async def page_json(page, path, *, method="GET", body=None, token=None, session_probe=False):
    if session_probe and (path != "/api/auth/session" or method != "GET" or body is not None or token is not None):
        raise ValueError("Only the read-only session probe may wait across authentication navigation")
    parsed = checked_page_url(page)
    if parsed.hostname != "chatgpt.com":
        if session_probe:
            return None
        raise RegistrationError("当前页面尚未回到 ChatGPT，账号会话未确认。", stage="session")
    document_url = page.url
    try:
        result = await asyncio.wait_for(page.evaluate("""async ({path, method, body, token}) => {
      if (location.origin !== 'https://chatgpt.com') return {originChanged:true};
      const headers = {'Content-Type':'application/json'};
      if (token) headers.Authorization = 'Bearer ' + token;
      const response = await fetch(path, {method, headers, credentials:'same-origin', redirect:'error',
        ...(body === null ? {} : {body:JSON.stringify(body)})});
      let data = null; try { data = await response.json(); } catch {}
      return {status:response.status, challenge:response.headers.get('cf-mitigated') === 'challenge', data};
    }""", {"path": path, "method": method, "body": body, "token": token}), timeout=18)
    except BrowserError as error:
        if session_probe and not page.is_closed() and (page.url != document_url or navigation_interrupted(error)):
            checked_page_url(page)
            return None
        raise
    current = checked_page_url(page)
    if result.get("originChanged") or current.hostname != "chatgpt.com" or page.url != document_url:
        if session_probe:
            return None
        raise RegistrationError("操作期间页面发生跳转，当前步骤尚未确认，请从原任务继续。", stage="session")
    if result.get("challenge"):
        raise RegistrationError("网站要求真人验证，当前步骤已暂停并保留资料。", status="needs_verification", stage="session")
    return result


async def session_for(page, email):
    result = await page_json(page, "/api/auth/session", session_probe=True)
    if result is None:
        return None
    data = result.get("data")
    if result["status"] != 200 or not isinstance(data, dict) or not data.get("accessToken"):
        return None
    if str(data.get("user", {}).get("email", "")).casefold() != email.casefold():
        raise RegistrationError("浏览器登录的邮箱与任务不一致，已停止操作。", stage="session")
    return data


async def fill_profile(page, profile):
    if name_error := profile_name_error(profile.get("name")):
        raise RegistrationError(name_error, status="needs_info", stage="profile")
    if not profile.get("birthdate"):
        raise RegistrationError("本条任务的注册资料尚未保存完整，请从原任务继续以自动补齐。", stage="profile")
    name = await fill_profile_fields(page, profile)
    await submit_observed(page, name, "/api/accounts/create_account", stage="profile")


async def website_verification_visible(page, text, trace=None):
    if _CHALLENGE.search(text) or (trace and trace.document_challenged(page)):
        return True
    frames = page.locator("iframe")
    for index in range(min(await frames.count(), 20)):
        frame = frames.nth(index)
        if not await frame.is_visible():
            continue
        if not await frame.evaluate("""element => {
            for (let node = element; node; node = node.parentElement) {
                if (Number(getComputedStyle(node).opacity) === 0) return false;
            }
            return true;
        }"""):
            continue
        source = await frame.get_attribute("src") or ""
        title = await frame.get_attribute("title") or ""
        if (urlsplit(source).hostname == "challenges.cloudflare.com"
                or re.search(r"cloudflare|security challenge|安全验证|安全驗證", title, re.I)):
            return True
    return False


async def registration_step_visible(page):
    parsed = checked_page_url(page)
    # A transient blank document or an API response is not a completed challenge.
    if parsed.path.startswith("/api/"):
        return False
    if parsed.hostname == "chatgpt.com":
        selector = '#prompt-textarea, [data-testid="profile-button"]'
    else:
        selector = ', '.join((EMAIL_SELECTOR, 'input[type="password"]', CODE_SELECTOR, SPLIT_CODE_SELECTOR, NAME_SELECTOR))
    return await visible(page, selector) is not None


async def drive(page, task, mailbox, progress, checkpoint, stopped, *, signup, verify=False, timeout=360, verification_timeout=300, trace=None, email_login=False, existing_account=False):
    state = task["checkpoint"]
    baseline = await mailbox.baseline()
    progress("opening", "正在通过邮件验证码登录已注册账号。" if email_login else "正在打开官网注册页面。" if signup else "正在使用保存的密码登录并核对账号。")
    if existing_account:
        try:
            authorize_url = await bootstrap_authorize_url(
                page, email=task["email"], device_id=str(uuid.uuid4()),
                logging_id=str(uuid.uuid4()), prepare_page=True, log=lambda _: None)
        except Exception:
            if trace and (trace.data.get("challenge_responses") or trace.data.get("website_verification_pending")):
                trace.data["website_verification_pending"] = True
                trace.save()
                raise RegistrationError("官网登录入口要求网站验证，尚未提交密码或修改账号。资料已保存。", status="needs_verification", stage="website_verification") from None
            raise
        entry = urlsplit(authorize_url)
        if entry.scheme != "https" or entry.hostname != "auth.openai.com":
            raise RegistrationError("官网登录初始化返回了非预期地址，未提交账号资料。", stage="login_entry")
        await page.goto(authorize_url, wait_until="domcontentloaded", timeout=40000)
    else:
        await page.goto("https://chatgpt.com/auth/login", wait_until="domcontentloaded", timeout=40000)
    deadline = time.monotonic() + timeout
    actions = set()
    onboarding = _OnboardingState()
    evidence = {"password_verified": False, "totp_verified": False, "email_verified": False}
    session_check_at = 0
    challenge_started = None
    challenge_elapsed = 0
    while time.monotonic() < deadline or challenge_started is not None:
        if stopped():
            raise RegistrationError("任务已暂停，已有资料已保存。", status="interrupted", stage="paused")
        if challenge_started is not None and challenge_elapsed + time.monotonic() - challenge_started >= verification_timeout:
            raise RegistrationError("Cloudflare 安全验证后仍未进入下一步登录或注册页面。已保存资料并暂停队列，账号尚未完成验证。", status="needs_verification", stage="website_verification")
        checked_page_url(page)
        document_url = page.url
        try:
            body = (await page.locator("body").inner_text(timeout=6000))[:18000]
            heading = " ".join(await page.locator('h1,h2,[role="heading"]').all_inner_texts())
        except BrowserError as error:
            if not page.is_closed() and (page.url != document_url or navigation_interrupted(error)):
                checked_page_url(page)
                continue
            raise
        parsed = checked_page_url(page)
        if page.url != document_url:
            continue
        try:
            challenge_visible = await website_verification_visible(page, heading + " " + body[:5000], trace)
        except BrowserError as error:
            if not page.is_closed() and (page.url != document_url or navigation_interrupted(error)):
                continue
            raise
        if page.url != document_url:
            continue
        if not challenge_visible:
            if re.search(r"account (?:has been )?(?:deactivated|deleted|suspended)|账号已(?:封禁|删除|停用)", body, re.I):
                raise RegistrationError("官网提示账号已停用、删除或封禁，任务停止。", stage="account")
            if re.search(r"too many (?:requests|attempts)|尝试次数过多|请求过于频繁", body, re.I):
                raise RegistrationError("官网提示尝试次数过多，已停止本条任务。", stage="rate_limit")
        next_step_visible = False
        if challenge_started is not None and not challenge_visible:
            try:
                next_step_visible = await registration_step_visible(page)
            except BrowserError as error:
                if not page.is_closed() and (page.url != document_url or navigation_interrupted(error)):
                    continue
                raise
            if page.url != document_url:
                continue
        if challenge_visible or (challenge_started is not None and not next_step_visible):
            now = time.monotonic()
            if challenge_started is None:
                challenge_started = now
                progress("website_verification", "官网要求 Cloudflare 安全验证。已保留当前窗口，等待你在浏览器完成；工具不会刷新页面、重发验证码或重开登录。")
                if trace:
                    trace.data["challenge_waits"] += 1
                    trace.data["website_verification_pending"] = True
                    trace.save()
            if challenge_elapsed + now - challenge_started >= verification_timeout:
                raise RegistrationError("Cloudflare 安全验证后仍未进入下一步登录或注册页面。已保存资料并暂停队列，工具没有主动刷新或重发验证码；账号尚未完成验证。", status="needs_verification", stage="website_verification")
            await asyncio.sleep(1)
            continue
        if challenge_started is not None:
            waited = time.monotonic() - challenge_started
            challenge_elapsed += waited
            deadline += waited
            challenge_started = None
            session_check_at = 0
            if trace:
                trace.data["website_verification_pending"] = False
                trace.save()
            progress("resuming", "官网已显示下一步登录或注册页面，正在沿用当前窗口继续。")
        if parsed.hostname == "chatgpt.com" and time.monotonic() >= session_check_at:
            session_check_at = time.monotonic() + 4
            session = await session_for(page, task["email"])
            if page.url != document_url:
                continue
            if session:
                if not state.get("password_registered") and not (existing_account and (evidence["email_verified"] or evidence["password_verified"])):
                    raise RegistrationError("取得了登录会话，但没有创建密码的确认记录。为避免修改已有账号，任务已停止。", stage="session")
                if verify and not (evidence["password_verified"] and evidence["totp_verified"]):
                    raise RegistrationError("本次登录未同时取得密码与 2FA 的验证证据，结果尚未确认。", stage="verification")
                await _advance_onboarding(page, onboarding, lambda _: None)
                return session, evidence
        key = parsed.path
        entry_page = parsed.hostname == "chatgpt.com" and key in ("/auth/login", "/")
        has_entry_field = await visible(page, EMAIL_SELECTOR + ', input[type="password"]') if entry_page else None
        signup_button = await named(page, _SIGNUP) if signup and entry_page and not has_entry_field else None
        if signup_button and "signup" not in actions:
            actions.add("signup")
            await signup_button.click(timeout=8000)
            await asyncio.sleep(.5)
            continue
        login_button = await named(page, _LOGIN) if not signup and entry_page and not has_entry_field else None
        if login_button and "login" not in actions:
            actions.add("login")
            await login_button.click(timeout=8000)
            await asyncio.sleep(.5)
            continue
        email = await visible(page, EMAIL_SELECTOR)
        if email and (key, "email") not in actions:
            progress("email", "正在填写邮箱。")
            await email.fill(task["email"])
            actions.add((key, "email"))
            await submit(page, email)
            await asyncio.sleep(.7)
            continue
        password_button = await named(page, _PASSWORD) if not email_login else None
        if password_button and (key, "password_button") not in actions:
            actions.add((key, "password_button"))
            await password_button.click(timeout=8000)
            await asyncio.sleep(.7)
            continue
        password = await visible(page, 'input[type="password"]')
        if password and (key, "password") not in actions:
            creating = "/create-account/" in key or "/signup" in key
            if existing_account and creating:
                raise RegistrationError("官网将此邮箱带到了注册页面。请确认账号已注册完成；本工具没有新建账号。", status="needs_info", stage="account_not_registered")
            if email_login:
                email_button = await named(page, _EMAIL_LOGIN)
                if not email_button:
                    raise RegistrationError("官网当前登录页没有提供邮件验证码入口，需要该账号原有的登录方式。尚未修改密码或 2FA。", status="needs_info", stage="email_login_unavailable")
                actions.add((key, "password"))
                await email_button.click(timeout=8000)
                await asyncio.sleep(.7)
                continue
            if creating and (not signup or state.get("registration_submitted")):
                raise RegistrationError("本条任务已有注册提交记录，但官网返回了创建密码页面。已停止，避免重复注册；保存的密码和进度未被覆盖。", status="needs_info", stage="registration_state")
            if not creating and signup and not state.get("registration_submitted"):
                raise RegistrationError("官网进入了已有账号的密码登录页。本条未新建账号，也未覆盖原密码。", stage="existing_account")
            progress("password", "正在设置并保存账号密码。" if creating else "正在验证保存的密码。")
            await password.fill(task["password"])
            actions.add((key, "password"))
            if creating:
                checkpoint({"registration_submitted": True})
                await submit_observed(page, password, "/api/accounts/user/register", stage="password", expected={"password": task["password"]})
                checkpoint({"password_registered": True})
            else:
                await submit_observed(page, password, "/api/accounts/password/verify", stage="password", expected={"password": task["password"]})
                evidence["password_verified"] = True
                if state.get("registration_submitted"):
                    checkpoint({"password_registered": True})
            await asyncio.sleep(.5)
            continue
        code = await code_fields(page)
        if code and (key, "code") not in actions:
            if "mfa" in key:
                enrollment = state.get("enrollment", {})
                if not enrollment.get("secret"):
                    raise RegistrationError("官网要求已有 2FA，此任务没有对应密钥。请使用已有账号功能。", stage="existing_account")
                progress("totp_login", "正在验证已保存的 2FA。")
                remaining = 30 - time.time() % 30
                if remaining < 6:
                    await asyncio.sleep(remaining + 1)
                value = pyotp.TOTP(enrollment["secret"]).now()
                await submit_observed(page, code.anchor, "/api/accounts/mfa/verify", stage="totp_login",
                                      expected={"type": "totp", "code": value}, prepare=lambda: code.fill(value))
                evidence["totp_verified"] = True
            else:
                progress("mailbox", "正在等待本次新邮件验证码，旧验证码不会提交。")
                value = await mailbox.wait_new(baseline, stopped)
                await submit_observed(page, code.anchor, "/api/accounts/email-otp/validate", stage="mailbox",
                                      expected={"code": value}, prepare=lambda: code.fill(value))
                evidence["email_verified"] = True
            actions.add((key, "code"))
            await asyncio.sleep(.7)
            continue
        name = await visible(page, NAME_SELECTOR)
        if (name or "/about-you" in key) and (key, "profile") not in actions:
            if existing_account:
                raise RegistrationError("官网仍要求完成注册资料，此账号尚未进入已注册状态。已保留任务，未设置密码或 2FA。", status="needs_info", stage="account_not_registered")
            progress("profile", "正在填写已保存的注册资料。")
            await fill_profile(page, task["profile"])
            actions.add((key, "profile"))
            await asyncio.sleep(.7)
            continue
        if await _advance_onboarding(page, onboarding, lambda _: None):
            progress("onboarding", "正在完成首次使用引导。")
        await asyncio.sleep(.5)
    raise RegistrationError("等待官网当前步骤完成超时，已保存进度；不会把超时当成成功。", stage="page_timeout")


async def enable_factor(page, task, checkpoint, progress):
    state = task["checkpoint"]
    enrollment = state.get("enrollment")
    session = await session_for(page, task["email"])
    if not session:
        raise RegistrationError("账号会话已失效，尚未设置 2FA。", stage="mfa")
    token = session["accessToken"]
    progress("mfa", "正在启用 2FA，并在激活前保存恢复资料。")
    if not enrollment:
        # A saved intent prevents a lost response from silently creating another factor.
        if state.get("enroll_submitted"):
            raise RegistrationError("上次已请求 2FA 密钥，但未取得完整回复。请检查账号安全设置后继续，避免覆盖未知状态。", status="needs_verification", stage="mfa")
        info = await page_json(page, "/backend-api/accounts/mfa_info", token=token)
        if info["status"] != 200 or not isinstance(info.get("data"), dict):
            raise _service_error(info["status"], info.get("data"), stage="mfa")
        if info["data"].get("mfa_enabled_v2") is True or info["data"].get("mfa_enabled") is True:
            raise RegistrationError("账号已启用 2FA，注册任务没有该密钥，不会覆盖已有绑定。", stage="mfa")
        checkpoint({"enroll_submitted": True})
        response = await page_json(page, "/backend-api/accounts/mfa/enroll", method="POST", body={"factor_type": "totp"}, token=token)
        data = response.get("data") or {}
        if response["status"] != 200 or not isinstance(data, dict):
            raise _service_error(response["status"], data, stage="mfa")
        secret = str(data.get("secret", "")).replace(" ", "").upper().rstrip("=")
        factor = data.get("factor", {})
        if not re.fullmatch(r"[A-Z2-7]{24,128}", secret) or not isinstance(factor, dict) or not factor.get("id") or not data.get("session_id"):
            raise RegistrationError("网站返回的 2FA 资料不完整，尚未激活。", stage="mfa")
        enrollment = {"secret": secret, "factor_id": factor["id"], "session_id": data["session_id"]}
        checkpoint({"enrollment": enrollment})
    if not state.get("mfa_activated"):
        remaining = 30 - time.time() % 30
        if remaining < 6:
            await asyncio.sleep(remaining + 1)
        response = await page_json(page, "/backend-api/accounts/mfa/user/activate_enrollment", method="POST",
            body={"factor_id": enrollment["factor_id"], "factor_type": "totp", "session_id": enrollment["session_id"],
                  "code": pyotp.TOTP(enrollment["secret"]).now()}, token=token)
        if response["status"] != 200 or isinstance(response.get("data"), dict) and response["data"].get("error"):
            # A timeout or ambiguous activation is resolved by a fresh login, not by enrolling again.
            raise _service_error(response["status"], response.get("data"), stage="mfa_activation")
        checkpoint({"mfa_activated": True})
    return enrollment["secret"]


async def run_registration(task, progress, checkpoint, stopped):
    checkpoint({"form_engine": "turb_playwright_v1"})
    mailbox = MailboxReader(task["inbox_url"])
    trace = RegistrationTrace(checkpoint)
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(channel="chrome", headless=False)
            try:
                context = await browser.new_context()
                page = await context.new_page()
                trace.attach(page)
                page.set_default_timeout(8000)
                already_enabled = task["checkpoint"].get("mfa_activated") is True
                _, evidence = await drive(page, task, mailbox, progress, checkpoint, stopped,
                    signup=not task["checkpoint"].get("registration_submitted"), verify=already_enabled, trace=trace)
                if already_enabled or (evidence["password_verified"] and evidence["totp_verified"]):
                    secret = task["checkpoint"]["enrollment"]["secret"]
                    checkpoint({"mfa_activated": True})
                else:
                    secret = await enable_factor(page, task, checkpoint, progress)
                    await context.close()
                    progress("verification", "2FA 已激活，正在用保存的密码和新密钥重新登录验证。")
                    context = await browser.new_context()
                    page = await context.new_page()
                    trace.attach(page)
                    page.set_default_timeout(8000)
                    _, evidence = await drive(page, task, mailbox, progress, checkpoint, stopped, signup=False, verify=True, trace=trace)
                return {"email": task["email"], "secret": secret, **evidence}
            finally:
                await browser.close()
    except RegistrationError:
        raise
    except Exception as error:
        reason = trace.failure(error)
        if trace.data.get("website_verification_pending"):
            if reason == "browser_closed":
                detail = "等待期间浏览器窗口或连接已关闭，关闭原因尚未确认。"
            elif isinstance(error, BrowserTimeout):
                detail = "等待期间浏览器读取页面超时。"
            elif reason == "network_error":
                detail = "等待期间发生网络连接错误。"
            else:
                detail = "等待期间浏览器发生异常。"
            raise RegistrationError("官网的 Cloudflare 真人验证尚未完成。" + detail + "当前任务和后续队列已暂停，已有资料已保存；尚未收到密码或 2FA 验证码错误的响应。", status="needs_verification", stage="website_verification") from None
        if isinstance(error, BrowserTimeout):
            raise RegistrationError("浏览器等待页面响应超时，已保留本条任务的资料。", stage="browser") from None
        if reason == "browser_closed":
            raise RegistrationError("注册浏览器窗口已关闭，流程已停止。已保存密码和当前进度，请从原任务继续。", status="interrupted", stage="browser_closed") from None
        if reason == "network_error":
            raise RegistrationError("浏览器连接官网时发生网络错误，已保存进度；账号尚未验证成功。", stage="network") from None
        raise RegistrationError("浏览器或网络步骤未完成，请核对本机 Chrome 和网络后从原任务继续。", stage="browser") from None
    finally:
        await mailbox.close()
