"""Read only the supplied mailbox page, without exposing its contents in errors."""
from __future__ import annotations

import asyncio
import hashlib
import json
from html.parser import HTMLParser
import re
import time

import httpx


class RegistrationError(Exception):
    def __init__(self, message, *, status="failed", stage="failed"):
        super().__init__(message)
        self.message, self.status, self.stage = message, status, stage


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.hidden = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden - 1)
        elif not self.hidden:
            self.parts.append(" ")

    def handle_data(self, text):
        if not self.hidden:
            self.parts.append(text)


def codes_from_text(value: str) -> set[str]:
    try:
        payload = json.loads(value)
    except (ValueError, TypeError):
        payload = None
    if isinstance(payload, dict) and "data" in payload:
        # Receiver APIs wrap the OTP in data.code; the outer code is an API status.
        if payload.get("success") is False or payload.get("error"):
            return set()
        status = payload.get("code", payload.get("status"))
        if isinstance(status, int) and (status < 0 or status >= 400):
            return set()
        success = (payload.get("success") is True or status in (0, 200, "0", "200")
                   or str(payload.get("message", "")).casefold() in ("ok", "success", "成功", "获取成功"))
        if not success:
            return set()
        data = payload["data"]
        if isinstance(data, dict):
            candidates = [data.get(key) for key in ("code", "otp", "verification_code") if key in data]
            return {str(code) for code in candidates if re.fullmatch(r"[0-9]{6}", str(code))}
        if isinstance(data, str):
            return codes_from_text(data)
        return set()
    parser = _Text()
    parser.feed(value)
    text = " ".join(" ".join(parser.parts).split())
    if re.fullmatch(r"\d{6}", text, re.ASCII):
        return {text}
    if not re.search(r"verification|verify|one.time|security code|login code|验证码|驗證碼|验证代码|驗證代碼|OpenAI|ChatGPT", text, re.I):
        return set()
    return set(re.findall(r"(?<![\dA-Za-z])([0-9]{6})(?![\dA-Za-z])", text))


def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class MailboxReader:
    def __init__(self, url, *, transport=None, interval=3, timeout=150):
        self.url, self.interval, self.timeout = url, interval, timeout
        self.client = httpx.AsyncClient(timeout=12, follow_redirects=False, transport=transport)

    async def close(self):
        await self.client.aclose()

    async def read(self):
        try:
            async with self.client.stream("GET", self.url, headers={"Cache-Control": "no-cache", "Accept": "text/plain,text/html,application/json"}) as response:
                if response.status_code != 200:
                    raise RegistrationError(f"接码地址返回 HTTP {response.status_code}，尚未取得本次验证码。", stage="mailbox")
                chunks, size = [], 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > 512 * 1024:
                        raise RegistrationError("接码地址返回内容超过 512 KiB，请使用直接显示验证码或单封邮件正文的地址。", stage="mailbox")
                    chunks.append(chunk)
                raw = b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")
        except httpx.HTTPError:
            raise RegistrationError("接码地址连接失败或超时，请核对该地址是否能直接显示验证码或邮件正文。", stage="mailbox") from None
        return {"digest": fingerprint(raw), "codes": codes_from_text(raw)}

    async def baseline(self):
        current = await self.read()
        return {"digest": current["digest"], "codes": [fingerprint(code) for code in current["codes"]]}

    async def wait_new(self, baseline, stopped):
        deadline = time.monotonic() + self.timeout
        old = set(baseline.get("codes", []))
        while time.monotonic() < deadline:
            if stopped():
                raise RegistrationError("任务已暂停，已保存完成的步骤。", status="interrupted", stage="mailbox")
            current = await self.read()
            fresh = {code for code in current["codes"] if fingerprint(code) not in old}
            if current["digest"] != baseline.get("digest") and len(fresh) == 1:
                return next(iter(fresh))
            await asyncio.sleep(self.interval)
        raise RegistrationError("等待新邮件验证码超时。旧验证码不会重复提交；邮件中出现多个候选码时也不会猜选。", stage="mailbox")
