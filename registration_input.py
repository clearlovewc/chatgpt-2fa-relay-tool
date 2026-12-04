"""Validate pasted registration preparation records without opening mailbox links."""

import re
from urllib.parse import urlsplit


MAX_ROWS = 100
MAX_INPUT_BYTES = 256 * 1024
MAX_URL_LENGTH = 4096
_SEPARATOR = "----"
_DOMAIN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_EMAIL = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_\x60{|}~-]{1,64}@"
    rf"{_DOMAIN_LABEL}(?:\.{_DOMAIN_LABEL})+"
)
_INVALID_URL_CHAR = re.compile(r"[\s\\\x00-\x1f\x7f-\x9f]")


def _valid_mailbox_url(value: str) -> bool:
    if not value or len(value) > MAX_URL_LENGTH or _INVALID_URL_CHAR.search(value):
        return False
    try:
        parts = urlsplit(value)
        port = parts.port
        return (
            parts.scheme in {"http", "https"}
            and bool(parts.hostname)
            and "@" not in parts.netloc
            and not any(character in parts.netloc for character in '<>"')
            and (port is None or port > 0)
        )
    except ValueError:
        return False


def parse_lines(
    text: str,
) -> tuple[list[dict[str, str | int]], list[dict[str, str | int]]]:
    """Return usable records and diagnostics. Line zero denotes a whole-input error."""
    try:
        if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
            return [], [{"line_number": 0, "message": "输入不能超过 256 KiB。"}]
    except UnicodeEncodeError:
        return [], [{"line_number": 0, "message": "输入包含无效字符。"}]

    lines = [
        (number, line) for number, line in enumerate(text.replace("\r\n", "\n").split("\n"), 1)
        if line.strip()
    ]
    if len(lines) > MAX_ROWS:
        return [], [{"line_number": lines[MAX_ROWS][0], "message": "一次最多输入 100 条资料。"}]

    entries = []
    issues = []
    seen = {}
    for number, line in lines:
        # A mailbox name and a signed URL can both contain a run of hyphens.
        separator = line.find(_SEPARATOR, line.find("@") + 1)
        if separator < 0:
            issues.append({"line_number": number, "message": "请使用“邮箱----URL”格式。"})
            continue
        email = line[:separator].strip()
        inbox_url = line[separator + len(_SEPARATOR):].strip(" ")
        local_part = email.split("@", 1)[0]
        if (
            len(email) > 254
            or not _EMAIL.fullmatch(email)
            or local_part.startswith(".")
            or local_part.endswith(".")
            or ".." in local_part
        ):
            issues.append({"line_number": number, "message": "请输入有效的邮箱地址。"})
            continue
        if not _valid_mailbox_url(inbox_url):
            issues.append({
                "line_number": number,
                "message": "请输入有效的 HTTP(S) 收件箱网址，长度不超过 4096 字符，且不含登录凭据。",
            })
            continue
        key = email.lower()
        if key in seen:
            issues.append({"line_number": number, "message": f"邮箱与第 {seen[key]} 行重复。"})
            continue
        seen[key] = number
        entries.append({"email": email, "inbox_url": inbox_url, "line_number": number})
    return entries, issues
