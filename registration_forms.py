"""Ordinary form steps adapted from Turb GPT Free Register (MIT).

Source: core/roxy_registration.py, _submit_nearest_form_for_active_input,
_type_otp and _complete_profile_page. See third_party/turb_registration/LICENSE.
This adapter uses the application's existing Playwright browser and checkpoints.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
import re

from registration_mail import RegistrationError
from registration_profile import age_on, shanghai_today


EMAIL_SELECTOR = 'input[type="email"], input[name="email"], input[name="username"]'
NAME_SELECTOR = ('input[name="name"], input[name="fullName"], input[name="full_name"], '
                 'input[autocomplete="name"]')
CODE_SELECTOR = ('input[autocomplete="one-time-code"], input[name="code"], input[name="otp"], '
                 'input[inputmode="numeric"][maxlength="6"]')
SPLIT_CODE_SELECTOR = ('input[maxlength="1"][inputmode="numeric"], '
                       'input[maxlength="1"][autocomplete="one-time-code"], '
                       'input[maxlength="1"][name^="code"], input[maxlength="1"][name^="otp"]')


async def visible(scope, selector):
    locator = scope.locator(selector)
    for index in range(min(await locator.count(), 32)):
        item = locator.nth(index)
        if await item.is_visible() and await item.is_enabled():
            return item
    return None


# Preserve the reference's form ownership and provider exclusion. Return only
# the chosen element, never input values, callback URLs or diagnostic snapshots.
_SUBMIT_TARGET = r"""input => {
    const form = input.form || input.closest('form');
    if (!form) return null;
    const visible = el => !!(el && (el.offsetWidth || el.offsetHeight || el.getClientRects().length))
      && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none'
      && !el.disabled && el.getAttribute('aria-disabled') !== 'true';
    const bad = /google|apple|microsoft|github|facebook|saml|sso|oauth|social|oidc|idp|provider|resend|cancel|back/;
    const attrText = el => {
      const own = [el.id, el.name, el.type, el.getAttribute('data-testid'),
        el.getAttribute('data-provider'), el.getAttribute('data-auth-provider'),
        el.getAttribute('aria-label'), el.getAttribute('formaction'), el.value,
        el.textContent].filter(Boolean).join(' ');
      const desc = [...el.querySelectorAll('img,svg,use,[aria-label],[data-provider]')]
        .map(x => [x.getAttribute('alt'), x.getAttribute('src'), x.getAttribute('href'),
          x.getAttribute('aria-label'), x.getAttribute('data-provider')].filter(Boolean).join(' ')).join(' ');
      return `${own} ${desc}`.toLowerCase();
    };
    const candidates = [...form.elements].filter(el =>
      el.form === form && /^(BUTTON|INPUT)$/.test(el.tagName) && visible(el) && !bad.test(attrText(el)))
      .filter(el => el.type === 'submit' || (el.type === 'button' &&
        /^(continue|next|verify|submit|继续|繼續|下一步|验证|驗證|提交|続行)$/i.test((el.textContent || el.value || '').trim())))
      .map(el => ({el, score: (el.type === 'submit' ? 100 : 0) +
        (/\bbtn-primary\b|\b_primary_|\bw-full\b/.test(String(el.className)) ? 1000 : 0)}))
      .sort((a,b) => b.score - a.score);
    if (!candidates.length || (candidates[1] && candidates[0].score === candidates[1].score)) return null;
    return candidates[0].el;
}"""


async def submit_form(page, field):
    if field is None:
        raise RegistrationError("当前步骤未找到输入框，尚未提交资料。", stage="page")
    handle = await field.evaluate_handle(_SUBMIT_TARGET)
    try:
        button = handle.as_element()
        if button is None:
            raise RegistrationError("当前输入框所属表单没有明确的继续按钮，已保存进度；没有点击其他登录方式。", stage="page")
        await button.click(timeout=8000)
    finally:
        await handle.dispose()


@dataclass
class CodeFields:
    fields: list

    @property
    def anchor(self):
        return self.fields[0]

    async def fill(self, value):
        if not re.fullmatch(r"\d{6}", value):
            raise RegistrationError("验证码必须为六位数字。", stage="mailbox")
        if len(self.fields) == 1:
            await self.anchor.fill(value)
        else:
            for field, digit in zip(self.fields, value):
                await field.fill(digit)


async def code_fields(page):
    candidates = page.locator(CODE_SELECTOR)
    for index in range(min(await candidates.count(), 12)):
        item = candidates.nth(index)
        if await item.is_visible() and await item.is_enabled() and await item.get_attribute("maxlength") != "1":
            return CodeFields([item])
    candidates = page.locator(SPLIT_CODE_SELECTOR)
    fields = []
    for index in range(min(await candidates.count(), 24)):
        item = candidates.nth(index)
        if await item.is_visible() and await item.is_enabled():
            fields.append(item)
    if len(fields) == 6:
        first = await fields[0].element_handle()
        try:
            if all([await item.evaluate("(el, first) => el.form !== null && el.form === first.form", first)
                    for item in fields]):
                return CodeFields(fields)
        finally:
            await first.dispose()
    return None


async def fill_profile_fields(page, profile):
    name = await visible(page, NAME_SELECTOR)
    if name is None:
        raise RegistrationError("资料页尚未找到姓名输入框，未提交不完整资料。", status="needs_info", stage="profile")
    await name.fill(profile["name"])
    born = date.fromisoformat(profile["birthdate"])
    birthday = await visible(page, 'input[type="date"], input[name="birthdate"], input[name="birthday"]')
    if birthday:
        await birthday.fill(born.isoformat())
        return name
    age = await visible(page, 'input[name="age"]')
    if age:
        await age.fill(str(age_on(born, shanghai_today())))
        return name
    filled = 0
    for pattern, value in ((r"month|月份|月", born.month), (r"day|日期|日", born.day), (r"year|年份|年", born.year)):
        fields = page.get_by_role("spinbutton", name=re.compile(pattern, re.I))
        if await fields.count() == 1 and await fields.is_visible() and await fields.is_enabled():
            await fields.fill(str(value))
            filled += 1
    if filled != 3:
        raise RegistrationError("出生日期控件格式暂未识别，资料已保存，账号尚未标记完成。", status="needs_info", stage="profile")
    return name
