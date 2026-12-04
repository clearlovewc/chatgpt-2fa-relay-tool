"""Generate task-owned signup aliases and birthdays once, before browser work."""
from __future__ import annotations

import calendar
from datetime import date, datetime, timedelta, timezone
import secrets


def shanghai_today():
    return datetime.now(timezone(timedelta(hours=8))).date()


def age_on(born, today):
    return today.year - born.year - ((today.month, today.day) < (born.month, born.day))


def birthday_bounds(today):
    def years_before(years):
        year = today.year - years
        return date(year, today.month, min(today.day, calendar.monthrange(year, today.month)[1]))

    # Birthdays on the 55-year boundary are excluded; the 21-year boundary is inclusive.
    return years_before(55) + timedelta(days=1), years_before(21)


def profile_name_error(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 100:
        return "请填写有效的姓名。"
    if any(char.isdigit() or char.isspace() for char in value):
        return "姓名不能包含数字或空格。"
    if any(ord(char) < 32 for char in value):
        return "请填写有效的姓名。"
    return None


def complete_profile(value=None, *, today=None):
    profile = dict(value or {})
    if not profile.get("name"):
        profile["name"] = secrets.choice(("Amber", "Cedar", "River", "Sky", "Robin", "Sage")) + secrets.choice(("Willow", "Meadow", "Brook", "Reed", "Vale", "Forest"))
    elif isinstance(profile["name"], str):
        # Older unfinished tasks keep their alias, removing only disallowed characters.
        profile["name"] = "".join(char for char in profile["name"] if not (char.isdigit() or char.isspace()))
    if name_error := profile_name_error(profile["name"]):
        raise ValueError(name_error)
    if not profile.get("birthdate"):
        first, last = birthday_bounds(today or shanghai_today())
        profile["birthdate"] = (first + timedelta(days=secrets.randbelow((last - first).days + 1))).isoformat()
    return profile
