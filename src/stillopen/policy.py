"""The few questions about policies that decide whether a door is open."""

import json
from datetime import datetime
from typing import Any, Literal
from urllib.parse import unquote

from stillopen.logs import identity_in, when

DENY_ALL = ":iam::aws:policy/AWSDenyAll"  # the start differs in China and GovCloud


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else [] if value is None else [value]


def statements(document: object) -> list[dict[str, Any]]:
    if isinstance(document, str):
        text = document if document.lstrip().startswith("{") else unquote(document)
        try:
            document = json.loads(text)
        except ValueError:
            return []
    if not isinstance(document, dict):
        return []
    return [item for item in _list(document.get("Statement")) if isinstance(item, dict)]


def trusted(document: object) -> set[str]:
    """Everybody whom a trust policy lets in. Services are left out: nobody can log in as one."""
    found: set[str] = set()
    for statement in statements(document):
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal", "*")  # without one there is NotPrincipal: everybody but a few
        if isinstance(principal, dict):
            for kind in ("AWS", "Federated"):
                found.update(_principal(str(name)) for name in _list(principal.get(kind)))
        else:
            found.add("*")
    return found


def _principal(name: str) -> str:
    """An account can be written as a number or as its root. Both mean the same."""
    return f"arn:aws:iam::{name}:root" if name.isdigit() else name


def account_of(principal: str) -> str:
    parts = principal.split(":")
    return parts[4] if len(parts) > 5 else ""


def lets_in(principal: str, account: str, arn: str) -> bool:
    """Is a caller, given by account and ARN, covered by a principal of a trust policy?"""
    if principal == "*":
        return True
    if account_of(principal) != account:
        return False
    named, caller = identity_in(principal), identity_in(arn)
    return principal.endswith(":root") or not arn or named == caller


def denies(document: object) -> Literal["everything"] | datetime | None:
    """Does the policy shut an identity out?

    Either completely, or only sessions issued before a moment, which is how AWS revokes sessions.
    A deny with any other condition is not counted, because it may leave a way in.
    """
    before: datetime | None = None
    for statement in statements(document):
        everything = "*" in _list(statement.get("Action")) and "*" in _list(statement.get("Resource"))
        if statement.get("Effect") != "Deny" or not everything:
            continue
        condition = statement.get("Condition")
        if not condition:
            return "everything"
        if isinstance(condition, dict) and list(condition) == ["DateLessThan"]:
            test = condition["DateLessThan"]
            if isinstance(test, dict) and [name.lower() for name in test] == ["aws:tokenissuetime"]:
                moment = when(_list(next(iter(test.values())))[0])
                if moment and (before is None or moment > before):
                    before = moment
    return before


def grants(document: object) -> bool:
    return any(statement.get("Effect") == "Allow" for statement in statements(document))
