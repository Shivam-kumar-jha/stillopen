"""Say it so that somebody can act on it at three in the morning."""

from datetime import datetime
from typing import Any

from stillopen.logs import Event
from stillopen.trace import INSIDE, Door, Trace, aws

NOW = "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
REVOKE = (
    '\'{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*",'
    '"Condition":{"DateLessThan":{"aws:TokenIssueTime":"\'' + NOW + "'\"}}}]}'"
)


def clean(text: object) -> str:
    """Names in a log can hold control characters, and a terminal would obey them."""
    return "".join(letter if letter.isprintable() else "?" for letter in str(text))


def moment(time: datetime) -> str:
    return f"{time:%Y-%m-%d %H:%M:%S}"


def title(door: Door) -> str:
    of = f" of {door.owner}" if door.owner else ""
    who = " and ".join(sorted("anybody" if item == "*" else item for item in door.principals))
    match door.kind:
        case "key":
            return f"access key {door.name}{of}"
        case "password":
            return f"console password{of}"
        case "session":
            return f"session {door.name}{of}"
        case "trust":
            return f"{door.owner} lets in {who}"
        case "instance":
            return f"machine {door.name}{f' with the {door.owner}' if door.owner else ''}"
        case "function":
            new = "made by the attacker" if door.opened.name == "CreateFunction" else "runs code of the attacker"
            return f"Lambda function {door.name}{f' with the {door.owner}' if door.owner else ''} {new}"
        case "layers":
            return f"Lambda function {door.name}{f' with the {door.owner}' if door.owner else ''} loads {who}"
        case "permission":
            return f"Lambda function {door.name} can be called by {who}"
        case "url":
            return f"Lambda function {door.name} has a public address"
        case "provider":
            return f"identity provider {door.name}"


def advice(door: Door) -> str:
    """Where one command is not the answer, because the machine or function is yours."""
    if door.kind == "instance" and door.check:
        return "cut it off from the network, take a snapshot for the investigation, and build it anew"
    if door.kind == "function" and door.opened.name != "CreateFunction":
        return "deploy your own code again"
    if door.kind == "layers":
        return "set the layers of the function back to your own"
    if door.kind == "session" and door.owner and door.owner.kind == "role":
        return "this ends every session that the role has now, also those of your own people and programs"
    return ""


def fix(door: Door) -> str:
    name = door.owner.name if door.owner else ""
    function = door.name.split(" ")[0]
    match door.kind:
        case "key":
            user = ("--user-name", name) if door.owner and door.owner.kind == "user" else ()
            return aws("iam", "delete-access-key", *user, "--access-key-id", door.name)
        case "password":
            return aws("iam", "delete-login-profile", "--user-name", name)
        case "session":
            if not door.owner or door.owner.kind == "root":
                return ""
            kind = door.owner.kind
            policy = ("--policy-name", "AWSRevokeOlderSessions", "--policy-document")
            return aws("iam", f"put-{kind}-policy", f"--{kind}-name", name, *policy) + " " + REVOKE
        case "trust":
            new = ("--policy-document", "file://trust-policy-without-them.json")
            return aws("iam", "update-assume-role-policy", "--role-name", name, *new)
        case "instance":
            return "" if door.check else aws("ec2", "terminate-instances", "--instance-ids", door.name)
        case "layers":
            return ""
        case "function":
            if door.opened.name != "CreateFunction":
                return ""
            return aws("lambda", "delete-function", "--function-name", function)
        case "permission":
            statement = door.name.split("(", 1)[-1].rstrip(")")
            return aws("lambda", "remove-permission", "--function-name", function, "--statement-id", statement)
        case "url":
            return aws("lambda", "delete-function-url-config", "--function-name", function)
        case "provider":
            if ":rolesanywhere:" in door.name:
                return aws("rolesanywhere", "delete-trust-anchor", "--trust-anchor-id", door.name.rsplit("/", 1)[-1])
            if ":saml-provider/" in door.name:
                return aws("iam", "delete-saml-provider", "--saml-provider-arn", door.name)
            return aws("iam", "delete-open-id-connect-provider", "--open-id-connect-provider-arn", door.name)


def way(door: Door) -> str:
    """How the attacker got there, from the leaked key on."""
    steps: list[str] = []
    at: Door | None = door.through
    while at and len(steps) < 20:
        steps.append(at.name)
        at = at.through
    return " > ".join(reversed(steps))


def used(door: Door) -> str:
    if door.kind not in ("key", "session"):
        return ""
    if not door.last:
        return "never used so far"
    times = "once" if door.uses == 1 else f"{door.uses} times"
    return f"used {times}, last {moment(door.last.time)}"


def sentences(door: Door) -> list[str]:
    result = []
    if door.through:
        result.append(f"{moment(door.opened.time)}  {door.opened.name}, by way of {way(door)}")
        if not door.sure:
            result.append("likely, not certain: the attacker had access to it, and the log does not say who used it")
    if text := used(door):
        result.append(text)
    if door.expires:
        result.append(f"runs out {moment(door.expires)}")
    if door.owner and door.owner.kind == "root":
        result.append("Nothing can take rights away from the root user. A session of it ends only when it runs out.")
    if door.check:
        result.append(door.check)
    return result


def text(trace: Trace, count: int) -> str:
    lines: list[str] = []
    groups: dict[str, list[Door]] = {}
    for door in trace.doors.values():
        groups.setdefault(trace.status(door), []).append(door)
    leaked = [door for door in trace.doors.values() if door.name in trace.leaked]
    for door in leaked:
        lines.append(f"Leaked: {title(door)}, {used(door)}.")
    lines += [f"{count} events read. This is how it stands on {moment(trace.now)} UTC.", ""]

    shown: set[str] = set()
    for status, heading in (("open", "STILL OPEN"), ("check", "LOOK AT IT YOURSELF")):
        if doors := groups.get(status):
            lines.append(f"{heading} ({len(doors)})")
            for door in doors:
                lines += ["", f"  {title(door)}", *(f"    {line}" for line in sentences(door))]
                command = fix(door)
                if door.check == INSIDE:
                    continue
                if command and command in shown:
                    lines.append("    close it: the same command as before")
                elif command:
                    shown.add(command)
                    lines.append(f"    close it: {command}")
                if text := advice(door):
                    lines.append(f"    {'note' if command else 'close it'}: {text}")
            lines.append("")
    if not groups.get("open"):
        lines += ["Nothing that this log shows is still open.", ""]

    if shut := groups.get("closed"):
        lines.append(f"Closed ({len(shut)})")
        for door in shut:
            if door.closed:
                lines.append(f"  {title(door)}: {door.closed.name}, {moment(door.closed.time)}")
        lines.append("")
    if blocked := groups.get("blocked"):
        lines.append(f"Exists, but a policy denies everything. It opens again if that policy goes ({len(blocked)})")
        for door in blocked:
            if event := trace.blocked(door):
                lines.append(f"  {title(door)}: {event.name}, {moment(event.time)}")
        lines.append("")
    if over := groups.get("expired"):
        lines += [f"Run out by themselves ({len(over)})", *_some([f"  {title(door)}" for door in over]), ""]

    left = [change for change in trace.changes.values() if not change.undone]
    if left:
        lines.append(f"Changes that are still in place ({len(left)})")
        for change in left:
            lines.append(f"  {moment(change.made.time)}  {change.text}")
            lines += [f"    undo it: {change.undo}"] if change.undo else []
        lines.append("")
    if trace.secrets:
        lines.append(f"Secrets that were read, and have to be replaced ({len(trace.secrets)})")
        lines += _some([f"  {moment(event.time)}  {name}" for name, event in trace.secrets.items()])
        lines.append("")
    if trace.not_understood:
        lines.append("Other changes with the attacker's access. This tool does not follow them, so look at them too")
        lines += _some([f"  {name}, {_times(number)}" for name, number in trace.not_understood.most_common()])
        lines.append("")
    if trace.logging:
        lines.append("The logging itself was changed, so events may be missing")
        lines += [_who_did(event) for event in trace.logging]
        lines.append("")
    lines += trace.notes
    return "\n".join(clean(line) for line in lines).rstrip() + "\n"


def _some(lines: list[str], most: int = 12) -> list[str]:
    if len(lines) <= most:
        return lines
    return [*lines[: most - 1], f"  and {len(lines) - most + 1} more. --json has them all"]


def _times(number: int) -> str:
    return "once" if number == 1 else f"{number} times"


def _who_did(event: Event) -> str:
    return f"  {moment(event.time)}  {event.name}, by {event.arn or event.service or 'somebody'}"


def data(trace: Trace, count: int) -> dict[str, Any]:
    return {
        "as_of": trace.now.isoformat(),
        "events": count,
        "doors": [
            {
                "status": trace.status(door),
                "kind": door.kind,
                "name": door.name,
                "account": door.account,
                "owner": str(door.owner) if door.owner else None,
                "principals": sorted(door.principals),
                "opened": door.opened.time.isoformat(),
                "opened_by_event": door.opened.id,
                "way": way(door),
                "certain": door.sure,
                "uses": door.uses,
                "last_used": door.last.time.isoformat() if door.last else None,
                "expires": door.expires.isoformat() if door.expires else None,
                "closed_by_event": event.id if (event := door.closed or trace.blocked(door)) else None,
                "check": door.check or None,
                "close_with": fix(door) or None,
                "advice": advice(door) or None,
            }
            for door in trace.doors.values()
        ],
        "changes": [
            {
                "text": change.text,
                "made": change.made.time.isoformat(),
                "event": change.made.id,
                "undone_by_event": change.undone.id if change.undone else None,
                "undo_with": change.undo or None,
            }
            for change in trace.changes.values()
        ],
        "secrets_read": {name: event.time.isoformat() for name, event in trace.secrets.items()},
        "other_changes": dict(trace.not_understood),
        "refused": dict(trace.refused),
        "logging_changed": [event.id for event in trace.logging],
    }
