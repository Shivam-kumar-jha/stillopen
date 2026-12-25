"""Read CloudTrail events, in every shape people usually have them in."""

import gzip
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

# Lambda puts the version of its API into the name: AddPermission20150331v2.
VERSION = re.compile(r"20\d{6}(v\d+)?$")
SUFFIXES = (".json", ".jsonl", ".ndjson", ".json.gz")


class Who(NamedTuple):
    """An identity in an account. The kind is user, role, group or root."""

    account: str
    kind: str
    name: str

    def __str__(self) -> str:
        return "the root user" if self.kind == "root" else f"{self.kind} {self.name}"


@dataclass(slots=True)
class Event:
    time: datetime
    source: str
    """The service that was called, such as iam."""
    name: str
    account: str
    who: Who | None
    """The user or role behind the call. A session of a role belongs to the role."""
    arn: str
    key: str
    """The access key ID that signed the call."""
    session_start: datetime | None
    console: bool
    caller_account: str
    service: str
    """The AWS service that made the call, such as ec2.amazonaws.com."""
    ip: str
    error: str
    read_only: bool
    request: dict[str, Any]
    response: dict[str, Any]
    id: str


def when(text: object) -> datetime | None:
    """CloudTrail writes times in several ways, all of them in UTC."""
    if isinstance(text, int | float):
        return datetime.fromtimestamp(text, UTC)
    if not isinstance(text, str) or not text:
        return None
    try:
        found = datetime.fromisoformat(text)
    except ValueError:
        # "Jul 31, 2024, 8:07:33 PM". Newer Java puts a narrow space before PM, and drops the second comma.
        plain = re.sub(r"[\s,]+", " ", text).strip()
        try:
            found = datetime.strptime(plain, "%b %d %Y %I:%M:%S %p")
        except ValueError:
            return None
    return found if found.tzinfo else found.replace(tzinfo=UTC)


def identity_in(arn: str) -> Who | None:
    """The user or role that an ARN names. For a session that is the role."""
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return None
    account, rest = parts[4], parts[5]
    kind, _, name = rest.partition("/")
    if rest == "root":
        return Who(account, "root", "root")
    if kind == "assumed-role":
        return Who(account, "role", name.split("/")[0])
    if kind in ("user", "role", "group"):
        return Who(account, kind, name.rsplit("/", 1)[-1])
    return None


def fields(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _identity(user: dict[str, Any]) -> Who | None:
    issuer = fields(fields(user.get("sessionContext")).get("sessionIssuer"))
    # For a role, and for a federated user, the issuer is the identity whose rights count.
    return identity_in(str(issuer.get("arn") or "")) or identity_in(str(user.get("arn") or ""))


def event(record: dict[str, Any]) -> Event | None:
    time = when(record.get("eventTime"))
    if time is None or not record.get("eventName"):
        return None
    user = fields(record.get("userIdentity"))
    context = fields(fields(user.get("sessionContext")).get("attributes"))
    name = VERSION.sub("", str(record["eventName"]))
    read_only = record.get("readOnly")
    if read_only is None:
        read_only = name.startswith(("Get", "List", "Describe", "Head", "Lookup"))
    return Event(
        time=time,
        source=str(record.get("eventSource") or "").split(".")[0],
        name=name,
        account=str(record.get("recipientAccountId") or user.get("accountId") or ""),
        who=_identity(user),
        arn=str(user.get("arn") or ""),
        key=str(user.get("accessKeyId") or ""),
        session_start=when(context.get("creationDate")),
        console=str(record.get("sessionCredentialFromConsole")).lower() == "true",
        caller_account=str(user.get("accountId") or ""),
        service=str(user.get("invokedBy") or "") if user.get("type") == "AWSService" else "",
        ip=str(record.get("sourceIPAddress") or ""),
        error=str(record.get("errorCode") or ""),
        read_only=str(read_only).lower() == "true",
        request=fields(record.get("requestParameters")),
        response=fields(record.get("responseElements")),
        id=str(record.get("eventID") or ""),
    )


def _records(data: object) -> Iterator[dict[str, Any]]:
    if isinstance(data, list):
        for item in data:
            yield from _records(item)
    elif isinstance(data, dict):
        if "eventName" in data:
            yield data
        elif isinstance(data.get("CloudTrailEvent"), str):  # aws cloudtrail lookup-events
            yield from _records(json.loads(data["CloudTrailEvent"]))
        else:
            for name in ("Records", "Events", "result"):  # a file from S3, lookup-events, a Splunk export
                if name in data:
                    yield from _records(data[name])


def _parse(text: str) -> Iterator[dict[str, Any]]:
    try:
        yield from _records(json.loads(text))
    except json.JSONDecodeError:  # one event in each line
        for line in text.splitlines():
            if line.strip():
                yield from _records(json.loads(line))


def read(paths: list[Path]) -> tuple[list[Event], list[str]]:
    """All events in the order of time, each one once, and the files that could not be read."""
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files += sorted(file for file in path.rglob("*") if file.name.endswith(SUFFIXES) and file.is_file())
        else:
            files.append(path)
    events: dict[object, Event] = {}
    unread: list[str] = []
    for file in files:
        try:
            raw = file.read_bytes()
            text = (gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw).decode("utf-8-sig")
            for record in _parse(text):
                if found := event(record):
                    events.setdefault((found.id, found.account) if found.id else len(events), found)
        except (OSError, EOFError, ValueError) as problem:
            unread.append(f"{file}: {problem}")
    return sorted(events.values(), key=lambda item: item.time), unread
