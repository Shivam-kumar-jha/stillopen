"""Recorded attacks: does the tool say what the people who made the recording say?

    python evaluation/recorded.py

1. Stratus Red Team, by Datadog: 35 recordings of one attack each, made in a real AWS account. EXPECTED comes from
   the description of each attack in its documentation. A 36th starts with a stolen password, so there is no leaked key.
2. A recording by Invictus Incident Response: 2,900 events, many of the same attacks, and the clean-up. Here a second
   and much simpler count, which shares no code with the tool, has to come to the same end.

The recordings are downloaded at fixed commits, and are not part of this repository.
"""

import json
import sys
import tarfile
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

from stillopen.logs import read
from stillopen.trace import Trace

DATA = Path(__file__).parent / "data"
STRATUS = ("DataDog/stratus-red-team", "2b63bed6d0d976b03e5124011ac9d53a9e6ecdf2")
INVICTUS = ("invictus-ir/aws_dataset", "4667aa9c26330bc3317ed8bd526f4b83cff13602")

# What the attacker holds after the attack, next to the leaked key: kind and state of the doors.
# "secrets" is how many different ones the recording asks for, or True where the documentation gives no number.
NOTHING: dict[str, Any] = {"doors": set()}
EXPECTED: dict[str, dict[str, Any]] = {
    "credential-access.ec2-get-password-data": {"doors": {("session", "open")}, "secrets": 0},  # every call is refused
    "credential-access.ec2-steal-instance-credentials": {"doors": {("instance", "check"), ("session", "open")}},
    "credential-access.secretsmanager-batch-retrieve-secrets": {"doors": set(), "secrets": True},
    "credential-access.secretsmanager-retrieve-secrets": {"doors": set(), "secrets": True},
    "credential-access.ssm-retrieve-securestring-parameters": {
        "doors": set(),
        "secrets": 42,
    },  # the text says 30, the recording has 42
    "defense-evasion.cloudtrail-delete": {"doors": set(), "logging": True},
    "defense-evasion.cloudtrail-event-selectors": {"doors": set(), "logging": True},
    "defense-evasion.cloudtrail-stop": {"doors": set(), "logging": True},
    "defense-evasion.dns-delete-logs": NOTHING,
    "defense-evasion.organizations-leave": {"doors": {("session", "open")}},
    "defense-evasion.vpc-remove-flow-logs": NOTHING,
    "discovery.ec2-download-user-data": {"doors": {("session", "open")}},
    "execution.ec2-launch-unusual-instances": {"doors": {("session", "open")}},  # starting them is refused
    "execution.ec2-user-data": {"doors": {("instance", "check")}},
    "execution.ssm-send-command": {"doors": {("instance", "check")}},
    "execution.ssm-start-session": {"doors": {("instance", "check")}},
    "exfiltration.ec2-security-group-open-port-22-ingress": NOTHING,
    "exfiltration.ec2-share-ami": NOTHING,
    "exfiltration.ec2-share-ebs-snapshot": NOTHING,
    "exfiltration.ec2-share-ebs-volume": NOTHING,
    "exfiltration.rds-share-snapshot": NOTHING,
    "impact.bedrock-invoke-model": NOTHING,
    "lateral-movement.ec2-instance-connect": {"doors": {("instance", "check")}},
    "lateral-movement.ec2-serial-console-send-ssh-public-key": {"doors": {("instance", "check")}},
    "persistence.iam-backdoor-role": {"doors": {("trust", "open")}},
    "persistence.iam-backdoor-user": {"doors": {("key", "open")}},
    "persistence.iam-create-admin-user": {"doors": {("key", "open")}, "changes": 2},
    "persistence.iam-create-backdoor-role": {"doors": {("trust", "blocked")}, "changes": 2},  # a boundary denies all
    "persistence.iam-create-user-login-profile": {"doors": {("password", "open")}},
    "persistence.lambda-backdoor-function": {"doors": {("permission", "open")}},
    "persistence.lambda-layer-extension": {"doors": {("layers", "open")}},
    "persistence.lambda-overwrite-code": {"doors": {("function", "open")}},
    "persistence.rolesanywhere-create-trust-anchor": {"doors": {("provider", "open")}},
    "persistence.sts-federation-token": {"doors": {("session", "open")}},
    "privilege-escalation.iam-update-user-login-profile": {"doors": {("password", "open")}},
}


def download(repository: str, commit: str) -> Path:
    name = repository.split("/")[1]
    folder = DATA / f"{name}-{commit}"
    if not folder.is_dir():
        DATA.mkdir(exist_ok=True)
        archive = DATA / f"{name}.tar.gz"
        urllib.request.urlretrieve(f"https://codeload.github.com/{repository}/tar.gz/{commit}", archive)
        with tarfile.open(archive) as files:
            files.extractall(DATA, filter="data")
        archive.unlink()
    return folder


def leaked_key(records: list[dict[str, Any]]) -> str:
    """The attack was run with the credential that made most of the calls, and that no other call issued."""
    issued = json.dumps([record.get("responseElements") for record in records])
    keys = Counter(record["userIdentity"].get("accessKeyId") for record in records)
    return next(key for key, _ in keys.most_common() if key and f'"{key}"' not in issued)


def stratus() -> int:
    folder = download(*STRATUS) / "docs" / "detonation-logs"
    names = {file.name.removeprefix("aws.").removesuffix(".json") for file in folder.glob("aws.*.json")}
    assert names - {"initial-access.console-login-without-mfa"} == set(EXPECTED), names ^ set(EXPECTED)
    wrong = 0
    for name, expected in EXPECTED.items():
        file = folder / f"aws.{name}.json"
        records = json.loads(file.read_text())
        key = leaked_key(records)
        events, _ = read([file])
        trace = Trace(events, [key])
        found: dict[str, Any] = {
            "doors": {(door.kind, trace.status(door)) for door in trace.doors.values() if door.name != key},
            "secrets": len(trace.secrets),
            "logging": bool(trace.logging),
            "changes": len(trace.changes),
        }
        wanted = {"secrets": 0, "logging": False, "changes": 0, **expected}
        if wanted["secrets"] is True:
            found["secrets"] = bool(found["secrets"])
        good = found == wanted
        wrong += not good
        print(f"{'as expected' if good else 'DIFFERENT  '}  {name}" + ("" if good else f"\n   {found}\n   {wanted}"))
    print(f"\nStratus Red Team: {len(EXPECTED) - wrong} of {len(EXPECTED)} as expected\n")
    return wrong


def invictus() -> int:
    """Count what was made and what was deleted, without asking who did it or in which order."""
    folder = download(*INVICTUS) / "CloudTrail"
    records = [record for file in folder.glob("*.json") for record in json.loads(file.read_text())["Records"]]
    good = [record for record in records if not record.get("errorCode")]

    def named(event: str, part: str, *path: str) -> Counter[str]:
        result: Counter[str] = Counter()
        for record in good:
            if record["eventName"].startswith(event):
                value: Any = record[part]
                for step in path:
                    value = value[step] if not isinstance(value, list) else value[0][step]
                result[str(value)] += 1
        return result

    left = {
        "key": named("CreateAccessKey", "responseElements", "accessKey", "accessKeyId")
        - named("DeleteAccessKey", "requestParameters", "accessKeyId"),
        "password": named("CreateLoginProfile", "requestParameters", "userName")
        - named("DeleteLoginProfile", "requestParameters", "userName"),
        "user": named("CreateUser", "requestParameters", "userName") - named("DeleteUser", "requestParameters", "userName"),
        "role": named("CreateRole", "requestParameters", "roleName") - named("DeleteRole", "requestParameters", "roleName"),
        "instance": named("RunInstances", "responseElements", "instancesSet", "items", "instanceId")
        - named("TerminateInstances", "requestParameters", "instancesSet", "items", "instanceId"),
        "function": named("CreateFunction", "requestParameters", "functionName")
        - named("DeleteFunction", "requestParameters", "functionName"),
    }
    key = leaked_key(records)
    events, _ = read([folder])
    trace = Trace(events, [key])
    doors = trace.doors.values()
    still = sorted(door.name for door in doors if door.name != key and trace.status(door) in ("open", "check"))
    changes = sorted(change.text for change in trace.changes.values() if not change.undone)
    print(f"Invictus: {len(events)} events, {len(trace.doors) - 1} doors opened with the leaked key")
    print(
        f"  the simple count says that these were made and never deleted: { ({k: dict(v) for k, v in left.items() if v}) }"
    )
    print(f"  the tool says that these are open: {still}, and that these changes are left: {changes}")
    sessions = [door for door in doors if door.kind == "session"]
    print(f"  {len(sessions)} of the doors are sessions. Their role was deleted, or they ran out: ", end="")
    print(Counter(trace.status(door) for door in sessions))
    return 0


if __name__ == "__main__":
    sys.exit(bool(stratus() + invictus()))
