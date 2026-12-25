"""A small AWS account with a CloudTrail log.

moto plays AWS: it keeps the users, keys, roles and policies, checks signatures and applies policies.
It writes no log, so this file turns every request and its answer into the event that CloudTrail would write.
It knows nothing about stillopen, and that is the point: the emulator, and not the tool, decides what still works.
"""

import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws
from moto.core import set_initial_no_auth_action_count
from moto.iam.exceptions import NotFoundException
from moto.iam.models import IAMBackend, iam_backends

ACCOUNT = "123456789012"
ADMIN = f"arn:aws:iam::{ACCOUNT}:policy/Everything"
SOME = f"arn:aws:iam::{ACCOUNT}:policy/Something"
DENY_ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
THIEF = "198.51.100.7"
START = datetime(2026, 3, 3, 2, 0, tzinfo=UTC)


def trust(*principals: str) -> str:
    who = {"AWS": list(principals)}
    return json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": who, "Action": "sts:AssumeRole"}]}
    )


class Credential:
    def __init__(self, key: str, secret: str, token: str | None, identity: dict[str, Any]) -> None:
        self.key, self.secret, self.token, self.identity = key, secret, token, identity
        self.clients: dict[str, Any] = {}


def _lower(value: Any) -> Any:
    """CloudTrail writes names with a small first letter, and times as text."""
    if isinstance(value, dict):
        return {name[0].lower() + name[1:]: _lower(item) for name, item in value.items() if name != "ResponseMetadata"}
    if isinstance(value, list):
        return [_lower(item) for item in value]
    if isinstance(value, datetime):
        return f"{value:%b} {value.day}, {value:%Y, %I:%M:%S %p}"
    return value


class Cloud:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.time = START
        self.session = boto3.Session()

    def call(
        self, by: Credential, service: str, action: str, *, ip: str = "198.51.100.7", **ask: Any
    ) -> dict[str, Any] | None:
        """Send a request to the emulator, signed with the credential, and write it into the log."""
        client = self.client(by, service)
        self.time += timedelta(seconds=7)
        event = {
            "eventVersion": "1.11",
            "eventTime": f"{self.time:%Y-%m-%dT%H:%M:%SZ}",
            "eventSource": f"{service}.amazonaws.com",
            "eventName": client.meta.method_to_api_mapping[action],
            "awsRegion": "us-east-1",
            "sourceIPAddress": ip,
            "userIdentity": {**by.identity, "accountId": ACCOUNT, "accessKeyId": by.key},
            "requestParameters": _lower({name: value for name, value in ask.items() if name != "Password"}) or None,
            "responseElements": None,
            "readOnly": action.startswith(("get", "list")),
            "eventID": str(uuid.uuid4()),
            "recipientAccountId": ACCOUNT,
        }
        self.events.append(event)
        try:
            answer = getattr(client, action)(**ask)
        except ClientError as problem:
            event["errorCode"] = problem.response["Error"]["Code"]
            return None
        except NotFoundException:  # a session of a role that is gone: moto stumbles where AWS refuses
            event["errorCode"] = "InvalidClientTokenId"
            return None
        if action == "get_federation_token":  # moto always gives the example of the manual, as if it were a user's key
            answer["Credentials"]["AccessKeyId"] = "ASIAIOSFODNN7EXAMPLE"
        if "Credentials" in answer:  # moto uses the clock on the wall
            answer["Credentials"]["Expiration"] = self.time + timedelta(seconds=ask.get("DurationSeconds", 3600))
        if not event["readOnly"] or service == "sts":
            event["responseElements"] = _lower(answer) or None
            for made in ("credentials", "accessKey"):  # AWS does not log the secret. It does log the token
                for name in ("secretAccessKey", "sessionToken"):
                    (event["responseElements"] or {}).get(made, {}).pop(name, None)
        return answer

    def client(self, by: Credential, service: str) -> Any:
        if service not in by.clients:
            by.clients[service] = self.session.client(
                service,
                region_name="us-east-1",
                aws_access_key_id=by.key,
                aws_secret_access_key=by.secret,
                aws_session_token=by.token,
            )
        return by.clients[service]

    def new_key(self, by: Credential, user: str) -> Credential | None:
        answer = self.call(by, "iam", "create_access_key", UserName=user)
        if answer is None:
            return None
        made = answer["AccessKey"]
        identity = {"type": "IAMUser", "userName": user, "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}"}
        return Credential(made["AccessKeyId"], made["SecretAccessKey"], None, identity)

    def assume(self, by: Credential, role: str, name: str) -> Credential | None:
        arn = f"arn:aws:iam::{ACCOUNT}:role/{role}"
        gone = role not in {item.name for item in self.account.roles.values()}
        answer = self.call(by, "sts", "assume_role", RoleArn=arn, RoleSessionName=name)
        if gone:  # moto still hands out sessions of a role that was deleted. AWS refuses
            self.events[-1].update(errorCode="AccessDenied", responseElements=None)
        if answer is None or gone:
            return None
        made = answer["Credentials"]
        identity = {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{name}",
            "sessionContext": {
                "sessionIssuer": {"type": "Role", "arn": arn, "userName": role},
                "attributes": {"creationDate": f"{self.time:%Y-%m-%dT%H:%M:%SZ}"},
            },
        }
        return Credential(made["AccessKeyId"], made["SecretAccessKey"], made["SessionToken"], identity)

    # What is true in the account now, asked from the emulator and not from the log

    def works(self, credential: Credential) -> bool:
        """Try it."""
        try:
            self.client(credential, "iam").list_users()
        except (ClientError, NotFoundException):
            return False
        return True

    @property
    def account(self) -> IAMBackend:
        """A view for the judge, which needs no rights and leaves no event."""
        return iam_backends[ACCOUNT]["aws"]


def in_account(story: Callable[[Cloud, Credential], None]) -> None:
    """Run a story in a fresh account in which every request is checked. It gets the key of an administrator."""

    @set_initial_no_auth_action_count(0)  # from here on, signatures and policies count
    def checked(cloud: Cloud, admin: Credential) -> None:
        story(cloud, admin)

    with mock_aws():
        cloud = Cloud()
        for arn, action in ((ADMIN, "*"), (SOME, "s3:Get*")):
            document = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}
            cloud.account.create_policy("", "/", json.dumps(document), arn.rsplit("/", 1)[-1], [])
        cloud.account.create_user("us-east-1", "admin")
        cloud.account.attach_user_policy(ADMIN, "admin")
        key = cloud.account.create_access_key("admin")
        identity = {"type": "IAMUser", "userName": "admin", "arn": f"arn:aws:iam::{ACCOUNT}:user/admin"}
        checked(cloud, Credential(key.access_key_id, key.secret_access_key, None, identity))
