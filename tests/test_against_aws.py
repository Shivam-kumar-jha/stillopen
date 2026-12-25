"""Random attacks and random clean-ups, judged by an emulator of AWS.

Three people work in one account at the same time: an attacker with a leaked key, a responder who cleans up,
and a colleague who does ordinary work. Afterwards the emulator is asked what still works, by trying it.
stillopen sees only the log. Both answers have to be the same.
"""

import json
import random

import pytest
from emulator import ACCOUNT, ADMIN, DENY_ALL, SOME, Cloud, Credential, in_account, trust

from stillopen.logs import Who, event
from stillopen.trace import Trace

OUTSIDER = "arn:aws:iam::999988887777:root"
ALLOW = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
USERS = ["ann", "ben", "ci", "dora"]
ROLES = ["deploy", "backup", "audit"]


class Story:
    def __init__(self, seed: int, cloud: Cloud, admin: Credential) -> None:
        self.dice, self.cloud, self.admin = random.Random(seed), cloud, admin
        self.users, self.roles = list(USERS), list(ROLES)
        self.known = [f"arn:aws:iam::{ACCOUNT}:user/{name}" for name in ["admin", *USERS]]
        for name in USERS:
            self.do(admin, "create_user", UserName=name)
            self.do(admin, "attach_user_policy", UserName=name, PolicyArn=ADMIN)
        for name in ROLES:
            self.do(admin, "create_role", RoleName=name, AssumeRolePolicyDocument=trust(*self.known))
            self.do(admin, "attach_role_policy", RoleName=name, PolicyArn=ADMIN)
        leaked, colleague = cloud.new_key(admin, "ci"), cloud.new_key(admin, "dora")
        assert leaked and colleague
        self.leaked = leaked
        self.stolen, self.honest = [leaked], [colleague]
        self.keys = [("ci", leaked.key), ("dora", colleague.key)]
        # Who did it last. The account itself does not remember that.
        self.password_by_attacker: dict[str, bool] = {}
        self.attached_by_attacker: set[tuple[str, str]] = set()

    def do(self, by: Credential, action: str, **ask: str) -> bool:
        return self.cloud.call(by, "iam", action, **ask) is not None

    def attack(self) -> None:
        by = self.dice.choice(self.stolen)
        user, role = self.dice.choice(self.users), self.dice.choice(self.roles)
        match self.dice.randrange(9):
            case 0 | 1:
                if key := self.cloud.new_key(by, user):
                    self.stolen.append(key)
                    self.keys.append((user, key.key))
            case 2 | 3:
                if session := self.cloud.assume(by, role, f"s{self.dice.randrange(10**6)}"):
                    self.stolen.append(session)
            case 4:
                action = self.dice.choice(["create_login_profile", "update_login_profile"])
                if self.do(by, action, UserName=user, Password="Attacker-1234"):
                    self.password_by_attacker[user] = True
            case 5:
                self.do(by, "update_assume_role_policy", RoleName=role, PolicyDocument=trust(*self.known, OUTSIDER))
            case 6:
                name = f"new{len(self.users)}"
                if self.do(by, "create_user", UserName=name):
                    self.users.append(name)
            case 7:
                name = f"new{len(self.roles)}"
                if self.do(by, "create_role", RoleName=name, AssumeRolePolicyDocument=trust(*self.known, OUTSIDER)):
                    self.roles.append(name)
            case 8:
                if self.do(by, "attach_user_policy", UserName=user, PolicyArn=SOME):
                    self.attached_by_attacker.add((user, SOME))

    def clean_up(self) -> None:
        user, role = self.dice.choice(self.users), self.dice.choice(self.roles)
        owner, key = self.dice.choice(self.keys)
        deny = json.dumps(DENY_ALL)
        match self.dice.randrange(11):
            case 0 | 1:
                self.do(self.admin, "delete_access_key", UserName=owner, AccessKeyId=key)
            case 2:
                status = self.dice.choice(["Inactive", "Inactive", "Active"])
                self.do(self.admin, "update_access_key", UserName=owner, AccessKeyId=key, Status=status)
            case 3:
                self.do(self.admin, "delete_login_profile", UserName=user)
            case 4:
                self.do(self.admin, "update_assume_role_policy", RoleName=role, PolicyDocument=trust(*self.known))
            case 5:
                self.do(self.admin, "put_user_policy", UserName=user, PolicyName="stop", PolicyDocument=deny)
            case 6:
                self.do(self.admin, "put_role_policy", RoleName=role, PolicyName="stop", PolicyDocument=deny)
            case 7:
                document = self.dice.choice([ALLOW, None])
                if document:  # writing the same policy again takes the deny away
                    self.do(self.admin, "put_user_policy", UserName=user, PolicyName="stop", PolicyDocument=document)
                else:
                    self.do(self.admin, "delete_user_policy", UserName=user, PolicyName="stop")
            case 8:
                self.do(self.admin, "delete_role_policy", RoleName=role, PolicyName="stop")
            case 9:
                self.do(self.admin, "detach_user_policy", UserName=user, PolicyArn=SOME)
            case 10:
                self.delete(user, role)

    def delete(self, user: str, role: str) -> None:
        if self.dice.random() < 0.5 and user != "ci":
            for owner, key in self.keys:
                if owner == user:
                    self.do(self.admin, "delete_access_key", UserName=user, AccessKeyId=key)
            self.do(self.admin, "delete_login_profile", UserName=user)
            self.do(self.admin, "delete_user_policy", UserName=user, PolicyName="stop")
            for policy in (ADMIN, SOME):
                self.do(self.admin, "detach_user_policy", UserName=user, PolicyArn=policy)
            self.do(self.admin, "delete_user", UserName=user)
        else:
            self.do(self.admin, "delete_role_policy", RoleName=role, PolicyName="stop")
            self.do(self.admin, "detach_role_policy", RoleName=role, PolicyArn=ADMIN)
            self.do(self.admin, "delete_role", RoleName=role)

    def work(self) -> None:
        """What the colleague does looks the same in the log, and is no trace of the attacker."""
        by, user = self.dice.choice(self.honest), self.dice.choice(self.users)
        match self.dice.randrange(4):
            case 0:
                if key := self.cloud.new_key(by, user):
                    self.honest.append(key)
                    self.keys.append((user, key.key))
            case 1:
                if session := self.cloud.assume(by, self.dice.choice(self.roles), "colleague"):
                    self.honest.append(session)
            case 2:
                if self.do(by, "create_login_profile", UserName=user, Password="Colleague-1234"):
                    self.password_by_attacker[user] = False
            case 3:
                self.do(by, "list_users")

    # The judge

    def works(self) -> set[str]:
        """Give everybody all rights, so that only a dead credential or a deny can stop a call. Then try."""
        account = self.cloud.account
        for user in list(account.users.values()):
            account.attach_user_policy(ADMIN, user.name)
        for role in list(account.roles.values()):
            account.attach_role_policy(ADMIN, role.name)
        inactive = {
            key.access_key_id for user in account.users.values() for key in user.access_keys if key.status != "Active"
        }
        return {item.key for item in self.stolen if item.key not in inactive and self.cloud.works(item)}

    def denied(self, policies: dict[str, str]) -> bool:
        return '"Deny"' in str(policies.get("stop"))

    def passwords(self) -> set[str]:
        users = self.cloud.account.users.values()
        return {
            user.name
            for user in users
            if user.password and self.password_by_attacker.get(user.name) and not self.denied(user.policies)
        }

    def backdoors(self) -> set[str]:
        roles = self.cloud.account.roles.values()
        return {
            role.name
            for role in roles
            if OUTSIDER in str(role.assume_role_policy_document) and not self.denied(role.policies)
        }

    def policies(self) -> set[tuple[str, str]]:
        account = self.cloud.account
        return {
            (user.name, policy.arn)
            for user in account.users.values()
            for policy in account.list_attached_user_policies(user.name)
            if (user.name, policy.arn) in self.attached_by_attacker
        }


@pytest.mark.parametrize("seed", range(150))
def test_the_log_tells_the_same_as_the_account(seed: int) -> None:
    def run(cloud: Cloud, admin: Credential) -> None:
        story = Story(seed, cloud, admin)
        for _ in range(70):
            story.dice.choice([story.attack, story.attack, story.clean_up, story.work])()
        policies = story.policies()

        records = list(cloud.events)
        story.dice.shuffle(records)  # the files of CloudTrail are in no order either
        events = sorted((found for record in records if (found := event(record))), key=lambda item: item.time)
        trace = Trace(events, [story.leaked.key])

        doors = trace.doors.values()
        open_now = [door for door in doors if trace.status(door) in ("open", "check")]
        assert {door.name for door in open_now if door.kind in ("key", "session")} == story.works()
        assert {door.name for door in open_now if door.kind == "password"} == story.passwords()
        assert {door.name for door in open_now if door.kind == "trust"} == story.backdoors()
        # Nobody else is blamed, and nothing of the attacker is forgotten.
        assert {door.name for door in doors if door.kind in ("key", "session")} == {item.key for item in story.stolen}
        left = {what[1:] for what, change in trace.changes.items() if what[0] == "attached" and not change.undone}
        assert left == {(Who(ACCOUNT, "user", user), policy) for user, policy in policies}

    in_account(run)
