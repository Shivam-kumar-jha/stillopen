"""How incident.json was made: a break-in and a clean-up in an emulated AWS account.

PYTHONPATH=tests python examples/make_incident.py
"""

import json
from datetime import timedelta
from pathlib import Path

from emulator import ADMIN, Cloud, Credential, in_account, trust

OFFICE = "203.0.113.20"


def story(cloud: Cloud, admin: Credential) -> None:
    def ours(action: str, **ask: str) -> None:
        assert cloud.call(admin, "iam", action, ip=OFFICE, **ask) is not None

    me = admin.identity["arn"]
    for name in ("ci-deploy", "backup-bot", "old-contractor", "dora"):
        ours("create_user", UserName=name)
    ours("attach_user_policy", UserName="ci-deploy", PolicyArn=ADMIN)
    for name in ("deploy", "monitoring"):
        ours("create_role", RoleName=name, AssumeRolePolicyDocument=trust(me, me.replace("admin", "ci-deploy")))
        ours("attach_role_policy", RoleName=name, PolicyArn=ADMIN)
    leaked = cloud.new_key(admin, "ci-deploy")
    assert leaked

    # The break-in. The attacker does not need more than two minutes.
    cloud.time += timedelta(hours=1)
    assert cloud.call(leaked, "sts", "get_caller_identity")
    assert cloud.call(leaked, "iam", "list_users")
    assert cloud.new_key(leaked, "backup-bot")
    assert cloud.call(leaked, "iam", "create_login_profile", UserName="old-contractor", Password="Attacker-1234")
    assert cloud.call(leaked, "sts", "get_federation_token", Name="support", DurationSeconds=129600)
    session = cloud.assume(leaked, "deploy", "ci")
    assert session
    both = trust(me, "arn:aws:iam::999988887777:root")
    assert cloud.call(session, "iam", "update_assume_role_policy", RoleName="monitoring", PolicyDocument=both)

    # A colleague gets a new key in the morning. That has nothing to do with it.
    cloud.time += timedelta(hours=6)
    assert cloud.new_key(admin, "dora")

    # The clean-up. It finds the key and the password.
    cloud.time += timedelta(minutes=20)
    ours("delete_login_profile", UserName="old-contractor")
    ours("delete_access_key", UserName="ci-deploy", AccessKeyId=leaked.key)
    print("leaked key:", leaked.key)
    Path(__file__).with_name("incident.json").write_text(json.dumps({"Records": cloud.events}, indent=1) + "\n")


in_account(story)
