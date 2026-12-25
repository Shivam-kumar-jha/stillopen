# stillopen

Your AWS key leaked and you deleted it. What is still open?

A stolen key is often gone after an hour, and the attacker is not. In the first two minutes they made a second key, set a password, let their own account into a role, or took a session that lives on for 36 hours after the key is deleted. `stillopen` reads your CloudTrail logs, follows everything that came out of the leaked key, and tells you which of those doors are open now and how to close each one.

It only reads files. It needs no AWS access, no network and no other packages.

```
pip install git+https://github.com/Shivam-kumar-jha/stillopen
stillopen cloudtrail-logs/ --key AKIA...
```

## Try it

[`examples/incident.json`](examples/incident.json) is the log of a break-in. The team found the leaked key and the new password, and removed both.

```
$ stillopen examples/incident.json --key AKIARZPUZDIKEIHMHYSZ
Leaked: access key AKIARZPUZDIKEIHMHYSZ of user ci-deploy, used 6 times, last 2026-03-03 03:01:52.
20 events read. This is how it stands on 2026-03-03 09:22:20 UTC.

STILL OPEN (3)

  access key AKIARZPUZDIKBOIGQTPQ of user backup-bot
    2026-03-03 03:01:31  CreateAccessKey, by way of AKIARZPUZDIKEIHMHYSZ
    never used so far
    close it: aws iam delete-access-key --user-name backup-bot --access-key-id AKIARZPUZDIKBOIGQTPQ

  session ASIAIOSFODNN7EXAMPLE of user ci-deploy
    2026-03-03 03:01:45  GetFederationToken, by way of AKIARZPUZDIKEIHMHYSZ
    never used so far
    runs out 2026-03-04 15:01:45
    close it: aws iam put-user-policy --user-name ci-deploy --policy-name AWSRevokeOlderSessions --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"'$(date -u +%Y-%m-%dT%H:%M:%SZ)'"}}}]}'

  role monitoring lets in arn:aws:iam::999988887777:root
    2026-03-03 03:01:59  UpdateAssumeRolePolicy, by way of AKIARZPUZDIKEIHMHYSZ > ASIARZPUZDIKFQJZZPJ3
    close it: aws iam update-assume-role-policy --role-name monitoring --policy-document file://trust-policy-without-them.json

Closed (2)
  access key AKIARZPUZDIKEIHMHYSZ of user ci-deploy: DeleteAccessKey, 2026-03-03 09:22:20
  console password of user old-contractor: DeleteLoginProfile, 2026-03-03 09:22:13

Run out by themselves (1)
  session ASIARZPUZDIKFQJZZPJ3 of role deploy
```

The key that a colleague made for herself that morning is in the same log. It is not in the answer, because nothing connects it to the leaked key.

## What it follows

| Way in | Opened by | Counts as closed when |
| --- | --- | --- |
| Access keys | `CreateAccessKey` | Deleted, made inactive, or the user is deleted |
| Console passwords | `CreateLoginProfile`, `UpdateLoginProfile`, `ChangePassword` | The login profile or the user is deleted |
| Sessions | `AssumeRole` and its variants, `GetSessionToken`, `GetFederationToken`, a console login with a password the attacker set | They run out, are revoked, or the role or user is deleted. Deleting the key does not end them |
| Roles that let strangers in | `UpdateAssumeRolePolicy`, `CreateRole` | The trust policy no longer names them, or the role is deleted |
| Machines | `RunInstances` with a role, SSM commands and shells, SSH keys, start scripts | Terminated. A machine of yours that the attacker was on is always yours to check |
| Lambda functions | New or replaced code, layers, public permissions, public addresses | Deleted, or replaced by somebody else |
| Identity providers | SAML, OpenID Connect, Roles Anywhere | Deleted |

A policy that denies everything to the user or role also closes a door, and the report says that it opens again without that policy. The report also lists rights that the attacker handed out, secrets they read, and calls it does not follow, so that nothing is left out in silence.

If the owner of the key used it too, tell the two apart with `--since 2026-03-03T03:00:00Z` or `--our-ip 203.0.113.0/24`. `--json` is for scripts. The exit status is 0 if nothing is open, 1 if something is, and 2 if the question could not be answered, for example because a file was unreadable.

## How it was tested

**Against an emulator of AWS.** 150 random stories, each with an attacker, a responder and a colleague working in the same account. At the end every stolen credential is tried in the emulator ([moto](https://github.com/getmoto/moto)), and the roles, passwords and policies are read from it. The answer from the log has to be the same: nothing missed, nothing extra, nobody else blamed. This found that the first version accused colleagues who used a role the attacker had made.

**On recorded attacks.** 35 recordings from Datadog's [Stratus Red Team](https://github.com/DataDog/stratus-red-team), each compared with what its documentation says the attack does: 35 as expected. In a [recording by Invictus](https://github.com/invictus-ir/aws_dataset) with 2,900 events, the tool finds 32 doors, all closed by the clean-up, which agrees with a separate count of everything made and deleted. Run it yourself with `python evaluation/recorded.py`.

It has not been used in a real incident.

## What it cannot see

- It knows what the log knows. If logging was off, or a region or an account is missing, a door can be missing too. The report warns when somebody changed the logging.
- The answer is for the end of the log, not for this minute. Fetch new logs after the clean-up and run it again.
- It does not follow IAM Identity Center, sessions that come in through Roles Anywhere, resource policies of S3, KMS and others, service control policies, or rights that a group denies.
- CloudTrail counts in seconds. If the same thing was opened and closed within one second, the order is a guess.
- It starts from an access key. An incident that starts with a stolen password is not covered yet.

Tools that answer neighbouring questions: [SkyWrapper](https://github.com/cyberark/SkyWrapper) looks for suspicious temporary tokens in a live account, and [CloudTracker](https://github.com/duo-labs/cloudtracker) for rights that nobody uses.

Technical decisions are in [DECISIONS.md](DECISIONS.md). MIT licence.
