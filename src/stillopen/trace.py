"""Follow a leaked key through the log, and keep count of what it opened and what was closed again.

One pass over the events, in the order of time, does two things at once:

* It decides whether an event was made with something the attacker holds. That starts with the leaked key,
  and grows with every credential that came out of it.
* It keeps the state of each door the attacker opened, whoever changes that state later.
"""

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from shlex import join
from typing import Literal

from stillopen.logs import Event, Who, fields, identity_in, when
from stillopen.policy import DENY_ALL, account_of, denies, grants, lets_in, trusted

Kind = Literal["key", "password", "session", "trust", "instance", "function", "layers", "permission", "url", "provider"]
Status = Literal["open", "check", "closed", "expired", "blocked"]
Moment = Literal["everything"] | datetime | None

# The longest that AWS lets each of them live.
LONGEST_SESSION = timedelta(hours=36)
CONSOLE_SESSION = timedelta(hours=12)
ROLE_SESSION = timedelta(hours=12)


@dataclass(slots=True, eq=False)
class Door:
    """One way into the account that the attacker has."""

    kind: Kind
    name: str
    account: str
    owner: Who | None
    """Whose rights somebody gets who walks through."""
    opened: Event
    through: "Door | None" = None
    """What the attacker used to open it. The leaked key itself has none."""
    sure: bool = True
    """False if the log shows who could have done it, and not that they did."""
    issued: datetime | None = None
    expires: datetime | None = None
    principals: set[str] = field(default_factory=set)
    check: str = ""
    """Why the log alone cannot answer whether it is open."""
    closed: Event | None = None
    uses: int = 0
    last: Event | None = None


@dataclass(slots=True, eq=False)
class Change:
    """Something the attacker left behind that is not a way in by itself."""

    text: str
    about: Who | None
    made: Event
    undo: str
    undone: Event | None = None


@dataclass(slots=True)
class Session:
    key: str
    owner: Who | None
    arn: str
    name: str
    issued: datetime
    expires: datetime | None
    event: Event


def aws(*words: str) -> str:
    """A command to paste. The names come out of a log that an attacker wrote to, so they are quoted."""
    return join(["aws", *words])


def in_order(events: Iterable[Event]) -> list[Event]:
    """CloudTrail counts in whole seconds, and does not say what came first within one.

    So inside a second: what creates comes first, what deletes comes last, and a credential
    is issued before it is used.
    """
    rank = {"Create": 0, "Delete": 2}
    result: list[Event] = []
    second: list[Event] = []

    def flush() -> None:
        waiting = sorted(second, key=lambda item: rank.get(item.name[:6], 1))
        while waiting:
            to_come = {key: item for item in waiting if (key := _issued(item))}
            ready = [item for item in waiting if to_come.get(item.key, item) is item] or waiting[:1]
            result.extend(ready)
            taken = {id(item) for item in ready}
            waiting = [item for item in waiting if id(item) not in taken]
        second.clear()

    for event in events:
        if second and event.time != second[0].time:
            flush()
        second.append(event)
    flush()
    return result


def _issued(event: Event) -> str:
    made = fields(event.response.get("credentials")) or fields(event.response.get("accessKey"))
    return str(made.get("accessKeyId") or "")


class Trace:
    def __init__(
        self,
        events: list[Event],
        keys: Iterable[str],
        *,
        since: datetime | None = None,
        our_ips: Iterable[str] = (),
        now: datetime | None = None,
    ) -> None:
        self.leaked = set(keys)
        self.since = since
        self.ours = [ip_network(item, strict=False) for item in our_ips]
        self.now = now or (events[-1].time if events else datetime.min)

        self.doors: dict[tuple[str, str, str], Door] = {}
        self.changes: dict[tuple[object, ...], Change] = {}
        self.secrets: dict[str, Event] = {}
        self.refused: Counter[str] = Counter()
        self.not_understood: Counter[str] = Counter()
        self.logging: list[Event] = []
        self.notes: list[str] = []

        self._held: dict[str, Door] = {}
        self._started: dict[tuple[str, datetime], Door] = {}
        self._sessions: dict[str, Session] = {}
        self._key_owner: dict[str, Who | None] = {}
        self._trust: dict[Who, set[str]] = {}
        self._blocks: dict[Who, dict[str, tuple[Moment | str, Event]]] = {}
        self._policies: dict[str, Moment] = {}

        for event in in_order(events):
            if event.time <= self.now:
                self._take(event)

    # What the attacker holds

    def _take(self, event: Event) -> None:
        if event.key in self.leaked and event.key not in self._held:
            self._leak(event.key, event, event.who)
        by = self._attacker(event)
        if by:
            by.uses += 1
            by.last = event
        if event.error:
            if by:
                self.refused[event.name] += 1
            return
        if handler := HANDLERS.get((event.source, event.name)):
            handler(self, event, by)
        elif by and not event.read_only:
            self.not_understood[f"{event.source}:{event.name}"] += 1

    def _attacker(self, event: Event) -> Door | None:
        """The door that the attacker came through to make this call, if it was the attacker."""
        if event.key in self.leaked:
            return self._held[event.key] if self._by_the_thief(event) else None
        if door := self._held.get(event.key):
            return door
        if event.session_start is None:
            return None
        # The console swaps the key of a session for its own ones. Name and start stay the same.
        if door := self._started.get((event.arn, event.session_start)):
            return door
        if event.console and event.name != "ConsoleLogin":
            return self._signed_in(event, event.session_start)
        return self._on_machine(event, event.session_start)

    def _by_the_thief(self, event: Event) -> bool:
        """The leaked key still has a rightful owner, who may have used it too."""
        return not (self.since and event.time < self.since) and not self._is_ours(event.ip)

    def _is_ours(self, ip: str) -> bool:
        try:
            address = ip_address(ip)
        except ValueError:  # a call that an AWS service made on behalf of the key
            return False
        return any(address in network for network in self.ours)

    def _leak(self, key: str, event: Event, owner: Who | None) -> None:
        if key.startswith("ASIA"):
            seen = self._sessions.get(key)
            issued = seen.issued if seen else event.session_start or event.time
            expires = (seen and seen.expires) or issued + LONGEST_SESSION
            owner = seen.owner if seen else owner
            door = Door("session", key, event.account, owner, event, issued=issued, expires=expires)
        else:
            door = Door("key", key, event.account, self._key_owner.get(key) or owner, event)
        self._held[key] = self._open(door)

    def _signed_in(self, event: Event, start: datetime) -> Door | None:
        """Somebody uses the console as a user whose password the attacker set."""
        if not event.who:
            return None
        password = self._door("password", event.who.name, event.account)
        if not password or password.closed or start < password.opened.time:
            return None
        name = f"console, since {start:%Y-%m-%d %H:%M:%S}"
        door = Door("session", name, event.account, event.who, event, password, sure=False)
        door.issued, door.expires = start, start + CONSOLE_SESSION
        self._open(door)
        self._started[event.arn, start] = door
        return door

    def _on_machine(self, event: Event, start: datetime) -> Door | None:
        """A session named after a machine of the attacker, whose beginning is not in the log."""
        machine = self._door("instance", event.arn.rsplit("/", 1)[-1], event.account)
        if not machine or machine.closed or not event.key or event.key in self._sessions:
            return None
        name = event.arn.rsplit("/", 1)[-1]
        seen = Session(event.key, event.who, event.arn, name, start, start + ROLE_SESSION, event)
        self._sessions[event.key] = seen
        return self._hold(seen, machine, sure=False)

    # Doors

    def _open(self, door: Door) -> Door:
        place = (door.kind, door.account, door.name)
        if old := self.doors.get(place):
            # Opened again. The first time still tells how long it has been there.
            old.closed, old.check, old.principals = None, door.check, old.principals | door.principals
            return old
        self.doors[place] = door
        return door

    def _door(self, kind: Kind, name: str, account: str) -> Door | None:
        return self.doors.get((kind, account, name))

    def _close(self, event: Event, kind: Kind, name: str) -> None:
        if (door := self._door(kind, name, event.account)) and not door.closed:
            door.closed = event

    def status(self, door: Door) -> Status:
        if door.closed:
            return "closed"
        if door.expires and door.expires <= self.now:
            return "expired"
        if self.blocked(door):
            return "blocked"
        return "check" if door.check else "open"

    def blocked(self, door: Door) -> Event | None:
        """The event that denies everything to whoever walks through this door."""
        if door.owner is None or door.kind not in ("key", "password", "session", "trust"):
            return None
        for moment, event in self._blocks.get(door.owner, {}).values():
            if isinstance(moment, str) and moment != "everything":
                moment = self._policies.get(moment)
            if moment == "everything":
                return event
            if isinstance(moment, datetime) and door.kind == "session" and door.issued and door.issued < moment:
                return event
        return None

    # Changes that are not doors

    def _change(self, event: Event, by: Door | None, what: tuple[object, ...], text: str, about: Who, undo: str) -> None:
        """The attacker made this change. If it was somebody else, theirs replaced the one of the attacker."""
        if by:
            self.changes[what] = Change(text, about, event, undo)
        else:
            self._undo(event, what)

    def _undo(self, event: Event, what: tuple[object, ...]) -> None:
        if (change := self.changes.get(what)) and not change.undone:
            change.undone = event

    def _gone(self, event: Event, who: Who) -> None:
        """An identity was deleted, and with it all that belongs to it."""
        for door in self.doors.values():
            if door.owner == who and door.kind in ("key", "password", "session", "trust") and not door.closed:
                door.closed = event
        for change in self.changes.values():
            if change.about == who and not change.undone:
                change.undone = event
        self._blocks.pop(who, None)
        self._trust.pop(who, None)

    # Events of IAM: keys and passwords

    def _user(self, event: Event) -> Who:
        """Without a name the call is about the caller."""
        name = event.request.get("userName")
        if not name and event.who and event.who.kind == "root":
            return event.who
        return Who(event.account, "user", str(name or (event.who.name if event.who else "")))

    def create_access_key(self, event: Event, by: Door | None) -> None:
        key, user = _issued(event), self._user(event)
        self._key_owner[key] = user
        if key in self.leaked:
            self._leak(key, event, user)
        elif by and key:
            self._held[key] = self._open(Door("key", key, event.account, user, event, by))

    def _this_key(self, event: Event) -> Door | None:
        key = str(event.request.get("accessKeyId") or "")
        if key in self.leaked and key not in self._held:
            self._leak(key, event, self._user(event))
        return self._door("key", key, event.account)

    def update_access_key(self, event: Event, by: Door | None) -> None:
        if door := self._this_key(event):
            door.closed = event if event.request.get("status") == "Inactive" else None

    def delete_access_key(self, event: Event, by: Door | None) -> None:
        if (door := self._this_key(event)) and not door.closed:
            door.closed = event

    def set_password(self, event: Event, by: Door | None) -> None:
        user = self._user(event)
        if by:
            self._open(Door("password", user.name, event.account, user, event, by))
        elif (door := self._door("password", user.name, event.account)) and not door.closed:
            door.check = "Somebody changed the login afterwards, but the log does not say whether the password changed."

    def delete_password(self, event: Event, by: Door | None) -> None:
        self._close(event, "password", self._user(event).name)

    def console_login(self, event: Event, by: Door | None) -> None:
        if event.response.get("ConsoleLogin") == "Success" and not by:
            self._signed_in(event, event.time)

    # Events of STS: sessions

    def session(self, event: Event, by: Door | None) -> None:
        made = fields(event.response.get("credentials"))
        key = str(made.get("accessKeyId") or "")
        if not key or key in self._held:
            return
        user = fields(event.response.get("assumedRoleUser")) or fields(event.response.get("federatedUser"))
        arn = str(user.get("arn") or event.arn)
        owner = event.who
        if event.name not in ("GetSessionToken", "GetFederationToken"):
            owner = identity_in(str(event.request.get("roleArn") or "")) or identity_in(arn)
            if owner and not user:  # AWS leaves it out when a service takes a role
                arn = f"arn:aws:sts::{owner.account}:assumed-role/{owner.name}/{event.request.get('roleSessionName')}"
        name = arn.rsplit("/", 1)[-1]
        seen = Session(key, owner, arn, name, event.time, when(made.get("expiration")), event)
        self._sessions[key] = seen
        if by:
            self._hold(seen, by)
        elif door := self._let_in(event, seen):
            self._hold(seen, door, sure=False)

    def _hold(self, seen: Session, through: Door, sure: bool = True) -> Door:
        account = seen.owner.account if seen.owner else seen.event.account
        door = Door("session", seen.key, account, seen.owner, seen.event, through, sure)
        door.issued, door.expires = seen.issued, seen.expires or seen.issued + LONGEST_SESSION
        self._held[seen.key] = self._open(door)
        self._started[seen.arn, seen.issued] = door
        return door

    def _let_in(self, event: Event, seen: Session) -> Door | None:
        """Did somebody come in through a door that the attacker left open?"""
        for door in self.doors.values():
            if door.closed or door.check == INSIDE:
                continue
            if door.kind == "trust" and door.owner == seen.owner and not event.service:
                stranger = event.caller_account != door.account
                if any(
                    lets_in(item, event.caller_account, event.arn) for item in door.principals if stranger or item != "*"
                ):
                    return door
            elif door.kind == "instance" and event.service and door.name == seen.name:
                return door
            elif door.kind in ("function", "layers") and event.service.startswith("lambda.") and door.owner == seen.owner:
                return door  # the name of the session is not always the one of the function, so the role decides
            elif door.kind == "provider" and door.name in _provider_used(event):
                return door
        return None

    # Events of IAM: who may use a role

    def _role(self, event: Event) -> Who:
        return Who(event.account, "role", str(event.request.get("roleName") or ""))

    def trust(self, event: Event, by: Door | None) -> None:
        role = self._role(event)
        now = trusted(event.request.get("policyDocument") or event.request.get("assumeRolePolicyDocument"))
        before = self._trust.get(role)
        self._trust[role] = now
        door = self._door("trust", role.name, event.account)
        if door and not door.closed and not door.principals & now:
            door.closed = event
        added = now - (before or set())
        if not by or not added:
            return
        # Next to a stranger, identities of the account itself do not matter: they are not the attacker.
        strangers = {item for item in added if not self._inside(item, event.account)}
        door = self._open(Door("trust", role.name, event.account, role, event, by, check="" if strangers else INSIDE))
        door.principals = (door.principals & now) | (strangers or added)

    def _inside(self, principal: str, account: str) -> bool:
        """Does the principal belong to the account itself, so that the attacker needs one more step?"""
        return account_of(principal) == account and not self._door("provider", principal, account)

    # Events of IAM: rights

    def create_identity(self, event: Event, by: Door | None) -> None:
        kind = "user" if event.name == "CreateUser" else "role"
        who = Who(event.account, kind, str(event.request.get(f"{kind}Name") or ""))
        self._blocks.pop(who, None)
        self._boundary(event, who)
        if by:
            undo = aws("iam", f"delete-{kind}", f"--{kind}-name", who.name)
            self._change(event, by, ("created", who), f"created {who}", who, undo)
        if kind == "role":
            self._trust.pop(who, None)
            self.trust(event, by)

    def delete_identity(self, event: Event, by: Door | None) -> None:
        kind = {"DeleteUser": "user", "DeleteRole": "role"}.get(event.name, "group")
        self._gone(event, Who(event.account, kind, str(event.request.get(f"{kind}Name") or "")))

    def _target(self, event: Event) -> Who:
        for kind in ("user", "role", "group"):
            if name := event.request.get(f"{kind}Name"):
                return Who(event.account, kind, str(name))
        return Who(event.account, "", "")

    def attach(self, event: Event, by: Door | None) -> None:
        who, policy = self._target(event), str(event.request.get("policyArn") or "")
        if "AWSCompromisedKeyQuarantine" in policy:
            self.notes.append(f"AWS put its quarantine policy on {who}. It denies some calls, and closes no door.")
        blocks = self._blocks.setdefault(who, {})
        blocks[policy] = ("everything" if policy.endswith(DENY_ALL) else policy, event)
        short = policy.rsplit("/", 1)[-1]
        undo = aws("iam", f"detach-{who.kind}-policy", f"--{who.kind}-name", who.name, "--policy-arn", policy)
        if by and not policy.endswith(DENY_ALL):
            self._change(event, by, ("attached", who, policy), f"gave {who} the policy {short}", who, undo)

    def detach(self, event: Event, by: Door | None) -> None:
        who, policy = self._target(event), str(event.request.get("policyArn") or "")
        self._blocks.get(who, {}).pop(policy, None)
        self._undo(event, ("attached", who, policy))

    def put_inline(self, event: Event, by: Door | None) -> None:
        who, name = self._target(event), str(event.request.get("policyName") or "")
        document = event.request.get("policyDocument")
        self._blocks.setdefault(who, {})[f"inline {name}"] = (denies(document), event)
        if by is None or grants(document):
            undo = aws("iam", f"delete-{who.kind}-policy", f"--{who.kind}-name", who.name, "--policy-name", name)
            self._change(event, by, ("inline", who, name), f"wrote the policy {name} into {who}", who, undo)

    def delete_inline(self, event: Event, by: Door | None) -> None:
        who, name = self._target(event), str(event.request.get("policyName") or "")
        self._blocks.get(who, {}).pop(f"inline {name}", None)
        self._undo(event, ("inline", who, name))

    def policy(self, event: Event, by: Door | None) -> None:
        """A managed policy, or a new version of one, came into force."""
        made = fields(event.response.get("policy")) or fields(event.response.get("policyVersion"))
        arn = str(event.request.get("policyArn") or made.get("arn") or "")
        if event.name == "CreatePolicyVersion" and not event.request.get("setAsDefault"):
            return
        self._policies[arn] = denies(event.request.get("policyDocument"))
        about = Who(event.account, "policy", arn.rsplit("/", 1)[-1])
        if event.name == "CreatePolicy":
            text, undo = f"created {about}", aws("iam", "delete-policy", "--policy-arn", arn)
        else:
            version = event.request.get("versionId") or made.get("versionId") or "?"
            text = f"made version {version} of {about} the one in force"
            undo = aws("iam", "set-default-policy-version", "--policy-arn", arn, "--version-id", "VERSION_BEFORE")
        self._change(event, by, ("policy", arn), text, about, undo)

    def delete_policy(self, event: Event, by: Door | None) -> None:
        self._undo(event, ("policy", str(event.request.get("policyArn") or "")))

    def group(self, event: Event, by: Door | None) -> None:
        user, group = self._user(event), str(event.request.get("groupName") or "")
        if event.name == "RemoveUserFromGroup":
            self._undo(event, ("group", user, group))
        elif by:
            undo = aws("iam", "remove-user-from-group", "--user-name", user.name, "--group-name", group)
            self._change(event, by, ("group", user, group), f"put {user} into the group {group}", user, undo)

    def _boundary(self, event: Event, who: Who) -> None:
        limit = str(event.request.get("permissionsBoundary") or "")
        blocks = self._blocks.setdefault(who, {})
        blocks.pop("boundary", None)
        if limit:
            blocks["boundary"] = ("everything" if limit.endswith(DENY_ALL) else limit, event)

    def boundary(self, event: Event, by: Door | None) -> None:
        who = self._target(event)
        self._boundary(event, who)
        if event.name.startswith("Put"):
            self._undo(event, ("boundary", who))
        elif by:
            limit = ("--permissions-boundary", "ARN_BEFORE")
            undo = aws("iam", f"put-{who.kind}-permissions-boundary", f"--{who.kind}-name", who.name, *limit)
            self._change(event, by, ("boundary", who), f"removed the limit on the rights of {who}", who, undo)

    def second_factor(self, event: Event, by: Door | None) -> None:
        user = self._user(event)
        if event.name == "EnableMFADevice":
            self._undo(event, ("mfa", user))
        elif by:
            self._change(event, by, ("mfa", user), f"switched off the second factor of {user}", user, "")

    # Machines, functions and identity providers

    def run_instances(self, event: Event, by: Door | None) -> None:
        if not by:
            return
        role = fields(event.request.get("iamInstanceProfile"))
        profile = str(role.get("name") or role.get("arn") or "").rsplit("/", 1)[-1]
        for name in _instances(event.response):
            if profile:
                door = Door("instance", name, event.account, Who(event.account, "profile", profile), event, by)
                self._machine(self._open(door))
            else:
                text = f"started the machine {name}, which has no role"
                undo = aws("ec2", "terminate-instances", "--instance-ids", name)
                self.changes["machine", name] = Change(text, None, event, undo)

    def touch_instance(self, event: Event, by: Door | None) -> None:
        """Commands, a shell, a key for SSH or a start script: the attacker was on a machine that existed before."""
        if not by or (event.name == "ModifyInstanceAttribute" and "userData" not in event.request):
            return
        command = fields(event.response.get("command"))
        names = _instances(event.request) or [str(item) for item in command.get("instanceIds") or []]
        for name in names or [str(event.request.get("instanceId") or event.request.get("target") or "")]:
            known = self._door("instance", name, event.account)
            if name and not (known and not known.closed):
                self._machine(self._open(Door("instance", name, event.account, None, event, by, check=TOUCHED)))

    def _machine(self, door: Door) -> None:
        """Whoever is on a machine can read the session of its role, also one that was issued before."""
        for seen in list(self._sessions.values()):
            alive = seen.expires is None or seen.expires > door.opened.time
            if seen.event.service and seen.name == door.name and alive and seen.key not in self._held:
                self._hold(seen, door, sure=False)

    def terminate(self, event: Event, by: Door | None) -> None:
        for name in _instances(event.request):
            self._close(event, "instance", name)
            self._undo(event, ("machine", name))

    def function(self, event: Event, by: Door | None) -> None:
        name = _function(event)
        if by:
            role = identity_in(str(event.response.get("role") or event.request.get("role") or ""))
            self._open(Door("function", name, event.account, role, event, by))
        elif event.name == "UpdateFunctionCode":
            self._close(event, "function", name)

    def configure_function(self, event: Event, by: Door | None) -> None:
        """Layers are code too: they run inside the function, with its role."""
        name, layers = _function(event), {str(item) for item in event.request.get("layers") or []}
        if by and layers:
            role = identity_in(str(event.response.get("role") or ""))
            self._open(Door("layers", name, event.account, role, event, by, principals=layers))
        elif by:
            self.not_understood[f"{event.source}:{event.name}"] += 1
        elif "layers" in event.request:
            door = self._door("layers", name, event.account)
            if door and not door.principals & layers:
                self._close(event, "layers", name)

    def delete_function(self, event: Event, by: Door | None) -> None:
        name = _function(event)
        for door in self.doors.values():
            mine = door.name.split(" ")[0] == name and door.account == event.account
            if mine and door.kind in ("function", "layers", "permission", "url") and not door.closed:
                door.closed = event

    def permission(self, event: Event, by: Door | None) -> None:
        name = f"{_function(event)} ({event.request.get('statementId')})"
        if event.name == "RemovePermission":
            self._close(event, "permission", name)
            return
        who = str(event.request.get("principal") or "")
        outside = who == "*" or (who.isdigit() and who != event.account) or account_of(who) not in ("", event.account)
        if by and outside:
            door = Door("permission", name, event.account, None, event, by, principals={who})
            self._open(door)

    def function_url(self, event: Event, by: Door | None) -> None:
        name = _function(event)
        if event.name == "DeleteFunctionUrlConfig" or event.request.get("authType") != "NONE":
            self._close(event, "url", name)
        elif by:
            self._open(Door("url", name, event.account, None, event, by))

    def provider(self, event: Event, by: Door | None) -> None:
        made = fields(event.response.get("trustAnchor"))
        name = str(
            event.response.get("sAMLProviderArn")
            or event.response.get("openIDConnectProviderArn")
            or made.get("trustAnchorArn")
            or event.request.get("sAMLProviderArn")
            or ""
        )
        if by and name:
            self._open(Door("provider", name, event.account, None, event, by))
        elif not by and event.name == "UpdateSAMLProvider":
            self._close(event, "provider", name)

    def delete_provider(self, event: Event, by: Door | None) -> None:
        wanted = str(
            event.request.get("sAMLProviderArn")
            or event.request.get("openIDConnectProviderArn")
            or event.request.get("trustAnchorId")
            or "?"
        )
        for door in self.doors.values():
            if door.kind == "provider" and door.name.endswith(wanted) and not door.closed:
                door.closed = event

    # What was read, and what the log may be missing

    def secret(self, event: Event, by: Door | None) -> None:
        if not by:
            return
        ask = event.request
        if event.source == "ssm" and not ask.get("withDecryption"):
            return
        names = (
            ask.get("secretIdList")
            or ask.get("names")
            or [ask.get("secretId") or ask.get("name") or ask.get("path") or ask.get("instanceId") or "?"]
        )
        kind = {"ssm": "parameter", "ec2": "Windows password of"}.get(event.source, "secret")
        for name in names:
            self.secrets.setdefault(f"{kind} {name}", event)

    def logs_changed(self, event: Event, by: Door | None) -> None:
        self.logging.append(event)


INSIDE = "It lets in identities of the account itself. That helps the attacker only together with another door."
TOUCHED = "The attacker could run code on it. No log of AWS shows what that code left behind."


def _provider_used(event: Event) -> str:
    """The identity provider that vouched for the caller."""
    ask = event.request
    return " ".join(str(ask.get(name) or "") for name in ("principalArn", "providerId"))


def _instances(part: dict[str, object]) -> list[str]:
    if isinstance(listed := part.get("instanceIds"), list):
        return [str(item) for item in listed]
    items = fields(part.get("instancesSet")).get("items") or []
    return [str(item["instanceId"]) for item in items if isinstance(item, dict) and "instanceId" in item]


def _function(event: Event) -> str:
    """The name of a function, which callers may also give as an ARN, with or without a version."""
    name = str(event.request.get("functionName") or "")
    return name.split("function:")[-1].split(":")[0] if ":" in name else name


Handler = Callable[[Trace, Event, Door | None], None]

HANDLERS: dict[tuple[str, str], Handler] = {
    (source, name): handler
    for source, names, handler in (
        ("iam", "CreateAccessKey", Trace.create_access_key),
        ("iam", "UpdateAccessKey", Trace.update_access_key),
        ("iam", "DeleteAccessKey", Trace.delete_access_key),
        ("iam", "CreateLoginProfile UpdateLoginProfile ChangePassword", Trace.set_password),
        ("iam", "DeleteLoginProfile", Trace.delete_password),
        ("signin", "ConsoleLogin", Trace.console_login),
        ("sts", "AssumeRole AssumeRoleWithSAML AssumeRoleWithWebIdentity", Trace.session),
        ("sts", "GetSessionToken GetFederationToken", Trace.session),
        ("iam", "UpdateAssumeRolePolicy", Trace.trust),
        ("iam", "CreateUser CreateRole", Trace.create_identity),
        ("iam", "DeleteUser DeleteRole DeleteGroup", Trace.delete_identity),
        ("iam", "AttachUserPolicy AttachRolePolicy AttachGroupPolicy", Trace.attach),
        ("iam", "DetachUserPolicy DetachRolePolicy DetachGroupPolicy", Trace.detach),
        ("iam", "PutUserPolicy PutRolePolicy PutGroupPolicy", Trace.put_inline),
        ("iam", "DeleteUserPolicy DeleteRolePolicy DeleteGroupPolicy", Trace.delete_inline),
        ("iam", "CreatePolicy CreatePolicyVersion SetDefaultPolicyVersion", Trace.policy),
        ("iam", "DeletePolicy", Trace.delete_policy),
        ("iam", "AddUserToGroup RemoveUserFromGroup", Trace.group),
        ("iam", "PutUserPermissionsBoundary PutRolePermissionsBoundary", Trace.boundary),
        ("iam", "DeleteUserPermissionsBoundary DeleteRolePermissionsBoundary", Trace.boundary),
        ("iam", "DeactivateMFADevice EnableMFADevice", Trace.second_factor),
        ("ec2", "RunInstances", Trace.run_instances),
        ("ec2", "ModifyInstanceAttribute", Trace.touch_instance),
        ("ec2", "TerminateInstances", Trace.terminate),
        ("ec2-instance-connect", "SendSSHPublicKey SendSerialConsoleSSHPublicKey", Trace.touch_instance),
        ("ssm", "SendCommand StartSession", Trace.touch_instance),
        ("lambda", "CreateFunction UpdateFunctionCode", Trace.function),
        ("lambda", "UpdateFunctionConfiguration", Trace.configure_function),
        ("lambda", "DeleteFunction", Trace.delete_function),
        ("lambda", "AddPermission RemovePermission", Trace.permission),
        ("lambda", "CreateFunctionUrlConfig UpdateFunctionUrlConfig DeleteFunctionUrlConfig", Trace.function_url),
        ("iam", "CreateSAMLProvider UpdateSAMLProvider CreateOpenIDConnectProvider", Trace.provider),
        ("rolesanywhere", "CreateTrustAnchor", Trace.provider),
        ("iam", "DeleteSAMLProvider DeleteOpenIDConnectProvider", Trace.delete_provider),
        ("rolesanywhere", "DeleteTrustAnchor", Trace.delete_provider),
        ("secretsmanager", "GetSecretValue BatchGetSecretValue", Trace.secret),
        ("ssm", "GetParameter GetParameters GetParametersByPath", Trace.secret),
        ("ec2", "GetPasswordData", Trace.secret),
        ("cloudtrail", "StopLogging DeleteTrail UpdateTrail PutEventSelectors", Trace.logs_changed),
    )
    for name in names.split()
}
