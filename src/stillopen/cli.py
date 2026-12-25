import argparse
import json
import sys
from datetime import datetime
from ipaddress import ip_network
from pathlib import Path

from stillopen import __version__, report
from stillopen.logs import read, when
from stillopen.trace import Trace


def _time(text: str) -> datetime:
    if found := when(text):
        return found
    raise argparse.ArgumentTypeError(f"{text!r} is not a time. Write it like 2026-03-03T02:10:00Z")


def _network(text: str) -> str:
    try:
        return str(ip_network(text, strict=False))
    except ValueError as problem:
        raise argparse.ArgumentTypeError(str(problem)) from None


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stillopen",
        description="An AWS key leaked and you deleted it. Find out what is still open, from CloudTrail logs.",
        epilog="Exit status: 0 nothing is open, 1 something is open or needs a look, 2 the question could not be answered.",
    )
    parser.add_argument("logs", nargs="+", type=Path, help="files or folders with CloudTrail events, also .gz")
    parser.add_argument("--key", action="append", required=True, metavar="ID", help="the leaked access key ID, repeatable")
    parser.add_argument("--since", type=_time, metavar="TIME", help="when it leaked. What the key did before was its owner")
    parser.add_argument(
        "--our-ip",
        action="append",
        default=[],
        type=_network,
        metavar="CIDR",
        help="calls of the leaked key from here were ours",
    )
    parser.add_argument("--now", type=_time, metavar="TIME", help="answer for this moment instead of the end of the log")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--version", action="version", version=__version__)
    options = parser.parse_args(arguments)

    events, unread = read(options.logs)
    for line in unread:
        print(f"could not read {report.clean(line)}", file=sys.stderr)
    if not events:
        print("There is no CloudTrail event in there.", file=sys.stderr)
        return 2
    trace = Trace(events, options.key, since=options.since, our_ips=options.our_ip, now=options.now)
    missing = trace.leaked - {door.name for door in trace.doors.values()}
    if missing:
        print(f"Not in these logs: {', '.join(sorted(missing))}", file=sys.stderr)
        return 2
    if options.json:
        print(json.dumps(report.data(trace, len(events)), indent=2))
    else:
        print(report.text(trace, len(events)), end="")
    if unread:
        return 2
    return int(any(trace.status(door) in ("open", "check") for door in trace.doors.values()))
