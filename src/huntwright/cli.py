"""Command line interface."""

from __future__ import annotations

import argparse
import json
import logging
import os
import shlex
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from huntwright import __version__
from huntwright.demo import run_demo
from huntwright.detect.run import packaged_rules_dir, run_detections
from huntwright.evaluate import score_case
from huntwright.export import iter_ecs, iter_ocsf, write_ndjson
from huntwright.files import PathRefusal, case_db_path
from huntwright.hunt import HuntError, run_hunt
from huntwright.ingest.run import MAX_WORKERS_ALLOWED, ingest_paths
from huntwright.report import alert_by_id, build_navigator_layer, build_report, render_markdown
from huntwright.store import CaseStore
from huntwright.timeutil import parse_time, parse_zone
from huntwright.triage import (
    STATUSES,
    add_note,
    clean_author,
    clean_note,
    history_for,
    list_cases,
    notes_for,
    set_status,
)
from huntwright.tuning import load_tuning
from huntwright.web.access import ROLES, new_token, parse_operators, token_digest
from huntwright.web.server import serve


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    # Accept --case-dir before or after the subcommand.
    pre = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    pre.add_argument("--case-dir", default="cases", help="directory that holds case databases")
    pre_args, remaining = pre.parse_known_args(raw)
    parser = argparse.ArgumentParser(
        prog="huntwright",
        allow_abbrev=False,
        description=(
            "Detect and investigate intrusions in Windows, Linux, cloud, identity, SaaS audit "
            "and application logs. "
            "--case-dir may appear before or after the command."
        ),
    )
    parser.add_argument("--version", action="version", version=f"huntwright {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    ingest = sub.add_parser("ingest", parents=[pre], allow_abbrev=False, help="normalize log exports into a case")
    ingest.add_argument("--case", required=True)
    ingest.add_argument("--input", action="append", required=True, dest="inputs")
    ingest.add_argument(
        "--text-time-zone",
        default="UTC",
        help=(
            "IANA zone (such as America/Chicago) of text logs that carry no offset: Splunk text "
            "event logs, ausearch -i output, classic syslog lines and application text logs"
        ),
    )
    ingest.add_argument(
        "--workers",
        type=_workers,
        default=None,
        help="processes that normalize records (0 for none); by default chosen from input size and CPU count",
    )

    detect = sub.add_parser("detect", parents=[pre], allow_abbrev=False, help="run Sigma rules and native analytics")
    detect.add_argument("--case", required=True)
    detect.add_argument(
        "--rules",
        action="append",
        default=[],
        help="directory of Sigma rules to run beside the packaged ones (repeatable, searched recursively)",
    )
    detect.add_argument(
        "--no-default-rules",
        action="store_true",
        help="run only the --rules directories, not the packaged Sigma rules",
    )
    detect.add_argument(
        "--tuning",
        default="",
        help="YAML file of allowed activity, severity and threshold changes, and account aliases",
    )

    hunt = sub.add_parser("hunt", parents=[pre], allow_abbrev=False, help="run a read-only SQL query")
    hunt.add_argument("--case", required=True)
    hunt.add_argument("--query", required=True)
    hunt.add_argument("--limit", type=int, default=100)

    report = sub.add_parser(
        "report",
        parents=[pre],
        allow_abbrev=False,
        help="write a redacted JSON or Markdown report, an ATT&CK Navigator layer, or alerts as ECS or OCSF",
    )
    report.add_argument("--case", required=True)
    report.add_argument("--format", choices=("json", "md", "navigator", "ecs", "ocsf"), default="md")
    report.add_argument("--output", required=True)
    report.add_argument(
        "--full",
        action="store_true",
        help="export every chain and alert; the default report keeps the top chains and alerts",
    )

    serve_parser = sub.add_parser("serve", parents=[pre], allow_abbrev=False, help="open the local investigation UI")
    serve_parser.add_argument("--case", required=True)
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8765)
    serve_parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow a bind outside loopback; the UI then asks for an access token",
    )
    serve_parser.add_argument(
        "--token-file",
        type=Path,
        help="read the access token for a remote bind from this file (otherwise one is made and printed)",
    )
    serve_parser.add_argument(
        "--operators",
        type=Path,
        help="sign operators in with their own tokens from this file, made with the operator command; "
        "sign-in is then asked for on any bind",
    )
    serve_parser.add_argument("--tls-cert", type=Path, help="PEM certificate to serve the UI over TLS")
    serve_parser.add_argument("--tls-key", type=Path, help="PEM private key for --tls-cert")

    evaluate = sub.add_parser(
        "eval", parents=[pre], allow_abbrev=False, help="score alerts against a label file when one exists"
    )
    evaluate.add_argument("--case", required=True)
    evaluate.add_argument("--labels", default="")
    evaluate.add_argument("--output", default="")

    demo = sub.add_parser(
        "demo", parents=[pre], allow_abbrev=False, help="build a sample case from invented logs and run detections"
    )
    demo.add_argument("--case", default="demo")

    sub.add_parser("cases", parents=[pre], allow_abbrev=False, help="list cases with their alert and open alert counts")

    triage = sub.add_parser(
        "triage", parents=[pre], allow_abbrev=False, help="set an alert's triage status or add a note, or show both"
    )
    triage.add_argument("--case", required=True)
    triage.add_argument("--alert", required=True, help="alert id, as shown by report or the UI")
    triage.add_argument("--status", choices=STATUSES)
    triage.add_argument("--note", help="note text; secrets in it are redacted before it is stored")
    triage.add_argument("--author", help="name to record with the status change or note")

    operator = sub.add_parser(
        "operator",
        parents=[pre],
        allow_abbrev=False,
        help="make an access token for one operator and print the entry for an operators file",
    )
    operator.add_argument("--name", required=True, help="the operator's name, recorded with what they triage")
    operator.add_argument("--role", choices=ROLES, default="analyst", help="viewer can read but not triage or hunt")

    args = parser.parse_args(remaining)
    args.case_dir = pre_args.case_dir
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if args.command == "ingest":
            return _ingest(args)
        if args.command == "detect":
            return _detect(args)
        if args.command == "hunt":
            return _hunt(args)
        if args.command == "report":
            return _report(args)
        if args.command == "serve":
            return _serve(args)
        if args.command == "eval":
            return _eval(args)
        if args.command == "demo":
            return _demo(args)
        if args.command == "cases":
            return _cases(args)
        if args.command == "triage":
            return _triage(args)
        if args.command == "operator":
            return _operator(args)
    except (HuntError, PathRefusal, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 2


def _open(args: argparse.Namespace, *, create: bool = False) -> CaseStore:
    path = case_db_path(args.case, Path(args.case_dir), create=create)
    return CaseStore(path)


def _workers(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a whole number") from exc
    if not 0 <= value <= MAX_WORKERS_ALLOWED:
        raise argparse.ArgumentTypeError(f"must be from 0 to {MAX_WORKERS_ALLOWED}")
    return value


def _ingest(args: argparse.Namespace) -> int:
    inputs = [Path(item) for item in args.inputs]
    zone = parse_zone(args.text_time_zone)
    with _open(args, create=True) as store:
        report = ingest_paths(store, inputs, text_zone=zone, workers=args.workers)
    print(report.to_json())
    return 0


def _shell_quote(value: str, windows: bool = os.name == "nt") -> str:
    """Quote a value for a command the user will paste into their own shell."""
    if windows:
        # shlex writes POSIX single quotes, which cmd.exe does not read, and it quotes every
        # path that holds a backslash.
        return subprocess.list2cmdline([value])
    return shlex.quote(value)


def _demo(args: argparse.Namespace) -> int:
    result = run_demo(Path(args.case_dir), args.case)
    print(f"Wrote invented logs to {result.logs_dir}")
    print(f"Stored {result.ingest.stored} events in {result.case_path}")
    print(f"Raised {len(result.alerts)} alerts:")
    for alert in sorted(result.alerts, key=lambda item: (item.event_time or datetime.min, item.analytic_id)):
        when = f"{alert.event_time:%Y-%m-%d %H:%M}" if alert.event_time else "time unknown    "
        print(f"  {when}  {alert.severity:<8}  {alert.title}")
    where = "" if args.case_dir == "cases" else f" --case-dir {_shell_quote(args.case_dir)}"
    case = _shell_quote(args.case)
    print("Next:")
    print(f"  huntwright report --case {case}{where} --output report.md")
    print(f"  huntwright serve --case {case}{where}")
    print(f"  huntwright report --case {case}{where} --format ocsf --output alerts.ocsf.ndjson")
    return 0


def _detect(args: argparse.Namespace) -> int:
    rules = [Path(item) for item in args.rules]
    if not args.no_default_rules:
        rules.insert(0, packaged_rules_dir())
    elif not rules:
        print("detect: --no-default-rules needs at least one --rules directory", file=sys.stderr)
        return 2
    # Read the tuning file before opening the case, so a bad file changes nothing.
    tuning = load_tuning(Path(args.tuning)) if args.tuning else None
    with _open(args) as store:
        report, _alerts = run_detections(store, rules, tuning)
    print(
        json.dumps(
            {
                "rules_loaded": report.rules_loaded,
                "rule_error_count": len(report.rule_errors),
                "partial_rule_count": len(report.partial_rules),
                "rule_errors": report.rule_errors,
                "partial_rules": report.partial_rules,
                "alerts": report.alerts,
                "sigma_alerts": report.sigma_alerts,
                "native_alerts": report.native_alerts,
                "truncated_rules": report.truncated_rules,
                "suppressed": report.suppressed,
                "tuning": report.tuning,
            },
            indent=2,
        )
    )
    return 0


def _hunt(args: argparse.Namespace) -> int:
    with _open(args) as store:
        store.rebuild_deduped()
        result = run_hunt(store, args.query, args.limit)
    print(json.dumps(result, indent=2, default=_json_default))
    return 0


def _report(args: argparse.Namespace) -> int:
    with _open(args) as store:
        if args.format in {"ecs", "ocsf"}:
            documents = iter_ecs(store) if args.format == "ecs" else iter_ocsf(store)
            count = write_ndjson(documents, args.output)
            print(f"wrote {count} alerts to {args.output}")
            return 0
        if args.format == "navigator":
            layer = build_navigator_layer(store, f"Huntwright case {args.case}")
            Path(args.output).write_text(json.dumps(layer, indent=2), encoding="utf-8")
            print(f"wrote {args.output}")
            return 0
        report = build_report(store, full=bool(args.full))
    text = json.dumps(report, indent=2, default=_json_default) if args.format == "json" else render_markdown(report)
    Path(args.output).write_text(text, encoding="utf-8")
    print(f"wrote {args.output}")
    return 0


def _serve(args: argparse.Namespace) -> int:
    with _open(args) as store:
        store.rebuild_deduped()
        serve(
            store,
            args.case,
            args.host,
            args.port,
            allow_remote=args.allow_remote,
            token_file=args.token_file,
            operators_file=args.operators,
            tls_cert=args.tls_cert,
            tls_key=args.tls_key,
            case_root=Path(args.case_dir),
        )
    return 0


def _cases(args: argparse.Namespace) -> int:
    print(json.dumps({"cases": list_cases(Path(args.case_dir))}, indent=2))
    return 0


def _triage(args: argparse.Namespace) -> int:
    if args.note is not None:
        # Check the note before changing anything, so a bad note leaves the status as it was.
        clean_note(args.note)
    clean_author(args.author)
    with _open(args) as store:
        if args.status:
            set_status(store, args.alert, args.status, args.author)
        if args.note is not None:
            add_note(store, args.alert, args.note, args.author)
        alert = alert_by_id(store, args.alert, evidence=False)
        if alert is None:
            raise ValueError("no alert with that id in this case")
        shown = {
            "alert_id": args.alert,
            "title": alert["title"],
            "status": alert["status"],
            "status_by": alert["status_by"],
            "status_at": alert["status_at"],
        }
        extra = {"notes": notes_for(store, args.alert), "history": history_for(store, args.alert)}
        print(json.dumps({**shown, **extra}, indent=2))
    return 0


def _operator(args: argparse.Namespace) -> int:
    token = new_token()
    entry = f'  - name: {args.name}\n    role: {args.role}\n    token_sha256: "{token_digest(token)}"\n'
    # Checked the way serve will read it, so a name it would refuse is refused here.
    parse_operators(("operators:\n" + entry).encode())
    print(f"Access token for {args.name}. It is shown once and stored nowhere; pass it on privately.")
    print(token)
    print("\nAdd this entry under 'operators:' in the file given to serve --operators:")
    print(entry, end="")
    return 0


def _eval(args: argparse.Namespace) -> int:
    with _open(args) as store:
        if not args.labels:
            report = build_report(store)
            payload = {
                "mode": "unlabelled",
                "alerts": report["alerts"],
                "chains": report["chains"],
                "note": "No label file was provided. Pass --labels when a huntwright.eval.v1 file exists.",
            }
        else:
            payload = score_case(store, Path(args.labels))
            payload["mode"] = "labelled"
    text = json.dumps(payload, indent=2, default=_json_default)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    print(text)
    return 0


def _json_default(value: object) -> str:
    parsed = parse_time(value)
    if parsed is not None and not isinstance(value, str):
        return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(value)
