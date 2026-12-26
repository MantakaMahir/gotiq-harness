"""Command line for Kaiken."""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, NoReturn

from kaiken import __version__, doctor, setup
from kaiken.coach import render_case_list
from kaiken.errors import HarnessError
from kaiken.gates import SEVERITIES, evaluate_stage, is_approved, report_recorded
from kaiken.install import HOSTS, install, preflight_host_configs
from kaiken.loop import SANDBOX_EGRESS_NOTE, LoopResult, run_loop
from kaiken.playbook import VALID_APPROACHES, VALID_MODES, VALID_TRACKS, stage_ids
from kaiken.providers import Provider, resolve_provider
from kaiken.report import export_content, findings
from kaiken.resume import (
    build_resume_brief,
    ensure_resumable,
    load_run_json,
    remaining_minutes,
    resolve_run_id,
)
from kaiken.sandbox import (
    DEFAULT_IMAGE,
    OUTDATED_NOTE,
    SandboxManager,
    build_sandbox_image,
    docker_available,
    image_exists,
    image_is_outdated,
)
from kaiken.scan import (
    build_scan_plan,
    create_scan_case,
    has_findings,
    plan_task,
    resolve_header_env,
)
from kaiken.scope import ShellNetworkPolicy, describe_deny_entries
from kaiken.service import Harness
from kaiken.skills import list_skills, skill_text

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2
EXIT_UNFINISHED = 3
EXIT_USAGE = 64
EXIT_CODE_NOTE = (
    "Exit codes: 0 success; 1 error; 2 scan found a proven finding at or above "
    "--fail-on; 3 unfinished scan; 64 usage or argument error. Earlier builds "
    "returned 2 for both a finding and a usage error; check 64 for usage errors."
)
SCAN_EXIT_NOTE = (
    "Exit codes: 0 clean or below --fail-on after a recorded report (or a case closed "
    "with a reason) with at least one answered request; 1 error (missing model or key, "
    "Docker unavailable or another setup error); 2 proven finding at or above "
    "--fail-on; 3 unfinished scan (target did not answer preflight, report gate not "
    "recorded, case not closed with a reason, or no HTTP answer); 64 usage or "
    "argument error (unknown option or bad value). Earlier builds used 2 for usage "
    "errors too, which was confused with a finding."
)


class _Parser(argparse.ArgumentParser):
    """Argument parser that keeps usage errors apart from finding exit code 2."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


PROVIDER_CHOICES = ("anthropic", "openai", "openai-compatible", "openrouter", "ollama")
FAIL_ON_CHOICES = ("none", "info", "low", "medium", "high", "critical")


def _add_metadata_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--cwe", default="", help="CWE id such as CWE-79 (optional)")
    p.add_argument("--cvss", default="", help="CVSS v3.1 base vector (optional)")
    p.add_argument("--file", default="", help="real source file relative to the project root")
    p.add_argument("--line", type=int, default=None, help="positive line number inside --file")


def _add_path(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--path", "-p", default=".", help="project folder (default: current folder)"
    )


def _add_open_egress(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--open-egress",
        action="store_true",
        help="let sandbox commands reach hosts outside recorded scope (default: blocked). "
        "Needs the shell-network approval and is only for an isolated network",
    )


def _add_oob_network(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--oob-network",
        action="store_true",
        help="allow the callback listener to bind a non-loopback interface (default: loopback only)",
    )


def _add_cost_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-cost",
        type=float,
        default=None,
        help="maximum model spend in US dollars from .kaiken/prices.json "
        "(refuses before any call when the model has no price)",
    )
    parser.add_argument(
        "--helper-model",
        default="",
        help="model for helper roles such as subagents (default: .kaiken/models.json)",
    )
    parser.add_argument(
        "--fallback-model",
        action="append",
        default=None,
        metavar="MODEL",
        help="model to try when the active model fails (repeatable; rests the failing model)",
    )


def _add_proxy(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--proxy",
        default="",
        help="send HTTP tool traffic through this proxy URL (default: ignore system proxies)",
    )


def _add_tls_cert(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--tls-cert",
        default="",
        metavar="PATH",
        help="trust this PEM or DER certificate for HTTPS tools and pin its public key in the "
        "browser (for self-signed local targets)",
    )


def _interval_ms(value: str) -> int:
    """argparse type for --min-interval-ms: a whole number in 0..10000, else exit 64."""
    try:
        ms = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"must be a whole number of ms (got {value!r})") from None
    if not 0 <= ms <= 10000:
        raise argparse.ArgumentTypeError("must be between 0 and 10000 ms")
    return ms


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kaiken",
        description="Kaiken: the open security harness for any AI agent.",
        epilog=EXIT_CODE_NOTE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"kaiken {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="set up Kaiken and create the first case")
    _add_path(p)
    p.add_argument("--name", help="case title (default: project folder name)")
    p.add_argument("--track", choices=VALID_TRACKS, default="engineer")
    p.add_argument("--mode", choices=VALID_MODES, default="guided")

    p = sub.add_parser("new", help="create another case and make it active")
    _add_path(p)
    p.add_argument("--title", help="case title")
    p.add_argument("--track", choices=VALID_TRACKS, default=None)
    p.add_argument("--mode", choices=VALID_MODES, default=None)

    p = sub.add_parser("cases", help="list cases in this project")
    _add_path(p)

    p = sub.add_parser("use", help="make one case active")
    _add_path(p)
    p.add_argument("case_id")

    p = sub.add_parser("status", help="show case, stage, gate and blockers")
    _add_path(p)

    p = sub.add_parser("case", help="print the active case as JSON (scope, rules, hypotheses)")
    _add_path(p)

    p = sub.add_parser("next", help="show the checklist and coaching for the current stage")
    _add_path(p)

    p = sub.add_parser("explain", help="explain any stage")
    _add_path(p)
    p.add_argument("stage", choices=stage_ids())

    p = sub.add_parser("check", help="check the current gate (exit 1 when blocked)")
    _add_path(p)

    p = sub.add_parser(
        "set",
        help="set a case field (value is JSON or text)",
        description="Set a case field. Values are JSON or plain text where the field accepts it.",
        epilog=(
            "Editable fields:\n"
            "  title\n"
            "  scope (JSON object), scope.authorization, scope.allow, scope.deny, scope.rules,\n"
            "  scope.identities (named users: env-only login recipes, no plaintext secrets),\n"
            "  scope.budget.max_requests, scope.budget.max_minutes, scope.budget.max_usd,\n"
            "  scope.roe (JSON object: hours, max_requests_per_minute, forbidden),\n"
            "  scope.marker (true, false or JSON object: enabled, header), scope.authorized_by\n"
            "  target (JSON object)\n"
            "  map.summary, map.assets, map.entrypoints, map.trust_boundaries,\n"
            "  map.threat_model (JSON object: attacker, critical)\n"
            "  report (JSON object), report.title, report.severity, report.summary,\n"
            "  report.steps, report.impact, report.fix, report.verification,\n"
            "  report.hypothesis_id, report.evidence_ids, report.coverage, report.private,\n"
            "  report.root_cause, report.cwe, report.cvss, report.file, report.line\n"
            "  fix (JSON object), fix.proposal, fix.owner, fix.applied, fix.link\n"
            "  retest (JSON object), retest.security_property, retest.revision,\n"
            "  retest.outcome, retest.reason, retest.poc_passed, retest.property_passed,\n"
            "  retest.evidence_ids, retest.notes\n"
            "  retro (JSON object), retro.learned, retro.pattern\n"
            "  evidence.<id>.redacted (true or false)\n"
            "\n"
            "Values: JSON for objects and lists, or plain text for single values. List fields\n"
            "accept a JSON list, or plain text with one item per line. report.steps,\n"
            "report.coverage, report.evidence_ids and retest.evidence_ids accept plain text.\n"
            "Numbers take digits only. Booleans take true or false.\n"
            "\n"
            "Examples:\n"
            '  kaiken set scope.authorization "YOUR AUTHORIZATION NOTE"\n'
            "  kaiken set scope.budget.max_requests 40\n"
            '  kaiken add scope.allow "http://127.0.0.1:3000"\n'
            "  kaiken set report.private true\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_path(p)
    p.add_argument("field", help="field name from the list above")
    p.add_argument("value", help="JSON value or plain text")

    p = sub.add_parser("add", help="append an item to a case list (item is JSON or text)")
    _add_path(p)
    p.add_argument("list_field")
    p.add_argument("item")

    hyp = sub.add_parser("hypothesis", help="manage hypotheses")
    hyp_sub = hyp.add_subparsers(dest="hyp_command", required=True)
    p = hyp_sub.add_parser("add", help="add a hypothesis")
    _add_path(p)
    p.add_argument("--title", required=True)
    p.add_argument("--bug-class", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--why", required=True)
    p.add_argument("--impact", required=True)
    p.add_argument("--test-plan", required=True)
    p.add_argument("--risk", choices=["read_only", "active", "write"], default="read_only")
    p.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="",
        help="severity if this lead proves out (optional)",
    )
    p.add_argument(
        "--grants",
        default="",
        help="powers this finding grants if proven, comma-separated (at most 5)",
    )
    p.add_argument(
        "--needs",
        default="",
        help="powers this finding needs first, comma-separated (at most 5)",
    )
    _add_metadata_args(p)

    ev = sub.add_parser("evidence", help="manage evidence")
    ev_sub = ev.add_subparsers(dest="ev_command", required=True)
    p = ev_sub.add_parser("add", help="add evidence")
    _add_path(p)
    p.add_argument("--kind", required=True, help="request, response, code, log or other")
    p.add_argument("--summary", required=True)
    p.add_argument("--reference", default="", help="file:line, URL or path")
    p.add_argument("--hypothesis", default="", help="hypothesis id to link, for example H-1")
    p.add_argument("--redacted", action="store_true", help="set only after secrets are removed")
    p.add_argument(
        "--request-id",
        default="",
        help="recorded HTTP request id this evidence cites, for example REQ-1",
    )
    p.add_argument(
        "--role",
        default="",
        choices=["", "normal", "attack", "control", "repeat"],
        help="role of the recorded request: normal, attack, control or repeat",
    )
    p.add_argument(
        "--account",
        default="",
        help="test account that sent the recorded request, for example alice (requires --request-id)",
    )
    p.add_argument("--file", default="", help="code evidence file relative to the project root")
    p.add_argument("--start-line", type=int, default=None, help="first line of the exact quote")
    p.add_argument("--end-line", type=int, default=None, help="last line of the exact quote")
    p.add_argument("--quote", default="", help="exact source lines; must match the file")

    p = sub.add_parser(
        "verify", help="run a fresh blind second check for a proven finding and record the result"
    )
    _add_path(p)
    p.add_argument("hypothesis_id", help="proven hypothesis id, for example H-1")
    p.add_argument("--provider", choices=PROVIDER_CHOICES, default=None)
    p.add_argument(
        "--model",
        default=None,
        help="verification model (or set KAIKEN_VERIFY_MODEL; falls back to KAIKEN_MODEL)",
    )
    p.add_argument(
        "--header-env",
        action="append",
        default=[],
        metavar="HEADER=ENV_VAR",
        help="attach HEADER to in-scope requests, reading its value from ENV_VAR (repeatable)",
    )

    p = sub.add_parser("source", help="scan local source for routes and risky-call leads")
    _add_path(p)
    p.add_argument(
        "source_path", metavar="path", help="source folder or file relative to the project root"
    )
    p.add_argument("--json", action="store_true", help="print the full result as JSON")

    can = sub.add_parser("canary", help="manage planted secret canaries")
    can_sub = can.add_subparsers(dest="canary_command", required=True)
    p = can_sub.add_parser("add", help="generate a canary and show its value once to the owner")
    _add_path(p)
    p.add_argument("--name", required=True, help="short name for this canary")
    p.add_argument("--notes", default="", help="private note about where it was placed")
    p.add_argument("--location", default="", help="where it was placed, for example GET /debug")
    p = can_sub.add_parser("list", help="list canary metadata without values")
    _add_path(p)
    p = can_sub.add_parser("remove", help="remove a canary by id")
    _add_path(p)
    p.add_argument("canary_id")
    p = can_sub.add_parser(
        "check", help="check recorded answers for canaries and clean older .kaiken files"
    )
    _add_path(p)
    p.add_argument("--request-id", default="", help="scan one recorded request, for example REQ-1")
    p.add_argument("--limit", type=int, default=200, help="how many recent answers to scan")

    p = sub.add_parser("prove", help="mark a hypothesis proven with proof and evidence ids")
    _add_path(p)
    p.add_argument("hypothesis_id")
    p.add_argument("--proof", required=True)
    p.add_argument(
        "--evidence", required=True, help="comma-separated evidence ids, for example E-1,E-2"
    )
    p.add_argument(
        "--step", action="append", default=[], dest="steps", help="a step to reproduce (repeatable)"
    )
    p.add_argument("--fix", default="", help="concise fix for this finding (optional)")
    p.add_argument("--verification", default="", help="how to verify the fix (optional)")
    p.add_argument("--severity", default="", choices=["", *SEVERITIES], help="rating of the proof")
    p.add_argument(
        "--severity-reason", default="", help="why it is not one level lower (high and critical)"
    )
    p.add_argument(
        "--grants",
        default="",
        help="powers this finding grants, comma-separated (at most 5)",
    )
    p.add_argument(
        "--needs",
        default="",
        help="powers this finding needs first, comma-separated (at most 5)",
    )
    _add_metadata_args(p)

    p = sub.add_parser("resolve", help="resolve a lead without proof")
    _add_path(p)
    p.add_argument("hypothesis_id")
    p.add_argument(
        "--status",
        choices=["not_reproduced", "inconclusive", "dropped", "unconfirmed"],
        required=True,
    )
    p.add_argument("--note", default="")

    p = sub.add_parser(
        "approve",
        help="approve a hypothesis, fix or http-write (asks for confirmation at the terminal)",
        description="Shows what will be approved and asks you to type the scope back. It only "
        "works at an interactive terminal, so an agent cannot approve its own tests.",
    )
    _add_path(p)
    p.add_argument("scope")
    p.add_argument("--reason", required=True)
    p.add_argument("--by", required=True, help="who approved it (a person's name)")

    p = sub.add_parser("mode", help="switch between guided and pro mode")
    _add_path(p)
    p.add_argument("mode", choices=VALID_MODES)

    p = sub.add_parser("advance", help="move to the next stage when the gate passes")
    _add_path(p)
    p.add_argument(
        "--skip", default="", help="reason to skip the current stage (optional stages only)"
    )

    p = sub.add_parser(
        "record-created",
        help="record an account or object the test created, for cleanup and policy",
    )
    _add_path(p)
    p.add_argument("description", help="what was created, for example 'test order' or 'user alice'")
    p.add_argument("--url", default="", help="URL of the created object")
    p.add_argument("--kind", default="object", help="account, record, upload or object")
    p.add_argument("--note", default="", help="cleanup note")

    p = sub.add_parser(
        "body-fields",
        help="probe which body fields a route accepts on an object the test created (lead, not proof)",
    )
    _add_path(p)
    p.add_argument("request_id", help="recorded creating request id, for example REQ-1")
    p.add_argument("--limit", type=int, default=60, help="maximum probes (hard cap 60)")
    p.add_argument("--identity", choices=list(("operator", "none", "custom")), default="operator")
    p.add_argument("--hypothesis", default="", help="hypothesis id for approval checks")
    _add_proxy(p)
    _add_tls_cert(p)

    p = sub.add_parser(
        "request-scope",
        help="ask a person to add a target to scope.allow (records a pending request)",
    )
    _add_path(p)
    p.add_argument("target", help="in-scope entry to request, for example http://host:port/api")
    p.add_argument("--reason", required=True, help="why the target is needed")

    p = sub.add_parser(
        "answer-scope",
        help="person-only answer to a scope request (approve or deny)",
    )
    _add_path(p)
    p.add_argument("request_id", help="scope request id, for example SR-1")
    p.add_argument("--decision", choices=["approve", "deny"], required=True)
    p.add_argument("--by", required=True, help="name of the person answering")
    p.add_argument("--reason", required=True, help="why approved or denied")

    p = sub.add_parser("close", help="close the case with an honest reason")
    _add_path(p)
    p.add_argument("--reason", required=True)

    p = sub.add_parser("report", help="print the Markdown report")
    _add_path(p)

    pf = sub.add_parser("proof", help="manage saved proof scripts")
    pf_sub = pf.add_subparsers(dest="proof_command", required=True)
    p = pf_sub.add_parser("save", help="save a proof script under .kaiken/proofs")
    _add_path(p)
    p.add_argument("name", help="short name for the proof script")
    p.add_argument("--file", required=True, help="path to a Python proof script file")
    p.add_argument("--hypothesis", default="", help="hypothesis id to link, for example H-1")
    p = pf_sub.add_parser("list", help="list saved proof scripts")
    _add_path(p)
    p = pf_sub.add_parser("show", help="print one saved proof script")
    _add_path(p)
    p.add_argument("proof_id")
    p = pf_sub.add_parser("run", help="run a saved proof script in attack and control mode")
    _add_path(p)
    p.add_argument("proof_id")
    p.add_argument("--hypothesis", default="", help="hypothesis id to link, for example H-1")
    p.add_argument("--timeout", type=int, default=120)

    p = sub.add_parser("retest", help="run the saved proof against the current app")
    _add_path(p)
    p.add_argument("proof_id", nargs="?", default="")
    p.add_argument("--request-id", default="", help="recorded proof request id for the old step")
    p.add_argument(
        "--variants", default="", help="JSON list of two or three variant request objects"
    )
    p.add_argument("--normal", default="", help="JSON normal request object")
    p.add_argument("--hypothesis", default="")
    p.add_argument("--revision", default="", help="revision or environment being retested")
    p.add_argument("--property", default="", help="security property that must hold")
    p.add_argument("--timeout", type=int, default=120)

    p = sub.add_parser("surface", help="show API endpoint coverage for the active case")
    _add_path(p)
    p.add_argument("--json", action="store_true", help="print the full summary as JSON")
    p.add_argument(
        "--skip",
        default="",
        metavar="ENDPOINT_ID",
        help="skip one untested endpoint, or 'rest' to mark remaining ones not reached when "
        "the request budget is spent (needs --reason)",
    )
    p.add_argument("--reason", default="", help="why the endpoint cannot be tested safely")

    kn = sub.add_parser("known", help="manage target-scoped known issues")
    kn_sub = kn.add_subparsers(dest="known_command", required=True)
    p = kn_sub.add_parser("list", help="list known issues")
    _add_path(p)
    p.add_argument("--json", action="store_true", help="print known issues as JSON")
    p = kn_sub.add_parser("add", help="add a proven finding from the active case as known")
    _add_path(p)
    p.add_argument(
        "--finding",
        required=True,
        metavar="HYPOTHESIS_ID",
        help="proven hypothesis id, for example H-1",
    )
    p.add_argument("--note", default="", help="short note shown on matching findings")
    p = kn_sub.add_parser("import", help="import known issues from an explicit JSON file")
    _add_path(p)
    p.add_argument("--file", required=True, help="path to a JSON file with known issues")

    p = sub.add_parser(
        "import-har",
        help="import a HAR file into the unified traffic log as via=har (sends nothing)",
    )
    _add_path(p)
    p.add_argument("har_path", help="path to the .har file")

    p = sub.add_parser(
        "export",
        help="write the report or findings (md, html, json, sarif, csv or coverage) to a file",
    )
    _add_path(p)
    p.add_argument("--out", default="kaiken-report.md")
    p.add_argument(
        "--format",
        choices=["md", "html", "json", "sarif", "csv", "coverage"],
        default=None,
        help="output format (default: inferred from the file extension, otherwise md)",
    )

    p = sub.add_parser("setup", help="set up Kaiken: create the first case and connect a host")
    _add_path(p)
    p.add_argument("--host", default="auto", help="host id, 'auto' (detect) or 'all'")
    p.add_argument("--track", choices=VALID_TRACKS, default="engineer")
    p.add_argument("--mode", choices=VALID_MODES, default="guided")
    p.add_argument("--name", default="", help="case title (default: project folder name)")
    p.add_argument("--dry-run", action="store_true", help="show the plan and write nothing")

    p = sub.add_parser("doctor", help="check the environment, project and provider setup")
    _add_path(p)
    p.add_argument("--json", action="store_true", help="print the report as JSON")

    p = sub.add_parser(
        "run",
        help="run Kaiken's own agent loop on the active case",
        epilog=SANDBOX_EGRESS_NOTE,
    )
    _add_path(p)
    p.add_argument(
        "task", nargs="?", default="", help="task for the agent (default: continue the active case)"
    )
    p.add_argument("--provider", choices=PROVIDER_CHOICES, default=None)
    p.add_argument("--model", default=None, help="model name (or set KAIKEN_MODEL)")
    p.add_argument(
        "--approach",
        choices=VALID_APPROACHES,
        default="hybrid",
        help="testing style: tool-first, model-led chain or hybrid (default: hybrid)",
    )
    p.add_argument("--max-turns", type=int, default=20, help="maximum model turns (default: 20)")
    _add_cost_options(p)
    p.add_argument(
        "--resume", default="", metavar="RUN_ID", help="resume a recorded run (accepts 'last')"
    )
    p.add_argument(
        "--min-interval-ms",
        type=_interval_ms,
        default=None,
        help="minimum ms between HTTP requests (0-10000); resume keeps the recorded value",
    )
    p.add_argument(
        "--header-env",
        action="append",
        default=[],
        metavar="HEADER=ENV_VAR",
        help="attach HEADER to in-scope requests, reading its value from ENV_VAR "
        "(repeatable; the value never lands in the case, logs or output)",
    )
    p.add_argument(
        "--workspace-write",
        action="store_true",
        help="mount the project read-write in the sandbox (default: read-only)",
    )
    p.add_argument(
        "--no-sandbox",
        action="store_true",
        help="disable the Docker sandbox tools for this run",
    )
    _add_open_egress(p)
    _add_oob_network(p)
    _add_proxy(p)
    _add_tls_cert(p)
    p.add_argument(
        "--no-agents", action="store_true", help="disable read-only subagents for this run"
    )
    p.add_argument("--quiet", action="store_true", help="do not print the tool trace to stderr")

    p = sub.add_parser(
        "scan",
        help="run an autonomous, scope-gated security scan against targets you own",
        epilog=SANDBOX_EGRESS_NOTE + "\n\n" + SCAN_EXIT_NOTE,
    )
    _add_path(p)
    p.add_argument(
        "--target", "-t", action="append", default=[], help="URL, host or path (repeatable)"
    )
    p.add_argument(
        "--target-list", action="append", default=[], help="file with one target per line"
    )
    p.add_argument(
        "--authorized-by",
        required=True,
        help="name of the person who authorised this scan and its scope",
    )
    p.add_argument("--authorization", default="", help="authorization note recorded in scope")
    p.add_argument("--allow", action="append", default=[], help="extra in-scope entry")
    p.add_argument("--deny", action="append", default=[], help="out-of-scope entry")
    p.add_argument("--rules", action="append", default=[], help="extra rule of engagement")
    p.add_argument("--name", default="", help="case title (default: Scan: first target)")
    p.add_argument("--mode", choices=["quick", "standard", "deep"], default="standard")
    p.add_argument(
        "--approach",
        choices=VALID_APPROACHES,
        default="hybrid",
        help="testing style: tool-first, model-led chain or hybrid (default: hybrid)",
    )
    p.add_argument("--max-turns", type=int, default=None, help="maximum model turns")
    p.add_argument("--max-requests", type=int, default=None, help="HTTP request budget")
    p.add_argument("--max-minutes", type=int, default=None, help="time budget in minutes")
    _add_cost_options(p)
    p.add_argument(
        "--min-interval-ms",
        type=_interval_ms,
        default=0,
        help="minimum ms between HTTP requests (0-10000)",
    )
    p.add_argument(
        "--allow-active",
        action="store_true",
        help="record a scope-wide approval for active tests (no write requests)",
    )
    p.add_argument(
        "--allow-write",
        action="store_true",
        help="record approval for active tests and write-class HTTP requests",
    )
    p.add_argument(
        "--workspace-write",
        action="store_true",
        help="mount the project read-write in the sandbox (default: read-only)",
    )
    p.add_argument(
        "--no-sandbox", action="store_true", help="do not use the Docker sandbox for this scan"
    )
    _add_open_egress(p)
    _add_oob_network(p)
    _add_proxy(p)
    _add_tls_cert(p)
    p.add_argument(
        "--allow-shell-network",
        action="store_true",
        help="record the shell-network approval for this scan (needed for --open-egress)",
    )
    p.add_argument("--no-agents", action="store_true", help="disable read-only subagents")
    p.add_argument(
        "--header-env",
        action="append",
        default=[],
        metavar="HEADER=ENV_VAR",
        help="attach HEADER to in-scope requests, reading its value from ENV_VAR "
        "(repeatable; the value never lands in the case, logs or output)",
    )
    p.add_argument("--instruction", default="", help="extra instruction from the operator")
    p.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="info",
        help="return exit code 2 when a proven finding reaches this severity "
        "(default: info; none disables only code 2, not unfinished code 3)",
    )
    p.add_argument("--provider", choices=PROVIDER_CHOICES, default=None)
    p.add_argument("--model", default=None, help="model name (or set KAIKEN_MODEL)")
    p.add_argument("--quiet", action="store_true", help="do not print the tool trace to stderr")

    p = sub.add_parser("runs", help="list agent-loop runs recorded in this project")
    _add_path(p)

    sb = sub.add_parser("sandbox", help="check or build the Docker sandbox image")
    sb_sub = sb.add_subparsers(dest="sandbox_command", required=True)
    p = sb_sub.add_parser("status", help="show Docker and sandbox image status")
    _add_path(p)
    p.add_argument("--image", default="", help=f"sandbox image (default: {DEFAULT_IMAGE})")
    p = sb_sub.add_parser("build", help="build the bundled Kali sandbox image")
    p.add_argument("--image", default="", help=f"image tag (default: {DEFAULT_IMAGE})")
    p.add_argument(
        "--dockerfile", default="", help="use a custom Dockerfile instead of the bundled one"
    )

    sk = sub.add_parser("skills", help="list and read the built-in security skill packs")
    sk_sub = sk.add_subparsers(dest="skills_command", required=True)
    sk_sub.add_parser("list", help="list skill pack names and descriptions")
    p = sk_sub.add_parser("show", help="print one skill pack")
    p.add_argument("name")

    p = sub.add_parser(
        "install",
        help="connect Kaiken to Claude Code, OpenCode, Codex, Cursor, Gemini CLI, Copilot or a skills host",
    )
    _add_path(p)
    p.add_argument("hosts", nargs="+", choices=[*HOSTS, "all"])
    p.add_argument(
        "--force",
        action="store_true",
        help="replace an existing SKILL.md that differs from this version",
    )

    p = sub.add_parser("mcp", help="run the MCP server (used by coding agents)")
    p.add_argument("path", nargs="?", default=".", help="project folder (default: current folder)")
    p.add_argument(
        "--lab-approvals",
        action="store_true",
        help="let the agent record approvals itself. For local labs only: reports mark these "
        "as not verified by a person",
    )
    p.add_argument(
        "--oob-network",
        action="store_true",
        help="let the MCP callback listener bind a non-loopback address when public_url is given. "
        "Loopback only by default",
    )
    p.add_argument(
        "--min-interval-ms",
        type=_interval_ms,
        default=0,
        help="minimum ms between HTTP requests (0-10000)",
    )
    p.add_argument(
        "--header-env",
        action="append",
        default=[],
        metavar="HEADER=ENV_VAR",
        help="attach HEADER to in-scope requests, reading its value from ENV_VAR "
        "(repeatable; the value never lands in the case, logs or output)",
    )
    _add_proxy(p)
    _add_tls_cert(p)

    sub.add_parser("version", help="print the version")
    return parser


def _harness(args: argparse.Namespace) -> Harness:
    harness = Harness(getattr(args, "path", "."))
    harness.store.refuse_old_folder()
    return harness


def _require_project_dir(path: str) -> Path:
    root = Path(path)
    if not root.exists():
        raise HarnessError(
            f"project folder {root} does not exist. Check the --path spelling or create it first."
        )
    if not root.is_dir():
        raise HarnessError(f"project path {root} is not a folder. Check the --path spelling.")
    return root


def _require_case(harness: Harness) -> None:
    if not harness.is_initialized():
        raise HarnessError("No Kaiken case in this project. Run `kaiken init` first.")


def _cmd_init(args: argparse.Namespace) -> int:
    from kaiken.install import private_files_note

    _require_project_dir(args.path)
    harness = _harness(args)
    case = harness.init(name=args.name, track=args.track, mode=args.mode)
    print(f"Created {case['id']} ({args.track}, {args.mode}) in {harness.store.state_dir}")
    note = private_files_note(harness.store.root)
    if note:
        print(note)
    print("Next: kaiken next")
    return EXIT_OK


def _cmd_new(args: argparse.Namespace) -> int:
    from kaiken.install import private_files_note

    _require_project_dir(args.path)
    harness = _harness(args)
    _require_case(harness)
    case = harness.new_case(title=args.title, track=args.track, mode=args.mode)
    print(f"Created and activated {case['id']} ({case['track']}, {case['mode']})")
    note = private_files_note(harness.store.root)
    if note:
        print(note)
    print("Next: kaiken next")
    return EXIT_OK


def _cmd_cases(args: argparse.Namespace) -> int:
    harness = _harness(args)
    try:
        active = harness.store.active_case_id()
    except HarnessError:
        active = None
    print(render_case_list(harness.list_cases(), active))
    broken = harness.store.broken_case_files()
    if broken:
        print("Broken case files (skipped): " + ", ".join(broken), file=sys.stderr)
    return EXIT_OK


def _cmd_use(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    harness.use_case(args.case_id)
    print(f"Active case: {args.case_id}")
    return EXIT_OK


def _cmd_status(args: argparse.Namespace) -> int:
    print(_harness(args).status_text())
    return EXIT_OK


def _cmd_case(args: argparse.Namespace) -> int:
    print(json.dumps(_harness(args).case(), indent=2, ensure_ascii=False))
    return EXIT_OK


def _cmd_next(args: argparse.Namespace) -> int:
    print(_harness(args).next_text())
    return EXIT_OK


def _cmd_explain(args: argparse.Namespace) -> int:
    print(_harness(args).explain(args.stage))
    return EXIT_OK


def _cmd_check(args: argparse.Namespace) -> int:
    harness = _harness(args)
    gate = harness.gate()
    print(harness.status_text())
    return EXIT_OK if gate.passed else EXIT_ERROR


def _confirm_scope_change(action: str) -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise HarnessError(
            f"changing scope after the scope stage ({action}) needs a person at a terminal. "
            "Run this command yourself in an interactive terminal."
        )
    print(f"About to {action} after the scope stage.")
    try:
        typed = input('Type "CONFIRM" to apply, or press Enter to cancel: ')
    except (EOFError, OSError):
        typed = ""
    if typed.strip() != "CONFIRM":
        raise HarnessError("not confirmed. Nothing was changed.")


def _canonical_field(field: str) -> str:
    from kaiken.store import path_parts

    return ".".join(path_parts(field))


def _set_needs_scope_confirmation(harness: Harness, field: str, raw_value: str) -> str:
    case = harness.case()
    if case.get("stage") == "scope":
        return ""
    canonical = _canonical_field(field)
    if canonical in (
        "scope",
        "scope.allow",
        "scope.budget",
        "scope.authorization",
        "scope.roe",
        "scope.marker",
    ) or canonical.startswith(("scope.budget.", "scope.allow.", "scope.roe.", "scope.marker.")):
        return f"set {canonical}"
    if canonical == "scope.deny":
        from kaiken.store import parse_value

        try:
            parsed = parse_value(raw_value)
        except Exception:
            return ""
        if isinstance(parsed, list):
            old = case.get("scope", {}).get("deny", [])
            old_items = old if isinstance(old, list) else []
            if any(item not in parsed for item in old_items):
                return "replace scope.deny and remove a deny rule"
    return ""


def _cmd_set(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    needed = _set_needs_scope_confirmation(harness, args.field, args.value)
    if needed:
        _confirm_scope_change(needed)
    print(harness.set_field(args.field, args.value))
    return EXIT_OK


def _cmd_add(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    if (
        _canonical_field(args.list_field) == "scope.allow"
        and harness.case().get("stage") != "scope"
    ):
        _confirm_scope_change("add to scope.allow")
    print(harness.add_item(args.list_field, args.item))
    return EXIT_OK


def _cmd_hypothesis_add(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    print(
        harness.add_hypothesis(
            title=args.title,
            bug_class=args.bug_class,
            target=args.target,
            why=args.why,
            impact=args.impact,
            test_plan=args.test_plan,
            risk=args.risk,
            severity=args.severity,
            grants=getattr(args, "grants", ""),
            needs=getattr(args, "needs", ""),
            cwe=getattr(args, "cwe", ""),
            cvss=getattr(args, "cvss", ""),
            file=getattr(args, "file", ""),
            line=getattr(args, "line", None),
        )
    )
    return EXIT_OK


def _cmd_evidence_add(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    print(
        harness.add_evidence(
            kind=args.kind,
            summary=args.summary,
            reference=args.reference,
            hypothesis_id=args.hypothesis,
            redacted=args.redacted,
            request_id=getattr(args, "request_id", ""),
            role=getattr(args, "role", ""),
            account=getattr(args, "account", ""),
            file=getattr(args, "file", ""),
            start_line=getattr(args, "start_line", None),
            end_line=getattr(args, "end_line", None),
            quote=getattr(args, "quote", ""),
        )
    )
    return EXIT_OK


def _cmd_canary(args: argparse.Namespace) -> int:
    from kaiken import canaries

    harness = _harness(args)
    command = getattr(args, "canary_command", "")
    if command == "add":
        result = canaries.add_canary(
            harness,
            name=args.name,
            notes=args.notes,
            location=args.location,
        )
        value = result["value"]
        print(f"Planted canary {result['id']} created.")
        print(f"Name: {result['name']}")
        if result["location"]:
            print(f"Location: {result['location']}")
        print(f"Value (shown once, not stored): {value}")
        print(
            "Place this value in the application, then remove it with "
            f"`kaiken canary remove {result['id']}` when done. Only its hash is stored, also after "
            "removal, so later answers stay redacted."
        )
        return EXIT_OK
    if command == "list":
        items = canaries.list_canaries(harness)
        if not items:
            print("No planted canaries in this case.")
            return EXIT_OK
        for item in items:
            line = f"{item['id']}  {item['name']}"
            if item["location"]:
                line += f"  [{item['location']}]"
            if item["notes"]:
                line += f"  {item['notes']}"
            if item.get("sent_from"):
                line += f"  (sent by the tester from REQ-{item['sent_from']}, no longer proof)"
            print(line)
        return EXIT_OK
    if command == "remove":
        removed = canaries.remove_canary(harness, args.canary_id)
        print(f"Removed planted canary {removed['id']} ({removed['name']}).")
        return EXIT_OK
    if command == "check":
        from kaiken.tools import canary_check

        print(
            canary_check(
                harness,
                request_id=getattr(args, "request_id", ""),
                limit=getattr(args, "limit", 200),
            )
        )
        return EXIT_OK
    raise HarnessError("canary needs a subcommand: add, list, remove or check")


def _cmd_verify(args: argparse.Namespace) -> int:
    from kaiken import agents
    from kaiken.tools import ToolOptions

    harness = _harness(args)
    default_headers, secret_header_names = resolve_header_env(getattr(args, "header_env", []) or [])
    config: dict = {}
    try:
        config = harness.store.load_config()
    except (HarnessError, OSError):
        config = {}

    def pick(env_name: str, key: str) -> str:
        env_value = os.environ.get(env_name, "")
        if isinstance(env_value, str) and env_value.strip():
            return env_value.strip()
        value = config.get(key)
        return value.strip() if isinstance(value, str) else ""

    explicit_model = args.model or pick("KAIKEN_VERIFY_MODEL", "verify_model")
    explicit_provider = args.provider or pick("KAIKEN_VERIFY_PROVIDER", "verify_provider")
    model = (explicit_model or os.environ.get("KAIKEN_MODEL", "")).strip()
    provider_name = (explicit_provider or os.environ.get("KAIKEN_PROVIDER", "")).strip() or None
    if not model:
        raise HarnessError(
            "verify needs a model: pass --model, or set KAIKEN_VERIFY_MODEL or KAIKEN_MODEL."
        )
    provider = resolve_provider(provider=provider_name, model=model)
    raw_main_model = config.get("model")
    main_model = (
        raw_main_model.strip()
        if isinstance(raw_main_model, str)
        else os.environ.get("KAIKEN_MODEL", "").strip()
    )
    model_source = (
        "separate"
        if (main_model and provider.model != main_model)
        or (not main_model and bool(explicit_model or explicit_provider))
        else "same"
    )
    record = agents.verify_and_record(
        harness,
        provider,
        args.hypothesis_id,
        base_options=ToolOptions(
            default_headers=default_headers,
            secret_header_names=secret_header_names,
        ),
        main_model=main_model,
        model_source=model_source,
        provider_name=str(getattr(provider, "alias", "") or ""),
    )
    print(
        f"Second check for {args.hypothesis_id}: {record['outcome']} "
        f"(model {record.get('model') or 'unknown'}, {record.get('model_source')})."
    )
    case = harness.case()
    gate = evaluate_stage({**case, "stage": "prove"}, root=harness.store.root)
    print(f"Prove gate: {'PASS' if gate.passed else f'BLOCKED ({len(gate.blockers)} blocker(s))'}")
    return EXIT_OK


def _cmd_source(args: argparse.Namespace) -> int:
    from kaiken import sourcecode

    harness = _harness(args)
    result = harness.record_source_routes(args.source_path)
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return EXIT_OK
    print(sourcecode.format_source_result(result))
    return EXIT_OK


def _cmd_prove(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    print(
        harness.prove_hypothesis(
            args.hypothesis_id,
            args.proof,
            args.evidence,
            steps=args.steps,
            fix=args.fix,
            verification=args.verification,
            severity=args.severity,
            severity_reason=args.severity_reason,
            grants=getattr(args, "grants", ""),
            needs=getattr(args, "needs", ""),
            cwe=getattr(args, "cwe", ""),
            cvss=getattr(args, "cvss", ""),
            file=getattr(args, "file", ""),
            line=getattr(args, "line", None),
        )
    )
    return EXIT_OK


def _cmd_resolve(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    print(harness.resolve_hypothesis(args.hypothesis_id, args.status, args.note))
    return EXIT_OK


def _cmd_approve(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    scope = args.scope.strip()
    text, digest = harness.approval_request(scope)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise HarnessError(
            "an approval needs a person at a terminal. Run this command yourself in an "
            "interactive terminal; it does not work from a script or an agent's shell."
        )
    print(f"{text}\n\nApproved by: {args.by}\nReason: {args.reason}\n")
    try:
        typed = input(f"Type {scope} to approve, or press Enter to cancel: ")
    except EOFError:
        typed = ""
    if typed.strip() != scope:
        raise HarnessError("not approved. Nothing was recorded.")
    print(harness.approve(scope, args.reason, args.by, method="terminal", shown=digest))
    return EXIT_OK


def _cmd_mode(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    print(harness.set_mode(args.mode))
    return EXIT_OK


def _cmd_advance(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    print(harness.advance(skip=args.skip))
    return EXIT_OK


def _cmd_record_created(args: argparse.Namespace) -> int:
    print(
        _harness(args).record_created(
            description=args.description, url=args.url, kind=args.kind, note=args.note
        )
    )
    return EXIT_OK


def _cmd_body_fields(args: argparse.Namespace) -> int:
    from kaiken.tools import _body_fields_probe

    print(
        _body_fields_probe(
            _harness(args),
            request_id=args.request_id,
            limit=args.limit,
            identity=args.identity,
            hypothesis_id=args.hypothesis,
            proxy=args.proxy,
            tls_cert=args.tls_cert,
        )
    )
    return EXIT_OK


def _cmd_request_scope(args: argparse.Namespace) -> int:
    print(_harness(args).request_scope(args.target, args.reason))
    return EXIT_OK


def _cmd_answer_scope(args: argparse.Namespace) -> int:
    harness = _harness(args)
    ident = args.request_id.strip().upper()
    text, digest = harness.scope_request_request(ident)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise HarnessError(
            "a scope request needs a person at a terminal. Run this command yourself in an "
            "interactive terminal; it does not work from a script or an agent's shell."
        )
    print(
        f"{text}\n\nDecision: {args.decision} {ident}\nDecided by: {args.by}\nReason: {args.reason}\n"
    )
    expected = f"{args.decision} {ident}"
    try:
        typed = input(
            f"Type {expected} to {args.decision} this scope request, or press Enter to cancel: "
        )
    except EOFError:
        typed = ""
    if typed.strip().lower() != expected.lower():
        raise HarnessError("not answered. Nothing was recorded.")
    print(
        harness.answer_scope_request(
            ident,
            decision=args.decision,
            approved_by=args.by,
            reason=args.reason,
            shown=digest,
        )
    )
    return EXIT_OK


def _cmd_close(args: argparse.Namespace) -> int:
    harness = _harness(args)
    _require_case(harness)
    print(harness.close(args.reason))
    return EXIT_OK


def _cmd_report(args: argparse.Namespace) -> int:
    print(_harness(args).report_markdown())
    return EXIT_OK


def _cmd_surface(args: argparse.Namespace) -> int:
    harness = _harness(args)
    skip = getattr(args, "skip", "")
    if skip:
        _require_case(harness)
        message = harness.skip_surface_endpoint(skip, getattr(args, "reason", ""))
        if getattr(args, "json", False):
            print(json.dumps(harness.surface_summary(), indent=2, ensure_ascii=False))
            return EXIT_OK
        print(message)
    summary = harness.surface_summary()
    if getattr(args, "json", False):
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return EXIT_OK
    if not summary["total"]:
        print("No read-only API endpoints discovered from API docs.")
        return EXIT_OK
    print(
        f"API surface: {summary['total']} endpoint(s), {summary['tested']} tested, "
        f"{summary.get('reached', 0)} reached, {summary.get('not_reached', 0)} not reached, "
        f"{summary['skipped']} skipped, {summary['untested']} untested."
    )
    if summary.get("auto_skipped"):
        print(f"Skipped automatically (state-changing): {summary['auto_skipped']}")
    matrix = summary.get("route_coverage") or {}
    if matrix.get("next_hint"):
        print(str(matrix["next_hint"]))
    for ep in summary["endpoints"]:
        line = f"{ep.get('id', '?')}  {ep.get('status', '?'):8}  {ep.get('method', '?')} {ep.get('path', '?')}"
        if ep.get("skip_reason"):
            line += f"  reason={ep['skip_reason']}"
        if ep.get("test_reference"):
            line += f"  reference={ep['test_reference']}"
        ids = ep.get("request_ids")
        if isinstance(ids, list) and ids:
            line += "  requests=" + ",".join(str(item) for item in ids)
        print(line)
    return EXIT_OK


def _cmd_known(args: argparse.Namespace) -> int:
    harness = _harness(args)
    action = getattr(args, "known_command", "")
    if action == "add":
        print(harness.known_add(args.finding, args.note))
        return EXIT_OK
    if action == "import":
        print(harness.known_import(args.file))
        return EXIT_OK
    payload = harness.known_list()
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return EXIT_OK
    issues = payload.get("issues") or []
    if not issues:
        print("No known issues recorded.")
        return EXIT_OK
    print(f"Known issues ({len(issues)}):")
    targets = payload.get("targets") or []
    if targets:
        print("Targets: " + ", ".join(str(target) for target in targets))
    for item in issues:
        if not isinstance(item, dict):
            continue
        raw_parts = item.get("parts")
        parts = raw_parts if isinstance(raw_parts, dict) else {}
        route = parts.get("route") or item.get("target") or ""
        title = item.get("title") or item.get("bug_class") or ""
        line = f"  {item.get('fingerprint', '?')}  {route}  {title}".rstrip()
        if item.get("note"):
            line += f"  note={item['note']}"
        if not item.get("proof_hash"):
            line += "  (not used: no proof hash, add the finding again)"
        print(line)
    return EXIT_OK


EXPORT_SUFFIX_FORMATS = {
    ".md": "md",
    ".markdown": "md",
    ".html": "html",
    ".htm": "html",
    ".json": "json",
    ".sarif": "sarif",
    ".csv": "csv",
    ".coverage": "coverage",
}


def _cmd_proof_save(args: argparse.Namespace) -> int:
    path = Path(args.file)
    try:
        script = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise HarnessError(f"could not read proof script file {path}: {exc}") from None
    print(_harness(args).save_proof_script(script, name=args.name, hypothesis_id=args.hypothesis))
    return EXIT_OK


def _cmd_proof_list(args: argparse.Namespace) -> int:
    items = _harness(args).list_proof_scripts()
    if not items:
        print("No saved proof scripts.")
        return EXIT_OK
    for item in items:
        linked = f" hypothesis={item['hypothesis_id']}" if item.get("hypothesis_id") else ""
        print(
            f"{item.get('id')}  {item.get('name')}  {item.get('size')} bytes{linked}  "
            f"{item.get('path')}"
        )
    return EXIT_OK


def _cmd_proof_show(args: argparse.Namespace) -> int:
    info = _harness(args).get_proof_script(args.proof_id)
    print(f"{info['id']} {info['name']} sha256={info['sha256']} bytes={info['size']}")
    print(info["script"], end="" if str(info["script"]).endswith("\n") else "\n")
    return EXIT_OK


def _with_cli_sandbox(harness: Harness, action: Callable[[object], object]) -> object:
    from kaiken import traffic

    manager = SandboxManager(
        harness.store.root,
        writable=False,
        image="",
        enabled=True,
        policy=ShellNetworkPolicy(harness),
        open_egress=False,
    )
    manager.traffic_recorder = lambda event: traffic.record_shell_event(harness, event)
    try:
        sandbox = manager.get()
        if sandbox is None:
            raise HarnessError("sandbox tools are disabled for this run (--no-sandbox)")
        return action(sandbox)
    finally:
        manager.close()


def _cmd_proof_run(args: argparse.Namespace) -> int:
    from kaiken import proof

    harness = _harness(args)
    result = _with_cli_sandbox(
        harness,
        lambda sandbox: harness.run_proof_script(
            args.proof_id,
            hypothesis_id=args.hypothesis,
            timeout=args.timeout,
            sandbox=sandbox,
        ),
    )
    assert isinstance(result, dict)
    print(proof.format_proof_result(result))
    return EXIT_OK


def _cmd_retest(args: argparse.Namespace) -> int:
    from kaiken import proof

    harness = _harness(args)
    variants = None
    if args.variants:
        try:
            loaded = json.loads(args.variants)
        except json.JSONDecodeError:
            raise HarnessError("--variants must be valid JSON") from None
        if not isinstance(loaded, list):
            raise HarnessError("--variants must be a JSON list")
        variants = loaded
    normal = None
    if args.normal:
        try:
            loaded_normal = json.loads(args.normal)
        except json.JSONDecodeError:
            raise HarnessError("--normal must be valid JSON") from None
        if not isinstance(loaded_normal, dict):
            raise HarnessError("--normal must be a JSON object")
        normal = loaded_normal
    if args.proof_id:
        result = _with_cli_sandbox(
            harness,
            lambda sandbox: harness.retest(
                args.proof_id,
                hypothesis_id=args.hypothesis,
                revision=args.revision,
                security_property=args.property,
                timeout=args.timeout,
                sandbox=sandbox,
            ),
        )
    else:
        result = harness.retest(
            request_id=args.request_id,
            variants=variants,
            normal=normal,
            hypothesis_id=args.hypothesis,
            revision=args.revision,
            security_property=args.property,
            timeout=args.timeout,
        )
    assert isinstance(result, dict)
    print(proof.format_retest_result(result))
    return EXIT_OK


def _cmd_import_har(args: argparse.Namespace) -> int:
    print(_harness(args).import_har(args.har_path))
    return EXIT_OK


def _cmd_export(args: argparse.Namespace) -> int:
    suffix = Path(args.out).suffix.lower()
    if suffix and suffix not in EXPORT_SUFFIX_FORMATS:
        accepted = ", ".join(sorted(EXPORT_SUFFIX_FORMATS))
        raise HarnessError(
            f"unknown export file extension {suffix!r} for {args.out}. Accepted extensions: "
            f"{accepted}. Use --format md, html, json, sarif, csv or coverage with one of them."
        )
    fmt = args.format or EXPORT_SUFFIX_FORMATS.get(suffix, "md")
    target = _harness(args).export(args.out, fmt=fmt)
    print(f"Wrote {target}")
    return EXIT_OK


def _cmd_doctor(args: argparse.Namespace) -> int:
    results = doctor.run_checks(Path(args.path))
    if args.json:
        print(json.dumps(doctor.to_json(results), indent=2))
    else:
        print(doctor.render_text(results))
    return doctor.exit_code(results)


def _cmd_setup(args: argparse.Namespace) -> int:
    result = setup.setup_project(
        Path(args.path),
        host=args.host,
        track=args.track,
        mode=args.mode,
        name=args.name,
        dry_run=args.dry_run,
    )
    for line in result.actions:
        print(line)
    print()
    print("Next steps:")
    for step in result.next_steps:
        print(f"- {step}")
    return EXIT_OK


def _brief_event(value: object, limit: int = 100) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def _event_printer(quiet: bool):
    def on_event(kind: str, *payload: object) -> None:
        if quiet or kind != "tool":
            return
        name, arguments, output, is_error = payload
        mark = "ERROR" if is_error else "ok"
        print(
            f"  -> {name}({_brief_event(arguments, 80)}) [{mark}] {_brief_event(output, 120)}",
            file=sys.stderr,
        )

    return on_event


def _print_run_footer(label: str, result) -> None:
    if result.transcript_path:
        print(f"[Kaiken {label}] transcript: {result.transcript_path}", file=sys.stderr)
    budget_stop = getattr(result, "status", "") == "budget" or result.stop_reason == "time_budget"
    if budget_stop:
        run_id = getattr(result, "run_id", "") or "<run>"
        print(
            f"[Kaiken {label}] stopped at the time budget; results are partial; "
            f"rerun with `kaiken run --resume {run_id}` to continue.",
            file=sys.stderr,
        )
    elif getattr(result, "incomplete", False):
        print(
            f"[Kaiken {label}] INCOMPLETE: stopped at the {result.turns}-turn limit before the "
            f"case reached a stopping point (stage {result.stage}). Results are partial. "
            "Rerun with `kaiken run` to continue, or raise --max-turns.",
            file=sys.stderr,
        )
    if result.stop_reason in ("max_tokens", "length"):
        print(
            f"[Kaiken {label}] the model response hit its output limit and may be cut off. "
            "Rerun to continue.",
            file=sys.stderr,
        )
    if result.skipped_calls:
        print(
            f"[Kaiken {label}] {result.skipped_calls} extra tool call(s) were skipped by the limit.",
            file=sys.stderr,
        )


def _prior_run_model_provider(data: dict[str, Any]) -> tuple[str, str]:
    """The model and provider alias recorded in a prior run's run.json, if any.

    `data` is the already-loaded run.json summary. A class-name label from an
    older run is dropped: only a known provider alias is a usable --provider
    value; otherwise the model name infers the provider.
    """
    model = str(data.get("model") or "").strip()
    provider = str(data.get("provider") or "").strip()
    if provider not in PROVIDER_CHOICES:
        provider = ""
    return model, provider


def _prior_run_resume_settings(data: dict[str, Any]) -> tuple[int, list[str]]:
    """Rate limit and auth header names recorded in a prior run's run.json.

    `data` is the already-loaded run.json summary. Header names only: values are
    never stored. Older runs without these fields resume with interval 0 and no
    required headers.
    """
    raw_interval = data.get("min_interval_ms", 0)
    interval = (
        raw_interval
        if isinstance(raw_interval, int)
        and not isinstance(raw_interval, bool)
        and 0 <= raw_interval <= 10000
        else 0
    )
    raw_names = data.get("auth_header_names")
    names = (
        [str(item) for item in raw_names if isinstance(item, str) and item.strip()]
        if isinstance(raw_names, list)
        else []
    )
    return interval, names


def _resolve_run_provider(
    args: argparse.Namespace, prior_model: str, prior_provider: str
) -> Provider:
    """Pick the provider for a resumed run: CLI flags, then env, then the prior run."""
    model = args.model or os.environ.get("KAIKEN_MODEL") or prior_model
    provider = args.provider or os.environ.get("KAIKEN_PROVIDER") or prior_provider
    if not (model or "").strip():
        raise HarnessError(
            "cannot resume: no model is set. Pass --model/--provider, set "
            "KAIKEN_MODEL/KAIKEN_PROVIDER, or resume a run that recorded a model."
        )
    return resolve_provider(provider=provider or None, model=model)


def _dispatch_run_loop(
    args: argparse.Namespace,
    harness: Harness,
    provider: Provider,
    task: str,
    *,
    max_turns: int,
    min_interval_ms: int,
    max_minutes: float | None,
    workspace_write: bool,
    sandbox_enabled: bool,
    approach: str,
    default_headers: dict[str, str],
    secret_header_names: frozenset[str],
    resumed_from: str = "",
    stop_on_report: bool = False,
) -> LoopResult:
    """Build the one run_loop call that `run`, `run --resume` and `scan` share.

    Every argument that is identical across the three call sites is read from
    `args` here; only the arguments that genuinely differ between them (harness,
    task, the budget and sandbox fields, and the resume/scan-only flags) are
    passed in. A new run_loop parameter is then threaded in one place.
    """
    return run_loop(
        harness,
        provider,
        task,
        max_turns=max_turns,
        min_interval_ms=min_interval_ms,
        max_minutes=max_minutes,
        resumed_from=resumed_from,
        on_event=_event_printer(args.quiet),
        workspace_write=workspace_write,
        sandbox_enabled=sandbox_enabled,
        open_egress=args.open_egress,
        allow_agents=not args.no_agents,
        approach=approach,
        oob_allow_network=args.oob_network,
        proxy=args.proxy,
        tls_cert=args.tls_cert,
        default_headers=default_headers,
        secret_header_names=secret_header_names,
        max_cost=args.max_cost,
        helper_model=args.helper_model,
        fallback_models=args.fallback_model,
        stop_on_report=stop_on_report,
    )


def _cmd_run(args: argparse.Namespace) -> int:
    harness = _harness(args)
    if not harness.is_initialized():
        raise HarnessError("No Kaiken case in this project. Run `kaiken init` first.")
    default_headers, secret_header_names = resolve_header_env(getattr(args, "header_env", []) or [])
    if args.resume:
        # Resolve the run and enforce the case time budget before touching a
        # provider, so a missing run or a spent/invalid budget refuses first.
        run_id = resolve_run_id(harness.store, args.resume)
        case_id = ensure_resumable(harness, run_id)
        scoped = harness.for_case(case_id)
        rem = remaining_minutes(scoped.case())  # raises on bad/future start or invalid limit
        if rem is not None and rem <= 0:
            raise HarnessError(
                "the case time budget is spent; start a new authorized scan or close the case"
            )
        max_minutes = rem  # float remaining (sub-minute kept) or None when no budget
        # Read run.json once with the resume loader (ensure_resumable already
        # validated it above) and reuse it for both the resume settings and the
        # prior model/provider, instead of re-opening the same file twice.
        run_summary = load_run_json(harness.store, run_id)
        prior_interval, required_headers = _prior_run_resume_settings(run_summary)
        supplied = {name.lower(): name for name in default_headers}
        missing = [name for name in required_headers if name.lower() not in supplied]
        if missing:
            pairs = " ".join(f"{name}=ENV_VAR" for name in missing)
            raise HarnessError(
                "cannot resume: this run sent authentication header(s) "
                + ", ".join(missing)
                + ". Supply them again with --header-env "
                + pairs
                + " so the resumed run stays authenticated."
            )
        interval = args.min_interval_ms if args.min_interval_ms is not None else prior_interval
        if args.open_egress and not is_approved(scoped.case(), "shell-network"):
            raise HarnessError(
                "--open-egress needs the shell-network approval. Ask the user to run "
                "`kaiken approve shell-network` in their own terminal first."
            )
        prior_model, prior_provider = _prior_run_model_provider(run_summary)
        provider = _resolve_run_provider(args, prior_model, prior_provider)
        task = build_resume_brief(harness, run_id)
        if args.task:
            task += "\n\nOperator note: " + args.task
        result = _dispatch_run_loop(
            args,
            scoped,
            provider,
            task,
            max_turns=args.max_turns,
            min_interval_ms=interval,
            max_minutes=max_minutes,
            workspace_write=args.workspace_write,
            sandbox_enabled=not args.no_sandbox,
            approach=args.approach,
            default_headers=default_headers,
            secret_header_names=secret_header_names,
            resumed_from=run_id,
        )
    else:
        # Apply the case time budget here too (resume already did): a spent or
        # invalid budget refuses before a provider is called or a turn is spent.
        case_now = harness.case()
        scope_now = case_now.get("scope")
        budget_now = scope_now.get("budget") if isinstance(scope_now, dict) else None
        if isinstance(budget_now, dict) and budget_now.get("max_minutes") is not None:
            harness.start_time_budget_clock()
        rem = remaining_minutes(harness.case())
        if rem is not None and rem <= 0:
            raise HarnessError(
                "the case time budget is spent; start a new authorized scan or close the case"
            )
        max_minutes = rem
        interval = args.min_interval_ms if args.min_interval_ms is not None else 0
        if args.open_egress and not is_approved(harness.case(), "shell-network"):
            raise HarnessError(
                "--open-egress needs the shell-network approval. Ask the user to run "
                "`kaiken approve shell-network` in their own terminal first."
            )
        provider = resolve_provider(provider=args.provider, model=args.model)
        result = _dispatch_run_loop(
            args,
            harness,
            provider,
            args.task,
            max_turns=args.max_turns,
            min_interval_ms=interval,
            max_minutes=max_minutes,
            workspace_write=args.workspace_write,
            sandbox_enabled=not args.no_sandbox,
            approach=args.approach,
            default_headers=default_headers,
            secret_header_names=secret_header_names,
        )
    if result.final_text:
        print(result.final_text)
    print(
        f"[Kaiken loop] run={result.run_id} stage={result.stage} status={result.status} "
        f"turns={result.turns} tool_calls={result.tool_calls}",
        file=sys.stderr,
    )
    _print_run_footer("loop", result)
    if args.resume:
        print(f"[Kaiken loop] resumed case {case_id} from run {run_id}", file=sys.stderr)
    return EXIT_OK


def _scan_any_http_answer(harness: Harness) -> bool:
    """True when at least one recorded request got an HTTP answer (not just a failure)."""
    from kaiken.store import read_jsonl

    path = harness.store.evidence_path()
    if not path.is_file():
        return False
    try:
        for entry in read_jsonl(path):
            if not isinstance(entry, dict):
                continue
            response = entry.get("response")
            if isinstance(response, dict) and isinstance(response.get("status"), int):
                return True
    except (HarnessError, OSError):
        return False
    return False


def _cmd_scan(args: argparse.Namespace) -> int:
    harness = _harness(args)
    try:
        # Resolve auth headers from the environment before any case or run is created, so a
        # bad pair or a missing env var fails first and no secret value is ever constructed later.
        default_headers, secret_header_names = resolve_header_env(args.header_env)
        if args.open_egress and not args.allow_shell_network:
            raise HarnessError(
                "--open-egress needs the shell-network approval. Add --allow-shell-network to "
                "authorise shell traffic explicitly, or leave egress scoped."
            )
        if args.max_cost is not None and not 0 < args.max_cost < math.inf:
            raise HarnessError("--max-cost must be a positive number of US dollars")
        plan = build_scan_plan(
            targets=args.target,
            target_lists=args.target_list,
            extra_allow=args.allow,
            deny=args.deny,
            rules=args.rules,
            name=args.name,
            authorized_by=args.authorized_by,
            authorization=args.authorization,
            allow_active=args.allow_active,
            allow_write=args.allow_write,
            allow_shell_network=args.allow_shell_network,
            scan_mode=args.mode,
            approach=args.approach,
            max_turns=args.max_turns,
            max_requests=args.max_requests,
            max_minutes=args.max_minutes,
            min_interval_ms=args.min_interval_ms,
            instruction=args.instruction,
            workspace_write=args.workspace_write,
            sandbox_enabled=not args.no_sandbox,
            auth_header_names=list(default_headers),
        )
    except HarnessError as exc:
        # Everything above only reads the command line, so this is a usage error.
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    # Check the model and provider key before Docker or any target work.
    provider = resolve_provider(provider=args.provider, model=args.model)
    # Check that the target answers before Docker builds or the model is paid for.
    failed_targets = [
        check for check in doctor.preflight_targets(plan.targets) if check.status == doctor.FAIL
    ]
    if failed_targets:
        for check in failed_targets:
            print(f"scan preflight: {check.detail}", file=sys.stderr)
            if check.fix:
                print(f"  fix: {check.fix}", file=sys.stderr)
        print(
            "[Kaiken scan] INCOMPLETE: target preflight failed, so nothing was tested "
            "(exit code 3).",
            file=sys.stderr,
        )
        return EXIT_UNFINISHED

    if plan.sandbox_enabled:
        manager = SandboxManager(harness.store.root, writable=plan.workspace_write)
        print(manager.ensure_ready(), file=sys.stderr)
    scoped, case = create_scan_case(harness, plan)
    print(
        f"[Kaiken scan] case {case['id']} mode={plan.scan_mode} approach={plan.approach}",
        file=sys.stderr,
    )
    print(f"[Kaiken scan] allow: {', '.join(plan.allow)}", file=sys.stderr)
    for deny_line in describe_deny_entries(plan.deny):
        print(f"[Kaiken scan] deny: {deny_line}", file=sys.stderr)
    print(
        f"[Kaiken scan] budget: max_turns={plan.max_turns} max_requests={plan.max_requests} "
        f"max_minutes={plan.max_minutes}",
        file=sys.stderr,
    )
    sandbox = "off" if not plan.sandbox_enabled else "open" if args.open_egress else "scoped"
    print(
        f"[Kaiken scan] sandbox={sandbox} "
        f"min_interval_ms={plan.min_interval_ms} "
        f"allow_active={plan.allow_active} allow_write={plan.allow_write}",
        file=sys.stderr,
    )
    result = _dispatch_run_loop(
        args,
        scoped,
        provider,
        plan_task(plan),
        max_turns=plan.max_turns,
        min_interval_ms=plan.min_interval_ms,
        max_minutes=plan.max_minutes,
        workspace_write=plan.workspace_write,
        sandbox_enabled=plan.sandbox_enabled,
        approach=plan.approach,
        default_headers=default_headers,
        secret_header_names=secret_header_names,
        stop_on_report=True,
    )
    final_case = scoped.case()
    artifacts: list[str] = []
    for name, fmt in (
        ("report.md", "md"),
        ("findings.json", "json"),
        ("findings.sarif", "sarif"),
        ("coverage.json", "coverage"),
    ):
        text = export_content(final_case, fmt)
        artifacts.append(scoped.store.save_run_artifact(result.run_id, name, text))
    if result.final_text:
        print(result.final_text)
    items = findings(final_case)
    print(
        f"[Kaiken scan] case={case['id']} run={result.run_id} findings={len(items)} "
        f"stage={result.stage} status={result.status} turns={result.turns} "
        f"tool_calls={result.tool_calls}",
        file=sys.stderr,
    )
    for path in artifacts:
        print(f"[Kaiken scan] artifact: {path}", file=sys.stderr)
    _print_run_footer("scan", result)
    recorded = report_recorded(final_case)
    closed_with_reason = str(final_case.get("status", "")) == "closed" and bool(
        str(final_case.get("close_reason", "")).strip()
    )
    answered = _scan_any_http_answer(scoped)
    unfinished: list[str] = []
    if not (recorded or closed_with_reason):
        unfinished.append(
            f"stopped before the report gate passed (stage {result.stage}, turns {result.turns})"
        )
    if not answered:
        unfinished.append("no HTTP request got an answer from the target")
    if unfinished:
        print(
            "[Kaiken scan] INCOMPLETE: " + "; ".join(unfinished) + ". Results are partial "
            "(exit code 3).",
            file=sys.stderr,
        )
        return EXIT_UNFINISHED
    if args.fail_on != "none" and has_findings(final_case, args.fail_on):
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_sandbox(args: argparse.Namespace) -> int:
    image = args.image or (os.environ.get("KAIKEN_SANDBOX_IMAGE") or "") or DEFAULT_IMAGE
    if args.sandbox_command == "status":
        ok, detail = docker_available()
        print(f"Docker: {'available' if ok else 'unavailable'} ({detail})")
        if not ok:
            return EXIT_ERROR
        present = image_exists(image)
        state = "built" if present else "missing, run `kaiken sandbox build`"
        print(f"Sandbox image: {image} ({state})")
        if present and image_is_outdated(image):
            print(OUTDATED_NOTE)
        root = Path(args.path).resolve()
        print(f"Project mount: {root} -> /workspace (read-only unless --workspace-write)")
        print(
            "Network: off for shell and Python unless shell-network is approved; then recorded "
            "scope hosts and ports only (unless --open-egress)"
        )
        return EXIT_OK
    if args.sandbox_command == "build":
        built = build_sandbox_image(image=image, dockerfile=args.dockerfile or "")
        print(f"Built sandbox image {built}")
        return EXIT_OK
    raise HarnessError(f"unknown sandbox command {args.sandbox_command!r}")


def _cmd_skills(args: argparse.Namespace) -> int:
    if args.skills_command == "list":
        items = list_skills()
        if not items:
            print("No skill packs are installed.")
            return EXIT_OK
        for item in items:
            print(f"{item.name}  {item.description}")
        return EXIT_OK
    if args.skills_command == "show":
        print(skill_text(args.name), end="")
        return EXIT_OK
    raise HarnessError(f"unknown skills command {args.skills_command!r}")


def _cmd_runs(args: argparse.Namespace) -> int:
    harness = _harness(args)
    runs = harness.store.list_run_summaries()
    if not runs:
        print('No agent-loop runs yet. Run `kaiken run "..."`.')
        return EXIT_OK
    for run in runs:
        duration = run.get("duration_seconds")
        dur = f"  dur={duration}s" if duration is not None else ""
        print(
            f"{run.get('id', '?')}  [{run.get('status', '?')}]  stage {run.get('stage', '?')}  "
            f"model={run.get('model', '?')}  turns={run.get('turns', '?')}{dur}  "
            f"{_brief_event(run.get('task', ''), 80)}"
        )
    return EXIT_OK


def _cmd_install(args: argparse.Namespace) -> int:
    root = _require_project_dir(args.path)
    hosts = list(HOSTS) if "all" in args.hosts else list(dict.fromkeys(args.hosts))
    # Refuse a broken host config before a case is created, so a failed install
    # does not leave a half-created project behind.
    preflight_host_configs(root, hosts)
    harness = _harness(args)
    if not harness.is_initialized():
        case = harness.init()
        print(
            f"Initialised {case['id']} (engineer, guided). Change track with `kaiken new` if needed."
        )
    for line in install(harness.store.root, hosts, force=bool(args.force)):
        print(line)
    print("Restart the assistant. Project-scoped MCP servers may need approval the first time.")
    return EXIT_OK


def _cmd_mcp(args: argparse.Namespace) -> int:
    # Refuse a mistyped project folder, so the server never starts on a new empty
    # folder and quietly ignores the user's real case.
    _require_project_dir(args.path)
    try:
        from kaiken.mcp_server import build_server
    except ImportError as exc:
        raise HarnessError(
            'the MCP server needs one more package: install the mcp extra, for example `uv tool install ".[mcp]"` in the Kaiken repo'
        ) from exc
    default_headers, secret_header_names = resolve_header_env(getattr(args, "header_env", []) or [])
    try:
        server = build_server(
            Path(args.path),
            lab_approvals=args.lab_approvals,
            oob_network=args.oob_network,
            tls_cert=args.tls_cert,
            default_headers=default_headers,
            secret_header_names=secret_header_names,
            proxy=getattr(args, "proxy", ""),
            min_interval_ms=getattr(args, "min_interval_ms", 0),
        )
    except ImportError as exc:
        raise HarnessError(
            'the MCP server needs one more package: install the mcp extra, for example `uv tool install ".[mcp]"` in the Kaiken repo'
        ) from exc
    try:
        server.run()
    finally:
        cleanup = getattr(server, "cleanup", None)
        if callable(cleanup):
            cleanup()
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(encoding="utf-8", errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], int] | None
    handlers = {
        "init": _cmd_init,
        "new": _cmd_new,
        "cases": _cmd_cases,
        "use": _cmd_use,
        "status": _cmd_status,
        "case": _cmd_case,
        "next": _cmd_next,
        "explain": _cmd_explain,
        "check": _cmd_check,
        "set": _cmd_set,
        "add": _cmd_add,
        "prove": _cmd_prove,
        "resolve": _cmd_resolve,
        "approve": _cmd_approve,
        "mode": _cmd_mode,
        "advance": _cmd_advance,
        "record-created": _cmd_record_created,
        "body-fields": _cmd_body_fields,
        "request-scope": _cmd_request_scope,
        "answer-scope": _cmd_answer_scope,
        "close": _cmd_close,
        "report": _cmd_report,
        "surface": _cmd_surface,
        "retest": _cmd_retest,
        "import-har": _cmd_import_har,
        "known": _cmd_known,
        "source": _cmd_source,
        "verify": _cmd_verify,
        "export": _cmd_export,
        "setup": _cmd_setup,
        "doctor": _cmd_doctor,
        "run": _cmd_run,
        "scan": _cmd_scan,
        "sandbox": _cmd_sandbox,
        "skills": _cmd_skills,
        "runs": _cmd_runs,
        "install": _cmd_install,
        "mcp": _cmd_mcp,
    }
    if args.command == "hypothesis":
        handler = _cmd_hypothesis_add
    elif args.command == "evidence":
        handler = _cmd_evidence_add
    elif args.command == "proof":
        handler = {
            "save": _cmd_proof_save,
            "list": _cmd_proof_list,
            "show": _cmd_proof_show,
            "run": _cmd_proof_run,
        }.get(args.proof_command)
    elif args.command == "canary":
        handler = _cmd_canary
    elif args.command == "version":
        print(f"kaiken {__version__}")
        return EXIT_OK
    else:
        handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        return EXIT_USAGE
    try:
        return handler(args)
    except (HarnessError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
