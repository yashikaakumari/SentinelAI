"""Command line interface: scan a project or start the web app."""
import argparse
import sys
from pathlib import Path

from sentinelai import __version__
from sentinelai.config import Settings
from sentinelai.copilot.assistant import summary_text
from sentinelai.engine import scan_files
from sentinelai.files import InputError, load_path
from sentinelai.models import Severity
from sentinelai.reports import FORMATS
from sentinelai.scanners.dependencies import OsvClient

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelai", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="scan a file or folder")
    scan.add_argument("path", type=Path)
    scan.add_argument("--format", choices=sorted(FORMATS), default="md")
    scan.add_argument("--output", type=Path, help="write the report to this file")
    scan.add_argument("--no-deps", action="store_true", help="do not contact the OSV service")
    scan.add_argument(
        "--fail-on",
        choices=[level.value.lower() for level in Severity],
        help="exit with code 1 if a finding is at least this severe",
    )

    serve = commands.add_parser("serve", help="start the web dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    return parser


def run_scan(args: argparse.Namespace) -> int:
    try:
        files, warnings = load_path(args.path)
    except InputError as error:
        print(f"Error: {error}", file=sys.stderr)
        return EXIT_ERROR
    if not files:
        print("Error: no supported source files were found", file=sys.stderr)
        return EXIT_ERROR

    settings = Settings.from_env()
    check_dependencies = settings.check_dependencies and not args.no_deps
    osv_client = OsvClient() if check_dependencies else None
    result = scan_files(files, args.path.resolve().name, warnings, osv_client)
    report = FORMATS[args.format][0](result)

    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(report, encoding="utf-8")
        except OSError as error:
            print(f"Error: could not write the report: {error}", file=sys.stderr)
            return EXIT_ERROR
        print(summary_text(result))
        print(f"Report saved to {args.output}")
    else:
        print(report)

    for warning in result.warnings:
        print(f"Warning: {warning}", file=sys.stderr)

    if args.fail_on:
        limit = Severity(args.fail_on.upper()).rank
        if any(finding.severity.rank >= limit for finding in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK


def run_server(args: argparse.Namespace) -> int:
    import uvicorn

    from sentinelai.api import create_app

    settings = Settings.from_env()
    if args.host not in LOOPBACK_HOSTS and not settings.api_key:
        print("Error: set SENTINEL_API_KEY before listening on a network address",
              file=sys.stderr)
        return EXIT_ERROR
    try:
        app = create_app(settings)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return EXIT_ERROR
    uvicorn.run(app, host=args.host, port=args.port)
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler = run_scan if args.command == "scan" else run_server
    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
