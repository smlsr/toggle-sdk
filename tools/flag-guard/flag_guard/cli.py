"""CLI entry point for flag-guard v2 (preserving sample CLI contract and exit codes 0/1/2)."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import time
from typing import Sequence
import urllib.error

from .checks import (
    check_client_key_leaks,
    check_key,
    check_reserved_context_violations,
    check_segment_references,
    evaluate_catalog_policy,
)
from .config import load_repo_config
from .diff import (
    added_client_key_leaks,
    added_keys,
    added_references,
    added_reserved_context_violations,
)
from .formats import render_output, upload_bitbucket_insights
from .gomod import check_go_mod_files
from .jira import Jira
from .manifest import load_manifest_file, load_manifest_segments, load_registry_file
from .models import CodeReference, Finding, GuardResult
from .scanner import SKIP_DIRS, _matches_exclude, scan_repository
from .telemetry import export_otlp_metrics, log_cloud_json
from .toggle_api import ToggleApiClient
from .version import get_version


def build_parser(version_str: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flag-guard",
        description=(
            "Toggle flag-guard v2: static feature-flag policy, lifecycle, and consumer go.mod enforcement.\n"
            "Exit codes: 0 clean, 1 policy violations, 2 could not run."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=version_str,
        help="Print 5-component Toggle version (1.0.0.1.<hash>) and exit.",
    )
    parser.add_argument("mode", choices=["pr", "audit"], help="Scan mode: pr (git diff) or audit (full tree).")
    parser.add_argument("--base", default="origin/main", help="pr mode: base ref for git diff (default: origin/main).")
    parser.add_argument("--root", default=".", help="Repository root directory to scan.")
    parser.add_argument("--config", default=None, help="Path to .toggle.yaml (defaults to <root>/.toggle.yaml).")
    parser.add_argument("--registry", default="flags/registry.yaml", help="Path to legacy flags/registry.yaml.")
    parser.add_argument("--manifest", default=None, help="Path to local YAML/JSON flag manifest.")
    parser.add_argument("--no-jira", action="store_true", help="Skip Jira checks in legacy/jira mode.")
    parser.add_argument(
        "--source",
        choices=["auto", "toggle", "manifest", "jira", "registry"],
        default="auto",
        help="Flag source of truth (default: auto).",
    )
    parser.add_argument("--toggle-url", default=None, help="Toggle control-plane base URL (or TOGGLE_API_URL).")
    parser.add_argument("--toggle-token", default=None, help="Toggle service API token (or TOGGLE_API_TOKEN).")
    parser.add_argument("--project", default=None, help="Toggle project key (or .toggle.yaml / TOGGLE_PROJECT).")
    parser.add_argument(
        "--format",
        choices=["text", "markdown", "json", "sarif", "github", "bitbucket"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument("--output", default=None, help="Optional file path to write rendered output.")
    parser.add_argument(
        "--upload-report",
        action="store_true",
        help="Upload report and code references to POST /api/v1/projects/{p}/flag-guard/report.",
    )
    parser.add_argument("--repo", default="", help="Repository full name (owner/repo) for report upload.")
    parser.add_argument("--commit-sha", default="", help="Commit SHA for report / Bitbucket Code Insights upload.")
    parser.add_argument("--pr-number", default="", help="Pull request number for report upload.")
    parser.add_argument("--pr-url", default="", help="Pull request URL for report upload.")
    parser.add_argument(
        "--bitbucket-upload",
        action="store_true",
        help="Push Bitbucket Code Insights report to local Pipelines proxy (localhost:29418).",
    )
    parser.add_argument(
        "--on-unavailable",
        choices=["fail", "warn"],
        default=None,
        help="Behavior if upstream Toggle/Jira API is unavailable (default: fail in pr, warn in audit).",
    )
    parser.add_argument("--otlp-endpoint", default=None, help="OTLP/HTTP metrics endpoint override.")
    parser.add_argument("--no-gomod-check", action="store_true", help="Skip consumer go.mod GOFF rules replace check.")
    parser.add_argument(
        "--no-reserved-context-check",
        action="store_true",
        help="Skip ADR-0030 reserved evaluation context key (toggle.* / currentDateTime) static check.",
    )
    parser.add_argument("--today", default=None, help="Override today's date (YYYY-MM-DD) for deterministic runs.")
    return parser


def _resolve_source(args: argparse.Namespace, config_manifest: str = "") -> str:
    if args.source != "auto":
        return args.source
    if args.manifest or config_manifest:
        return "manifest"
    if args.toggle_url or os.environ.get("TOGGLE_API_URL"):
        return "toggle"
    if args.no_jira:
        return "registry"
    return "jira"


def _find_go_mod_files(root: str, exclude_patterns: list[str] | None = None) -> list[str]:
    """Locate go.mod files without reading or parsing source files."""
    excludes = exclude_patterns or []
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if "go.mod" in filenames:
            full_path = os.path.join(dirpath, "go.mod")
            rel_path = os.path.relpath(full_path, root)
            if not _matches_exclude(rel_path, excludes):
                found.append(full_path)
    return found


def main(argv: Sequence[str] | None = None) -> int:
    start_ns = time.time_ns()
    start_mono = time.perf_counter()
    version_str = get_version()
    parser = build_parser(version_str)
    args = parser.parse_args(argv)

    on_unavailable = args.on_unavailable or ("fail" if args.mode == "pr" else "warn")

    try:
        today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
        config = load_repo_config(args.root, args.config)
        eff_manifest = args.manifest
        if not eff_manifest and config.manifest:
            eff_manifest = (
                config.manifest
                if os.path.isabs(config.manifest)
                else os.path.join(args.root, config.manifest)
            )
        source = _resolve_source(args, eff_manifest or "")
        project = args.project or config.project or os.environ.get("TOGGLE_PROJECT", "")
        warnings: list[str] = []

        # Collect references and go.mod files
        scanned_files = 0
        scanned_by_lang: dict[str, int] = {}
        go_mod_files: list[str] = []
        unscannable_calls = []
        reserved_violations = []
        client_key_leaks = []

        if args.mode == "pr":
            references, unscannable_calls, scanned_files = added_references(
                args.base,
                cwd=args.root,
                include_yaml=(source in ("toggle", "manifest")),
                exclude_patterns=config.exclude,
                extra_call_patterns=config.extra_call_patterns,
            )
            if config.check_reserved_context and not args.no_reserved_context_check:
                reserved_violations = added_reserved_context_violations(
                    args.base,
                    cwd=args.root,
                    exclude_patterns=config.exclude,
                )
            client_key_leaks = added_client_key_leaks(
                args.base,
                cwd=args.root,
                exclude_patterns=config.exclude,
            )
            if config.check_go_mod and not args.no_gomod_check:
                go_mod_files = _find_go_mod_files(args.root, exclude_patterns=config.exclude)
        else:
            summary = scan_repository(
                root=args.root,
                exclude_patterns=config.exclude,
                extra_call_patterns=config.extra_call_patterns,
                include_yaml=(source in ("toggle", "manifest")),
            )
            references = summary.references
            unscannable_calls = summary.unscannable_calls
            reserved_violations = summary.reserved_context_violations
            client_key_leaks = summary.client_key_leak_violations
            scanned_files = summary.scanned_files
            scanned_by_lang = summary.scanned_files_by_language
            go_mod_files = summary.go_mod_files

        findings: list[Finding] = []
        toggle_client: ToggleApiClient | None = None
        manifest_segments: dict[str, Any] | None = None
        loaded_catalog = None

        if source in ("toggle", "manifest"):
            catalog = {}
            if source == "manifest":
                if not eff_manifest:
                    raise ValueError("--manifest is required when --source=manifest")
                catalog = load_manifest_file(eff_manifest)
                manifest_segments = load_manifest_segments(eff_manifest)
            else:
                toggle_client = ToggleApiClient(
                    base_url=args.toggle_url,
                    token=args.toggle_token,
                    project=project,
                    version=version_str,
                )
                try:
                    catalog = toggle_client.fetch_flags(project=project)
                except (urllib.error.URLError, OSError) as exc:
                    if on_unavailable == "warn":
                        warnings.append(f"WARNING: Toggle API unavailable ({exc}); catalog checks skipped.")
                        catalog = None  # type: ignore[assignment]
                    else:
                        raise
                if catalog is not None:
                    try:
                        manifest_segments = toggle_client.fetch_segments(project=project)
                    except urllib.error.HTTPError as exc:
                        if exc.code == 404:
                            manifest_segments = None
                        elif on_unavailable == "warn":
                            warnings.append(
                                f"WARNING: Toggle segments API unavailable ({exc}); segment catalog checks skipped."
                            )
                            manifest_segments = None
                        else:
                            raise
                    except (urllib.error.URLError, OSError) as exc:
                        if on_unavailable == "warn":
                            warnings.append(
                                f"WARNING: Toggle segments API unavailable ({exc}); segment catalog checks skipped."
                            )
                            manifest_segments = None
                        else:
                            raise

            loaded_catalog = catalog
            if catalog is not None:
                findings.extend(
                    evaluate_catalog_policy(
                        mode=args.mode,
                        references=references,
                        unscannable_calls=unscannable_calls,
                        catalog=catalog,
                        config=config,
                        today=today,
                    )
                )
        else:
            # Sample-compatible Jira / registry mode
            reg_path = args.registry
            if not os.path.isabs(reg_path) and not os.path.exists(reg_path):
                candidate = os.path.join(args.root, reg_path)
                if os.path.exists(candidate):
                    reg_path = candidate
            reg = load_registry_file(reg_path)
            jira_client = None
            if source == "jira" and not args.no_jira:
                try:
                    jira_client = Jira()
                except KeyError:
                    raise
            else:
                warnings.append("WARNING: Jira checks were skipped (--no-jira). The policy is not enforced.")

            for key in sorted(references):
                refs = references[key]
                first = refs[0] if refs else CodeReference(key=key, path="", line=1, language="unknown")
                try:
                    violations = check_key(key, args.mode, jira_client, reg, today)
                except (urllib.error.URLError, OSError) as exc:
                    if on_unavailable == "warn":
                        warnings.append(f"WARNING: Jira unavailable for {key} ({exc}); skipped.")
                        continue
                    raise
                for msg in violations:
                    findings.append(
                        Finding(
                            rule_id="policy-violation",
                            severity="error",
                            message=msg,
                            flag_key=key,
                            path=first.path,
                            line=first.line,
                        )
                    )

        # ADR-0030 reserved evaluation context key anti-spoofing check
        if config.check_reserved_context and not args.no_reserved_context_check and reserved_violations:
            findings.extend(check_reserved_context_violations(reserved_violations))

        # ADR-0031 C++ desktop client key leak guardrail
        if client_key_leaks:
            findings.extend(check_client_key_leaks(client_key_leaks))

        # Segment reference validation (.toggle.yaml `segments:` and manifest `segments:`)
        if config.segments or manifest_segments or (loaded_catalog and any(r.segments for r in loaded_catalog.values())):
            findings.extend(
                check_segment_references(
                    config=config,
                    catalog=loaded_catalog,
                    references=references,
                    manifest_segments=manifest_segments,
                    config_path=args.config or ".toggle.yaml",
                )
            )

        # Consumer go.mod GOFF rules-fork replace hygiene check
        if config.check_go_mod and not args.no_gomod_check and go_mod_files:
            findings.extend(check_go_mod_files(go_mod_files))

        duration_ms = (time.perf_counter() - start_mono) * 1000.0
        result = GuardResult(
            mode=args.mode,
            source=source,
            version=version_str,
            findings=findings,
            references=references,
            scanned_files=scanned_files,
            scanned_files_by_language=scanned_by_lang,
            go_mod_files=go_mod_files,
            warnings=warnings,
            checked_keys=sorted(references),
            duration_ms=duration_ms,
        )

        # Optional upload to Toggle API report endpoint
        if args.upload_report:
            if toggle_client is None:
                toggle_client = ToggleApiClient(
                    base_url=args.toggle_url,
                    token=args.toggle_token,
                    project=project,
                    version=version_str,
                )
            try:
                toggle_client.upload_report(
                    result,
                    project=project,
                    repo=args.repo,
                    commit_sha=args.commit_sha,
                    pr_number=args.pr_number,
                    pr_url=args.pr_url,
                )
            except (urllib.error.URLError, OSError) as exc:
                if on_unavailable == "warn":
                    result.warnings.append(f"WARNING: Toggle report upload failed ({exc}); continuing.")
                else:
                    raise

        # Optional Bitbucket Code Insights proxy upload
        if args.bitbucket_upload and args.repo and "/" in args.repo and args.commit_sha:
            owner, slug = args.repo.split("/", 1)
            upload_bitbucket_insights(
                result,
                repo_owner=owner,
                repo_slug=slug,
                commit_sha=args.commit_sha,
            )

        rendered = render_output(result, args.format)
        print(rendered)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as out_fh:
                out_fh.write(rendered + "\n")

        if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(summary_path, "a", encoding="utf-8") as sum_fh:
                sum_fh.write(rendered + "\n")

        export_otlp_metrics(result, endpoint=args.otlp_endpoint, start_time_unix_nano=start_ns)
        log_cloud_json(
            "INFO" if result.passed else "WARNING",
            f"flag-guard completed ({result.mode}): {result.error_count} errors, {result.warning_count} warnings",
            version=version_str,
        )
        return 0 if result.passed else 1

    except (KeyError, ValueError, RuntimeError, OSError, urllib.error.URLError) as exc:
        print(f"flag-guard could not run: {exc!r}", file=sys.stderr)
        log_cloud_json("ERROR", f"flag-guard failed: {exc!r}", version=version_str)
        return 2


if __name__ == "__main__":
    sys.exit(main())
