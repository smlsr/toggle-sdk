"""Toggle flag-guard v2 package."""

from .checks import JIRA_KEY, OPS_KEY, PR_KEY, _d, check_key, evaluate_catalog_policy
from .cli import main
from .config import ToggleRepoConfig, load_repo_config
from .diff import added_keys, added_references
from .formats import build_bitbucket_payload, render_output
from .gomod import REQUIRED_REPLACE_DIRECTIVE, check_go_mod_file, check_go_mod_files
from .jira import Jira, find
from .manifest import load_manifest_file, load_registry_file, normalize_flag_record
from .models import CodeReference, Finding, FlagLink, FlagRecord, GuardResult, ScanSummary
from .scanner import CALLS, EXTS, SKIP_DIRS, keys_in, scan_repository, scan_tree
from .telemetry import build_otlp_metrics_payload, export_otlp_metrics
from .toggle_api import ToggleApiClient
from .version import get_version

__version__ = get_version()

__all__ = [
    "CALLS",
    "CodeReference",
    "EXTS",
    "Finding",
    "FlagLink",
    "FlagRecord",
    "GuardResult",
    "JIRA_KEY",
    "Jira",
    "OPS_KEY",
    "PR_KEY",
    "REQUIRED_REPLACE_DIRECTIVE",
    "SKIP_DIRS",
    "ScanSummary",
    "ToggleApiClient",
    "ToggleRepoConfig",
    "__version__",
    "_d",
    "added_keys",
    "added_references",
    "build_bitbucket_payload",
    "build_otlp_metrics_payload",
    "check_go_mod_file",
    "check_go_mod_files",
    "check_key",
    "evaluate_catalog_policy",
    "export_otlp_metrics",
    "find",
    "get_version",
    "keys_in",
    "load_manifest_file",
    "load_registry_file",
    "main",
    "normalize_flag_record",
    "render_output",
    "scan_repository",
    "scan_tree",
]
