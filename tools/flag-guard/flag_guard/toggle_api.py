"""Live Toggle API source adapter (/api/v1/projects/{p}/flags and /flag-guard/report)."""

from __future__ import annotations

import json
import os
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .manifest import normalize_flag_record
from .models import FlagRecord, GuardResult, SegmentRecord

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class ToggleApiClient:
    """HTTP client for Toggle control-plane flag-guard endpoints."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        project: str | None = None,
        version: str = "1.0.0.1.0000000",
        timeout: int = 20,
        max_retries: int = 3,
        backoff_base: float = 0.5,
    ) -> None:
        raw_base = base_url or os.environ.get("TOGGLE_API_URL", "")
        if not raw_base:
            raise KeyError("TOGGLE_API_URL is required for Toggle API mode")
        self.base_url = raw_base.rstrip("/")
        self.token = (
            token
            if token is not None
            else (os.environ.get("TOGGLE_API_TOKEN") or os.environ.get("TOGGLE_SERVICE_KEY", ""))
        )
        self.project = project or os.environ.get("TOGGLE_PROJECT", "")
        if not self.project:
            raise KeyError("Project key is required (--project, .toggle.yaml project, or TOGGLE_PROJECT)")
        self.version = version
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_base = backoff_base

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": f"toggle-flag-guard/{self.version}",
            "X-Toggle-Client-Version": self.version,
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra:
            headers.update(extra)
        return headers

    def _request_json(
        self,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        body: bytes | None = None
        extra_headers: dict[str, str] = {}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            extra_headers["Content-Type"] = "application/json"

        req = urllib.request.Request(
            url,
            data=body,
            headers=self._headers(extra_headers),
            method=method,
        )
        attempt = 0
        while True:
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as exc:
                if exc.code in RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    delay = (
                        float(retry_after)
                        if retry_after and retry_after.isdigit()
                        else self.backoff_base * (2**attempt)
                    )
                    time.sleep(min(delay, 10.0))
                    attempt += 1
                    continue
                raise
            except urllib.error.URLError:
                if attempt < self.max_retries:
                    time.sleep(min(self.backoff_base * (2**attempt), 10.0))
                    attempt += 1
                    continue
                raise

    def fetch_flags(self, project: str | None = None) -> dict[str, FlagRecord]:
        """Fetch all flags from GET /api/v1/projects/{p}/flags with cursor pagination."""
        proj = urllib.parse.quote(project or self.project, safe="")
        cursor: str | None = None
        records: dict[str, FlagRecord] = {}

        while True:
            query = f"?cursor={urllib.parse.quote(cursor)}" if cursor else ""
            url = f"{self.base_url}/api/v1/projects/{proj}/flags{query}"
            data = self._request_json("GET", url)

            items: list[dict[str, Any]]
            if isinstance(data, list):
                items = data
                next_cursor = None
            elif isinstance(data, dict):
                raw_items = data.get("flags") or data.get("items") or data.get("data") or []
                items = raw_items if isinstance(raw_items, list) else []
                next_cursor = data.get("nextCursor") or data.get("next_cursor")
            else:
                items = []
                next_cursor = None

            for entry in items:
                if isinstance(entry, dict):
                    rec = normalize_flag_record(entry)
                    records[rec.key] = rec

            if not next_cursor or next_cursor == cursor:
                break
            cursor = str(next_cursor)

        return records

    def fetch_segments(self, project: str | None = None) -> dict[str, SegmentRecord]:
        """Fetch declared segments from GET /api/v1/projects/{p}/segments with cursor pagination."""
        proj = urllib.parse.quote(project or self.project, safe="")
        cursor: str | None = None
        segments: dict[str, SegmentRecord] = {}

        while True:
            query = f"?cursor={urllib.parse.quote(cursor)}" if cursor else ""
            url = f"{self.base_url}/api/v1/projects/{proj}/segments{query}"
            data = self._request_json("GET", url)

            items: list[dict[str, Any]]
            if isinstance(data, list):
                items = data
                next_cursor = None
            elif isinstance(data, dict):
                raw_items = data.get("segments") or data.get("items") or data.get("data") or []
                items = raw_items if isinstance(raw_items, list) else []
                next_cursor = data.get("nextCursor") or data.get("next_cursor")
            else:
                items = []
                next_cursor = None

            for entry in items:
                if isinstance(entry, dict):
                    seg_key = str(entry.get("key") or entry.get("segmentKey") or "").strip()
                    if not seg_key:
                        continue
                    raw_attrs = entry.get("subjectAttributes") or entry.get("subject_attributes") or []
                    attrs = tuple(
                        str(a.get("name") if isinstance(a, dict) else a).strip()
                        for a in raw_attrs
                        if (isinstance(a, dict) and a.get("name")) or (isinstance(a, str) and a.strip())
                    )
                    segments[seg_key] = SegmentRecord(
                        key=seg_key,
                        tier=str(entry.get("tier") or entry.get("kind") or "standard").strip().lower(),
                        slot=str(entry.get("slot") or "").strip(),
                        subject_attributes=attrs,
                        status=str(entry.get("status") or "active").strip().lower(),
                    )
            if not next_cursor or next_cursor == cursor:
                break
            cursor = str(next_cursor)

        return segments

    def upload_report(
        self,
        result: GuardResult,
        *,
        project: str | None = None,
        repo: str = "",
        commit_sha: str = "",
        pr_number: str = "",
        pr_url: str = "",
    ) -> dict[str, Any]:
        """Upload scan report and code references to POST /api/v1/projects/{p}/flag-guard/report."""
        proj = urllib.parse.quote(project or self.project, safe="")
        url = f"{self.base_url}/api/v1/projects/{proj}/flag-guard/report"
        references_payload = [
            {
                "flagKey": ref.key,
                "path": ref.path,
                "line": ref.line,
                "language": ref.language,
                "callExpression": ref.call_expression,
                "hasDefault": ref.has_default,
                "defaultValue": ref.default_value,
                "isAllowList": ref.is_allow_list,
            }
            for key in sorted(result.references)
            for ref in result.references[key]
        ]
        payload: dict[str, Any] = {
            "version": result.version,
            "mode": result.mode,
            "source": result.source,
            "repository": repo,
            "commitSha": commit_sha,
            "prNumber": pr_number,
            "prUrl": pr_url,
            "passed": result.passed,
            "scannedFiles": result.scanned_files,
            "errorCount": result.error_count,
            "warningCount": result.warning_count,
            "findings": [f.to_dict() for f in result.findings],
            "references": references_payload,
        }
        resp = self._request_json("POST", url, payload=payload)
        return resp if isinstance(resp, dict) else {"status": "uploaded"}
