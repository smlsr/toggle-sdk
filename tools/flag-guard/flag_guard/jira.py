"""Jira REST v3 client with retries and thread-safe caching."""

from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
from typing import Any
import urllib.error
import urllib.request

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class Jira:
    """Read-only Jira REST v3 lookup client (sample-compatible + retry/backoff)."""

    def __init__(
        self,
        base_url: str | None = None,
        user: str | None = None,
        token: str | None = None,
        timeout: int = 20,
        max_retries: int = 3,
        backoff_base: float = 0.5,
    ) -> None:
        self.base = (base_url or os.environ["JIRA_BASE_URL"]).rstrip("/")
        auth_user = user if user is not None else os.environ["JIRA_USER"]
        auth_token = token if token is not None else os.environ["JIRA_TOKEN"]
        tok = base64.b64encode(f"{auth_user}:{auth_token}".encode("utf-8")).decode("ascii")
        self.h = {"Authorization": f"Basic {tok}", "Accept": "application/json"}
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.cache: dict[str, dict[str, Any] | None] = {}
        self._lock = threading.Lock()

    def _fetch_json(self, url: str) -> dict[str, Any] | None:
        req = urllib.request.Request(url, headers=self.h)
        attempt = 0
        while True:
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.load(resp)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return None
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

    def issue(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            if key in self.cache:
                return self.cache[key]
        url = f"{self.base}/rest/api/3/issue/{key}?fields=summary,status,duedate,subtasks,issuelinks"
        result = self._fetch_json(url)
        with self._lock:
            self.cache[key] = result
        return result

    def related(self, issue: dict[str, Any]) -> list[tuple[str, str, bool]]:
        """Return (key, summary, is_done) tuples for sub-tasks and linked issues."""
        fields = issue.get("fields", {})
        out: list[dict[str, Any]] = []
        for subtask in fields.get("subtasks", []):
            out.append(subtask)
        for link in fields.get("issuelinks", []):
            linked = link.get("outwardIssue") or link.get("inwardIssue")
            if linked:
                out.append(linked)
        return [
            (
                str(s["key"]),
                str(s["fields"]["summary"]),
                s["fields"]["status"]["statusCategory"]["key"] == "done",
            )
            for s in out
        ]


def find(related: list[tuple[str, str, bool]], verb: str, base_key: str) -> tuple[str, bool] | None:
    """Find a related Jira ticket whose summary starts with '<verb> flag <base_key>'."""
    rx = re.compile(rf"^{verb} flag\s+{re.escape(base_key)}\b", re.I)
    return next(((k, d) for k, s, d in related if rx.match(s.strip())), None)
