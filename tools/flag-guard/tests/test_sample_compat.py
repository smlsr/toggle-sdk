"""100% verbatim compatibility suite from toggle-flag-guard-sample.zip."""

import datetime as dt
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import flag_guard as g

TODAY = dt.date(2026, 12, 29)


class FakeJira:
    def __init__(self, issues):
        self.i = issues

    def issue(self, k):
        return self.i.get(k)

    def related(self, issue):
        return issue["rel"]


def jira(create_done=True, remove=True, due="2027-02-01", remove_done=False):
    rel = [("HOS-2", "Create flag HOS-1 (all environments)", create_done)]
    if remove:
        rel.append(("HOS-3", "Remove flag HOS-1", remove_done))
    return FakeJira({"HOS-1": {"rel": rel, "fields": {}}, "HOS-3": {"fields": {"duedate": due}, "rel": []}})


def test_extracts_keys_from_all_three_languages():
    assert g.keys_in('c.BooleanValue(ctx, "HOS-1", false, ec)') == {"HOS-1"}
    assert g.keys_in("client.get_string_value('HOS-2', 'x')") == {"HOS-2"}
    assert g.keys_in('useBooleanFlagValue("HOS-3", false)') == {"HOS-3"}


def test_valid_feature_passes():
    assert g.check_key("HOS-1", "pr", jira(), {}, TODAY) == []


def test_suffix_key_uses_base_ticket():
    assert g.check_key("HOS-1-a", "pr", jira(), {}, TODAY) == []


def test_pr_blocked_until_create_ticket_done():
    assert any("not Done" in x for x in g.check_key("HOS-1", "pr", jira(create_done=False), {}, TODAY))


def test_missing_removal_ticket_fails():
    assert any("Remove flag" in x for x in g.check_key("HOS-1", "pr", jira(remove=False), {}, TODAY))


def test_removal_without_due_date_fails():
    assert any("no due date" in x for x in g.check_key("HOS-1", "pr", jira(due=None), {}, TODAY))


def test_audit_overdue_and_done_but_still_in_code():
    assert any("overdue" in x for x in g.check_key("HOS-1", "audit", jira(due="2026-12-01"), {}, TODAY))
    assert any("still uses" in x for x in g.check_key("HOS-1", "audit", jira(remove_done=True), {}, TODAY))


def test_unknown_jira_issue_and_bad_key():
    assert any("does not exist" in x for x in g.check_key("HOS-9", "pr", FakeJira({}), {}, TODAY))
    assert any("not a valid flag key" in x for x in g.check_key("new-checkout", "pr", None, {}, TODAY))


def test_pr_flag_needs_registry_entry_and_expiry():
    assert any("exceptions" in x for x in g.check_key("PR-5", "pr", None, {}, TODAY))
    reg = {
        "exceptions": [
            {
                "key": "PR-5",
                "approvedBy": "m@x",
                "approved": "2026-12-29",
                "expires": "2027-02-01",
                "removalTicket": "HOS-4",
                "reason": "r",
            }
        ]
    }
    assert any("more than 14 days" in x for x in g.check_key("PR-5", "pr", None, reg, TODAY))
    reg["exceptions"][0]["expires"] = "2027-01-05"
    assert g.check_key("PR-5", "pr", None, reg, TODAY) == []


def test_ops_flag_needs_registry_and_review():
    assert any("ops" in x for x in g.check_key("ops-kill", "pr", None, {}, TODAY))
    reg = {"ops": [{"key": "ops-kill", "owner": "t", "reason": "r", "review": "2026-01-01"}]}
    assert any("review was due" in x for x in g.check_key("ops-kill", "audit", None, reg, TODAY))


def test_compat_script_invokes_cli(tmp_path):
    script = os.path.join(ROOT, "flag_guard.py")
    proc = subprocess.run(
        [sys.executable, script, "audit", "--root", str(tmp_path), "--no-jira"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "0 flag key(s) checked" in proc.stdout
