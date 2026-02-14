#!/usr/bin/env python3
"""
Jira Secret Cleaner
Reads Soteri Security for Jira findings (via REST API or CSV export)
and redacts secrets from all fields on affected Jira issues.

Targets: Jira Data Center with Soteri plugin installed.
Requires: Site admin or project admin credentials.
"""

import argparse
import csv
import json
import logging
import re
import sys
from pathlib import Path
from typing import Optional

import requests
from requests.auth import HTTPBasicAuth

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)

REDACTED = "[REDACTED]"


class JiraSecretCleaner:
    def __init__(self, jira_url: str, username: str, token: str, dry_run: bool = True):
        self.jira_url = jira_url.rstrip("/")
        self.auth = HTTPBasicAuth(username, token)
        self.dry_run = dry_run
        self.session = requests.Session()
        self.session.auth = self.auth
        self.session.headers.update({
            "X-Atlassian-Token": "no-check",
            "Content-Type": "application/json",
        })
        self.stats = {"issues_processed": 0, "fields_redacted": 0, "comments_redacted": 0, "worklogs_redacted": 0, "errors": 0}
        self.unfixable = []  # findings that couldn't be redacted (likely in history only)

    # ── Soteri REST API ──────────────────────────────────────────────

    def get_findings_from_api(self, project_key: str, reviewed: Optional[bool] = False) -> list[dict]:
        """Pull findings from Soteri REST API for a project."""
        findings = []
        start = 0
        limit = 100
        while True:
            url = f"{self.jira_url}/rest/security/latest/scan/project/{project_key}"
            params = {"start": start, "limit": limit}
            if reviewed is not None:
                params["reviewed"] = str(reviewed).lower()
            resp = self.session.get(url, params=params)
            resp.raise_for_status()
            data = resp.json()

            # Soteri returns a list of findings
            batch = data if isinstance(data, list) else data.get("findings", data.get("results", []))
            if not batch:
                break
            findings.extend(batch)
            if len(batch) < limit:
                break
            start += limit
            log.info(f"  Fetched {len(findings)} findings so far...")

        log.info(f"Total findings from Soteri API: {len(findings)}")
        return findings

    # ── CSV Parsing ──────────────────────────────────────────────────

    @staticmethod
    def parse_csv(csv_path: str) -> list[dict]:
        """
        Parse Soteri CSV export. Expected columns vary but typically include:
        - Issue Key (or Key, Issue)
        - Rule (or Rule Name, Rule ID)
        - Text (or Finding, Finding Text, Match Text) — the actual secret
        - Location / Field — where the secret was found
        - Comment ID — if found in a comment

        We do flexible column matching.
        """
        findings = []
        path = Path(csv_path)
        if not path.exists():
            log.error(f"CSV file not found: {csv_path}")
            sys.exit(1)

        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            cols = reader.fieldnames or []
            log.info(f"CSV columns: {cols}")

            # Map columns flexibly
            def find_col(*candidates):
                cols_lower = {c.lower().strip(): c for c in cols}
                for c in candidates:
                    if c.lower() in cols_lower:
                        return cols_lower[c.lower()]
                return None

            issue_col = find_col("Issue Key", "Key", "Issue", "Issue key", "issue_key")
            text_col = find_col("Text", "Finding", "Finding Text", "Match Text", "Finding text", "Full text", "match_text")
            comment_col = find_col("Comment ID", "Comment Id", "comment_id", "Comment")
            rule_col = find_col("Rule", "Rule Name", "Rule ID", "rule_name")
            location_col = find_col("Location", "Field", "Source", "location")

            if not issue_col:
                log.error(f"Cannot find issue key column. Available: {cols}")
                sys.exit(1)

            if not text_col:
                log.warning("No finding text column found — will need to use Soteri API instead.")
                log.warning(f"Available columns: {cols}")
                log.warning("Make sure 'Include full finding text in exported reports' is enabled in Soteri settings.")
                sys.exit(1)

            for row in reader:
                issue_key = row.get(issue_col, "").strip()
                secret_text = row.get(text_col, "").strip()
                if not issue_key or not secret_text:
                    continue
                findings.append({
                    "issue_key": issue_key,
                    "secret_text": secret_text,
                    "comment_id": row.get(comment_col, "").strip() if comment_col else "",
                    "rule": row.get(rule_col, "").strip() if rule_col else "",
                    "location": row.get(location_col, "").strip() if location_col else "",
                })

        log.info(f"Parsed {len(findings)} findings from CSV")
        return findings

    # ── Normalize Soteri API findings to same format as CSV ──────────

    @staticmethod
    def normalize_api_findings(api_findings: list[dict]) -> list[dict]:
        """Convert Soteri API response format to our internal format."""
        normalized = []
        for f in api_findings:
            # Soteri API response fields (may vary, handle flexibly)
            issue_key = f.get("issueKey", f.get("issue_key", f.get("key", "")))
            secret_text = f.get("text", f.get("matchText", f.get("match_text", f.get("findingText", ""))))
            comment_id = str(f.get("commentId", f.get("comment_id", "")))
            rule = f.get("ruleName", f.get("rule_name", f.get("rule", "")))

            if not issue_key or not secret_text:
                continue
            normalized.append({
                "issue_key": issue_key,
                "secret_text": secret_text,
                "comment_id": comment_id if comment_id != "None" else "",
                "rule": rule,
                "location": "",
            })
        return normalized

    # ── Jira Issue Operations ────────────────────────────────────────

    def get_issue(self, issue_key: str) -> dict:
        """Get full issue data including all fields."""
        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}"
        params = {"expand": "renderedFields"}
        resp = self.session.get(url, params=params)
        resp.raise_for_status()
        return resp.json()

    def update_issue_field(self, issue_key: str, field_id: str, new_value: str) -> bool:
        """Update a single field on an issue."""
        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}"
        payload = {"fields": {field_id: new_value}}
        if self.dry_run:
            log.info(f"  [DRY RUN] Would update {issue_key} field '{field_id}'")
            return True
        resp = self.session.put(url, json=payload)
        if resp.status_code in (200, 204):
            log.info(f"  ✓ Updated {issue_key} field '{field_id}'")
            return True
        else:
            log.error(f"  ✗ Failed to update {issue_key} field '{field_id}': {resp.status_code} {resp.text}")
            return False

    def get_comments(self, issue_key: str) -> list[dict]:
        """Get all comments on an issue."""
        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}/comment"
        resp = self.session.get(url)
        resp.raise_for_status()
        return resp.json().get("comments", [])

    def update_comment(self, issue_key: str, comment_id: str, new_body: str) -> bool:
        """Update a comment's body."""
        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}/comment/{comment_id}"
        payload = {"body": new_body}
        if self.dry_run:
            log.info(f"  [DRY RUN] Would update comment {comment_id} on {issue_key}")
            return True
        resp = self.session.put(url, json=payload)
        if resp.status_code in (200, 204):
            log.info(f"  ✓ Updated comment {comment_id} on {issue_key}")
            return True
        else:
            log.error(f"  ✗ Failed to update comment {comment_id}: {resp.status_code} {resp.text}")
            return False

    # ── Core Redaction Logic ─────────────────────────────────────────

    def redact_text(self, original: str, secret: str, replacement: str = REDACTED) -> tuple[str, bool]:
        """Replace a secret in text. Returns (new_text, was_changed)."""
        if not original or not secret:
            return original, False
        if secret in original:
            return original.replace(secret, replacement), True
        # Try escaped versions (Jira sometimes stores special chars differently)
        escaped = secret.replace('"', '\\"').replace("'", "\\'")
        if escaped != secret and escaped in original:
            return original.replace(escaped, replacement), True
        return original, False

    def get_worklogs(self, issue_key: str) -> list[dict]:
        """Get all worklogs on an issue."""
        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}/worklog"
        resp = self.session.get(url)
        resp.raise_for_status()
        return resp.json().get("worklogs", [])

    def update_worklog(self, issue_key: str, worklog_id: str, new_comment: str, time_spent: str) -> bool:
        """Update a worklog's comment."""
        url = f"{self.jira_url}/rest/api/2/issue/{issue_key}/worklog/{worklog_id}"
        payload = {"comment": new_comment, "timeSpent": time_spent}
        if self.dry_run:
            log.info(f"  [DRY RUN] Would update worklog {worklog_id} on {issue_key}")
            return True
        resp = self.session.put(url, json=payload)
        if resp.status_code in (200, 204):
            log.info(f"  ✓ Updated worklog {worklog_id} on {issue_key}")
            return True
        else:
            log.error(f"  ✗ Failed to update worklog {worklog_id}: {resp.status_code} {resp.text}")
            return False

    def redact_issue(self, issue_key: str, secrets: list[str]) -> dict:
        """Redact all provided secrets from all fields, comments, and worklogs on an issue."""
        result = {"fields_changed": 0, "comments_changed": 0, "worklogs_changed": 0, "errors": 0}
        secrets_found = set()

        try:
            issue = self.get_issue(issue_key)
        except requests.HTTPError as e:
            log.error(f"  Cannot fetch {issue_key}: {e}")
            result["errors"] += 1
            return result

        fields = issue.get("fields", {})

        # ── Redact string/text fields ──
        skip_fields = {"issuetype", "project", "status", "priority", "resolution",
                       "creator", "reporter", "assignee", "watches", "votes",
                       "created", "updated", "resolutiondate", "lastViewed",
                       "worklog", "attachment", "issuelinks", "subtasks",
                       "aggregateprogress", "progress", "timetracking",
                       "components", "versions", "fixVersions", "labels"}

        for field_id, value in fields.items():
            if field_id in skip_fields:
                continue
            if not isinstance(value, str):
                continue

            new_value = value
            changed = False
            for secret in secrets:
                new_value, did_change = self.redact_text(new_value, secret)
                if did_change:
                    secrets_found.add(secret)
                changed = changed or did_change

            if changed:
                success = self.update_issue_field(issue_key, field_id, new_value)
                if success:
                    result["fields_changed"] += 1
                    self.stats["fields_redacted"] += 1
                else:
                    result["errors"] += 1
                    self.stats["errors"] += 1

        # ── Redact comments ──
        try:
            comments = self.get_comments(issue_key)
        except requests.HTTPError as e:
            log.error(f"  Cannot fetch comments for {issue_key}: {e}")
            result["errors"] += 1
            return result

        for comment in comments:
            body = comment.get("body", "")
            comment_id = comment.get("id", "")
            new_body = body
            changed = False
            for secret in secrets:
                new_body, did_change = self.redact_text(new_body, secret)
                if did_change:
                    secrets_found.add(secret)
                changed = changed or did_change

            if changed:
                success = self.update_comment(issue_key, comment_id, new_body)
                if success:
                    result["comments_changed"] += 1
                    self.stats["comments_redacted"] += 1
                else:
                    result["errors"] += 1
                    self.stats["errors"] += 1

        # ── Redact worklogs ──
        try:
            worklogs = self.get_worklogs(issue_key)
        except requests.HTTPError as e:
            log.error(f"  Cannot fetch worklogs for {issue_key}: {e}")
            result["errors"] += 1
            return result

        for wl in worklogs:
            wl_comment = wl.get("comment", "")
            wl_id = wl.get("id", "")
            time_spent = wl.get("timeSpent", "")
            if not wl_comment:
                continue
            new_comment = wl_comment
            changed = False
            for secret in secrets:
                new_comment, did_change = self.redact_text(new_comment, secret)
                if did_change:
                    secrets_found.add(secret)
                changed = changed or did_change

            if changed:
                success = self.update_worklog(issue_key, wl_id, new_comment, time_spent)
                if success:
                    result["worklogs_changed"] += 1
                    self.stats["worklogs_redacted"] += 1
                else:
                    result["errors"] += 1
                    self.stats["errors"] += 1

        # ── Track unfixable secrets (in history only) ──
        for secret in secrets:
            if secret not in secrets_found:
                self.unfixable.append({
                    "issue_key": issue_key,
                    "secret_preview": secret[:20] + "..." if len(secret) > 20 else secret,
                    "reason": "Not found in current fields/comments/worklogs — likely in changelog history only",
                })

        return result

    # ── Main Processing ──────────────────────────────────────────────

    def is_issue_closed(self, issue_key: str) -> bool:
        """Check if an issue is in a closed/resolved status."""
        try:
            url = f"{self.jira_url}/rest/api/2/issue/{issue_key}?fields=status,resolution"
            resp = self.session.get(url)
            resp.raise_for_status()
            fields = resp.json().get("fields", {})
            status = fields.get("status", {})
            status_name = status.get("name", "").lower()
            status_category = status.get("statusCategory", {}).get("key", "").lower()
            resolution = fields.get("resolution")
            # "done" is the Jira status category for closed/resolved
            return status_category == "done" or resolution is not None
        except requests.HTTPError as e:
            log.error(f"  Cannot check status for {issue_key}: {e}")
            return False

    def process_findings(self, findings: list[dict]):
        """Group findings by issue and redact (only closed/resolved issues)."""
        # Group secrets by issue key
        issue_secrets: dict[str, list[str]] = {}
        for f in findings:
            key = f["issue_key"]
            secret = f["secret_text"]
            if key not in issue_secrets:
                issue_secrets[key] = []
            if secret not in issue_secrets[key]:
                issue_secrets[key].append(secret)

        total = len(issue_secrets)
        log.info(f"Processing {total} issues with {len(findings)} total findings")
        log.info("Only closed/resolved issues will be modified")
        if self.dry_run:
            log.info("🔍 DRY RUN MODE — no changes will be made")

        skipped = 0
        for i, (issue_key, secrets) in enumerate(sorted(issue_secrets.items()), 1):
            if not self.is_issue_closed(issue_key):
                log.info(f"[{i}/{total}] {issue_key} — SKIPPED (not closed/resolved)")
                skipped += 1
                continue
            log.info(f"[{i}/{total}] {issue_key} — {len(secrets)} secret(s) to redact")
            result = self.redact_issue(issue_key, secrets)
            self.stats["issues_processed"] += 1

            if result["fields_changed"] or result["comments_changed"] or result["worklogs_changed"]:
                log.info(f"  → {result['fields_changed']} fields, {result['comments_changed']} comments, {result['worklogs_changed']} worklogs redacted")
            elif result["errors"] == 0:
                log.info(f"  → No matching text found in current content (may already be redacted or in history)")

        self.stats["skipped_open"] = skipped
        self.print_summary()

    def print_summary(self):
        log.info("=" * 60)
        log.info("SUMMARY")
        log.info(f"  Issues processed:  {self.stats['issues_processed']}")
        log.info(f"  Fields redacted:   {self.stats['fields_redacted']}")
        log.info(f"  Comments redacted: {self.stats['comments_redacted']}")
        log.info(f"  Worklogs redacted: {self.stats['worklogs_redacted']}")
        log.info(f"  Errors:            {self.stats['errors']}")
        log.info(f"  Skipped (open):    {self.stats.get('skipped_open', 0)}")
        log.info(f"  Unfixable:         {len(self.unfixable)}")
        if self.dry_run:
            log.info("  ⚠️  DRY RUN — no actual changes were made")
        log.info("=" * 60)

        if self.unfixable:
            log.info("")
            log.info("UNFIXABLE FINDINGS (secret exists only in issue history/changelog):")
            log.info("These require direct database cleanup or issue recreation.")
            log.info("-" * 60)
            for item in self.unfixable:
                log.info(f"  {item['issue_key']}: {item['secret_preview']}")
            log.info("-" * 60)
            log.info(f"Total unfixable: {len(self.unfixable)}")
            log.info("")


def main():
    parser = argparse.ArgumentParser(
        description="Redact secrets found by Soteri from Jira Data Center issues.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Dry run using Soteri API (recommended first step):
  %(prog)s --url https://jira.example.com --user admin --token TOKEN --project MYPROJ --dry-run

  # Redact for real using Soteri API:
  %(prog)s --url https://jira.example.com --user admin --token TOKEN --project MYPROJ

  # Using Soteri CSV export:
  %(prog)s --url https://jira.example.com --user admin --token TOKEN --csv soteri-export.csv

  # Custom redaction text:
  %(prog)s --url https://jira.example.com --user admin --token TOKEN --project MYPROJ --replacement "***REMOVED***"
        """,
    )
    parser.add_argument("--url", required=True, help="Jira Data Center base URL")
    parser.add_argument("--user", "-u", required=True, help="Jira username")
    parser.add_argument("--token", "-t", required=True, help="Jira API token or password")
    parser.add_argument("--project", "-p", help="Jira project key (used with Soteri API)")
    parser.add_argument("--csv", help="Path to Soteri CSV export file (alternative to API)")
    parser.add_argument("--replacement", default=REDACTED, help=f"Replacement text (default: {REDACTED})")
    parser.add_argument("--dry-run", action="store_true", default=False, help="Preview changes without making them")
    parser.add_argument("--include-reviewed", action="store_true", help="Include findings already reviewed in Soteri")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging")

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if not args.csv and not args.project:
        parser.error("Provide either --project (for Soteri API) or --csv (for CSV export)")

    global REDACTED
    REDACTED = args.replacement

    cleaner = JiraSecretCleaner(
        jira_url=args.url,
        username=args.user,
        token=args.token,
        dry_run=args.dry_run,
    )

    # Get findings
    if args.csv:
        findings = cleaner.parse_csv(args.csv)
    else:
        reviewed = None if args.include_reviewed else False
        api_findings = cleaner.get_findings_from_api(args.project, reviewed=reviewed)
        findings = cleaner.normalize_api_findings(api_findings)

    if not findings:
        log.info("No findings to process. Done.")
        return

    cleaner.process_findings(findings)


if __name__ == "__main__":
    main()
