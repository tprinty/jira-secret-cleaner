# Jira Secret Cleaner

A Python CLI tool that integrates with [Soteri Security for Jira](https://marketplace.atlassian.com/apps/1229376/security-for-jira-pii-secret-scanner-by-soteri) to automatically redact secrets, passwords, API keys, and other sensitive data from Jira Data Center issues.

## The Problem

People paste passwords, API tokens, and credentials into Jira issues. Soteri finds them — but you still need to clean them up. Doing that manually across hundreds of issues isn't realistic.

## What This Does

1. **Pulls findings** from Soteri (via REST API or CSV export)
2. **Redacts secrets** from all text fields, comments, and worklogs on affected issues
3. **Reports unfixable findings** — secrets trapped in issue history that require DB-level cleanup
4. **Only touches closed/resolved issues** — active issues are skipped

## Requirements

- Python 3.9+
- Jira Data Center with [Soteri Security for Jira](https://marketplace.atlassian.com/apps/1229376) installed
- Site admin or project admin credentials

## Installation

```bash
git clone https://github.com/tprinty/jira-secret-cleaner.git
cd jira-secret-cleaner
pip install -r requirements.txt
```

## Quick Start

```bash
# Always dry run first
python jira_secret_cleaner.py \
  --url https://jira.example.com \
  --user admin \
  --token YOUR_TOKEN \
  --project MYPROJ \
  --dry-run

# Then run for real
python jira_secret_cleaner.py \
  --url https://jira.example.com \
  --user admin \
  --token YOUR_TOKEN \
  --project MYPROJ
```

## Usage

### Option 1: Soteri REST API (Recommended)

Pulls findings directly from the Soteri plugin — no export step needed.

```bash
python jira_secret_cleaner.py \
  --url https://jira.example.com \
  --user your_username \
  --token your_token \
  --project PROJ \
  --dry-run
```

### Option 2: Soteri CSV Export

Uses a CSV export from Soteri's Security Analysis dashboard.

> **Important:** Enable "Include full finding text in exported reports" in Soteri settings first.

```bash
python jira_secret_cleaner.py \
  --url https://jira.example.com \
  --user your_username \
  --token your_token \
  --csv soteri-findings.csv \
  --dry-run
```

## Options

| Flag | Description |
|------|-------------|
| `--url` | Jira Data Center base URL (required) |
| `--user`, `-u` | Jira username (required) |
| `--token`, `-t` | Jira API token or password (required) |
| `--project`, `-p` | Project key — pulls findings from Soteri API |
| `--csv` | Path to Soteri CSV export (alternative to `--project`) |
| `--dry-run` | Preview changes without modifying anything |
| `--replacement` | Custom replacement text (default: `[REDACTED]`) |
| `--include-reviewed` | Include findings already reviewed/dismissed in Soteri |
| `--verbose`, `-v` | Enable debug logging |

## What Gets Redacted

| Location | Redacted? | Notes |
|----------|-----------|-------|
| Description | ✅ | |
| Summary | ✅ | |
| Environment | ✅ | |
| Custom text fields | ✅ | Any string-type field |
| Comments | ✅ | All comments, any author |
| Worklogs | ✅ | Worklog comment text |
| Issue history/changelog | ❌ | No API access — requires DB cleanup |
| Attachments | ❌ | Must be deleted manually |

## Output

The tool provides a summary after each run:

```
============================================================
SUMMARY
  Issues processed:  42
  Fields redacted:   18
  Comments redacted: 23
  Worklogs redacted: 3
  Errors:            0
  Skipped (open):    7
  Unfixable:         5
============================================================

UNFIXABLE FINDINGS (secret exists only in issue history/changelog):
These require direct database cleanup or issue recreation.
------------------------------------------------------------
  PROJ-123: ghp_abc123def456...
  PROJ-456: password=hunter2...
------------------------------------------------------------
Total unfixable: 5
```

## Important Limitations

- **Issue history is not editable via API.** If a secret was in a field that was later edited, the old value persists in the changelog. The unfixable report identifies these.
- **Only closed/resolved issues are modified.** Open issues are skipped to avoid disrupting active work.
- **Attachments are not modified.** Binary files need manual review and deletion.

## License

MIT
