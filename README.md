# Tenable Monthly Report Aggregator

A Python script that pulls vulnerability and asset data from the Tenable API across all managed child accounts and stores a structured monthly snapshot to AWS S3 as JSON.

Iterates over all active child accounts, generates short-lived per-tenant API keys, and aggregates data in a single run.

---

## What it does

For each active Tenable child account, the script collects:

- **Asset inventory** — total assets, licensed/unlicensed counts broken down by agents, scanned hosts, and web apps
- **Fixed vulnerabilities** — count of vulns remediated during the reporting period (by severity)
- **Active vulnerabilities** — open/reopened vulns bucketed by severity and age (0–7, 8–14, 15–30, 31–60, 61–90, 90+ days)
- **Web app scan results** — vulnerability counts by severity for the 10 most recent scans

All data is serialized to JSON and uploaded to S3 under a filename like `012025.json` (MMYYYY format).

---

## Requirements

- Python 3.10+
- A Tenable account with API keys and admin permissions
- AWS credentials configured with access to:
  - `secretsmanager:GetSecretValue` on your secret
  - `s3:PutObject` on your target bucket

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Setup

1. Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

2. Set environment variables:

| Variable | Description |
|---|---|
| `AWS_SECRET_NAME` | Secrets Manager secret name holding the Tenable API keys |
| `AWS_REGION` | AWS region for Secrets Manager |
| `TENABLE_ACCESS_KEY_NAME` | Key name for the access key within the secret JSON |
| `TENABLE_SECRET_KEY_NAME` | Key name for the secret key within the secret JSON |
| `S3_BUCKET` | S3 bucket to upload reports to |

3. Run:

```bash
python monthly_report.py
```

The script will prompt for a start and end date, defaulting to the previous calendar month.

---

## Example output structure

```json
{
    "accounts": {
        "Example Client": {
            "asset_info": {
                "asset_count": 250,
                "licensed_agents": 200,
                "unlicensed_agents": 10,
                "licensed_scanned_hosts": 30,
                "unlicensed_scanned_hosts": 5,
                "licensed_webapps": 4,
                "unlicensed_webapps": 1
            },
            "Web App Scans": {
                "Production App": {
                    "low": 3,
                    "medium": 7,
                    "high": 2,
                    "critical": 0
                }
            },
            "total_fixed_vulns": 42,
            "active_vuln_table": {
                "critical": {"90+ Days": 1, "61-90 Days": 0, "31-60 Days": 2, "15-30 Days": 3, "8-14 Days": 1, "0-7 Days": 0},
                "high":     {"90+ Days": 5, "61-90 Days": 3, "31-60 Days": 8, "15-30 Days": 4, "8-14 Days": 2, "0-7 Days": 1},
                "medium":   {"90+ Days": 12, "61-90 Days": 7, "31-60 Days": 10, "15-30 Days": 6, "8-14 Days": 3, "0-7 Days": 2},
                "low":      {"90+ Days": 20, "61-90 Days": 9, "31-60 Days": 14, "15-30 Days": 8, "8-14 Days": 4, "0-7 Days": 3}
            }
        }
    }
}
```

---

## Notes

- API keys are retrieved from AWS Secrets Manager — nothing is hardcoded
- Child account keys are generated at runtime via API and expire after 1 hour
- The `.gitignore` excludes `.env` and all `*.json` output files
- Date range defaults to the previous calendar month but can be overridden at runtime
