# vulnerable-demo-app

> ⚠️ **This repo is intentionally vulnerable** — it exists solely to generate Dependabot alerts for harness testing.  
> Do NOT deploy this code anywhere.

## Purpose

This is a demo application used to test the **autobotAI AppSec SCA Harness**.  
It contains intentionally outdated/vulnerable dependencies across multiple ecosystems:

| Ecosystem | Manifest | Vulnerable Packages | Expected Alerts |
|-----------|----------|-------------------|-----------------|
| Node.js   | `package.json` | lodash, express, jsonwebtoken, axios | ~6 CVEs |
| Python    | `requirements.txt` | flask, requests, jinja2, pyyaml | ~5 CVEs |
| Go        | `go.mod` | golang.org/x/crypto, golang.org/x/net | ~3 CVEs |

## How the Harness Uses This Repo

1. **Intake bot** scans Dependabot alerts every 6 hours
2. **Triage bot** reads each CVE, checks code reachability, enriches with AbuseIPDB threat intel
3. **Fix bot** opens a PR bumping the vulnerable package to the fixed version
4. **Verify bot** re-checks Dependabot after the PR merges
5. **Escalate bot** notifies on Slack if the owner doesn't act within SLA

## Setup

1. Push these files to your GitHub repo
2. Enable **Dependabot alerts** in repo Settings → Security → Code security
3. Enable **Dependabot security updates** (optional — lets GitHub auto-suggest PRs)
4. Wait 5–10 minutes for GitHub to scan and generate alerts
5. Verify alerts appear under the **Security** tab → **Dependabot alerts**
