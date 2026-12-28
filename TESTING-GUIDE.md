# TESTING GUIDE — What Each File Does for the Harness

This guide maps every file in this repo to what it triggers in the
autobotAI AppSec SCA Harness.

---

## Repo Structure

```
vulnerable-demo-app/
├── README.md                           ← Explains the repo purpose
├── TESTING-GUIDE.md                    ← This file
│
├── package.json                        ← Node.js vulnerable dependencies
├── requirements.txt                    ← Python vulnerable dependencies
├── go.mod                              ← Go vulnerable dependencies
│
├── src/
│   ├── server.js                       ← Node.js app (imports lodash, express, jwt, axios)
│   ├── app.py                          ← Python app (imports flask, requests, pyyaml, crypto)
│   └── main.go                         ← Go app (imports x/crypto, jwt-go)
│
└── .github/
    └── workflows/
        └── trivy-scan.yml              ← GitHub Actions: Trivy scan on push/PR
```

---

## FILE-BY-FILE: What It Triggers

### 1. `package.json` — Node.js Dependencies

| Package | Pinned Version | Known CVE | Severity | Fixed Version | What Triage Checks |
|---------|---------------|-----------|----------|---------------|-------------------|
| lodash | 4.17.20 | CVE-2021-23337 | High | 4.17.21 | Is `_.template()` called in `server.js`? → YES (line 22) = **reachable** |
| express | 4.17.1 | CVE-2024-29041 | Medium | 4.19.2 | Is express the web framework? → YES = **reachable** |
| jsonwebtoken | 8.5.1 | CVE-2022-23529 | High | 9.0.0 | Is `jwt.verify()` or `jwt.sign()` used? → YES (lines 28, 33) = **reachable** |
| axios | 0.21.1 | CVE-2023-45857 | High | 1.6.0 | Is user input passed to `axios.get()`? → YES (line 42) = **reachable** |
| minimist | 1.2.5 | CVE-2021-44906 | Critical | 1.2.6 | Is it used directly? → Indirect dep, may be **not reachable** (potential FP in triage) |
| node-fetch | 2.6.1 | CVE-2022-0235 | High | 2.6.7 | Not imported in code → **not reachable** (triage may mark FP) |

**Harness behavior:**
- Dependabot generates ~6 alerts
- Triage bot reads `server.js` to check reachability
- Fix bot opens a PR updating `package.json` versions
- After merge, verify bot re-checks Dependabot alerts

---

### 2. `requirements.txt` — Python Dependencies

| Package | Pinned Version | Known CVE | Severity | Fixed Version | What Triage Checks |
|---------|---------------|-----------|----------|---------------|-------------------|
| flask | 2.0.1 | CVE-2023-30861 | High | 2.3.2 | Is Flask the web framework? → YES = **reachable** |
| jinja2 | 3.0.1 | CVE-2024-34064 | Medium | 3.1.4 | Is `render_template_string()` used? → YES (line 26) = **reachable** |
| requests | 2.25.1 | CVE-2023-32681 | Medium | 2.31.0 | Is auth header passed to user-controlled URL? → YES (line 35) = **reachable** |
| pyyaml | 5.4.1 | CVE-2020-14343 | Critical | 6.0.1 | Is `yaml.load()` used without SafeLoader? → YES (line 43) = **reachable** |
| urllib3 | 1.26.5 | CVE-2023-45803 | High | 1.26.18 | Transitive via requests → **reachable** |
| cryptography | 3.4.7 | CVE-2023-49083 | High | 41.0.6 | Is Fernet used? → YES (line 50) = **reachable** |
| pillow | 8.3.1 | CVE-2023-44271 | High | 10.0.1 | Not imported in code → **not reachable** (potential FP) |

**Harness behavior:**
- Dependabot generates ~5-7 alerts
- Triage checks `app.py` for import usage
- Fix bot updates versions in `requirements.txt`

---

### 3. `go.mod` — Go Dependencies

| Package | Pinned Version | Known CVE | Severity | Fixed Version | What Triage Checks |
|---------|---------------|-----------|----------|---------------|-------------------|
| golang.org/x/crypto | v0.17.0 | CVE-2024-45337 | Critical | v0.31.0 | Is `ssh` package used? → YES (line 15 of main.go) = **reachable** |
| golang.org/x/net | v0.19.0 | CVE-2023-45288 | High | v0.23.0 | Is http server used? → YES (implicit) = **reachable** |
| dgrijalva/jwt-go | v3.2.0 | CVE-2020-26160 | High | Use golang-jwt/jwt/v5 | Is `jwt.Parse()` used? → YES (line 27) = **reachable** |

**Harness behavior:**
- Dependabot generates ~3 alerts
- Triage checks `main.go` for import reachability
- Fix bot updates `go.mod` versions (and may suggest replacing dgrijalva → golang-jwt)

---

### 4. `src/server.js` — Node.js App Code

**Purpose:** Makes the vulnerable packages REACHABLE. Without this file,
Dependabot still fires alerts, but the triage bot can't confirm reachability.

**Key lines for triage:**
- Line 22: `_.template(...)` → lodash CVE is reachable
- Line 28: `jwt.sign(...)` → jsonwebtoken CVE is reachable
- Line 33: `jwt.verify(...)` → jsonwebtoken CVE is reachable
- Line 42: `axios.get(url)` where `url = req.query.url` → axios CVE is reachable (SSRF)

---

### 5. `src/app.py` — Python App Code

**Purpose:** Same — makes Python vulnerabilities reachable.

**Key lines for triage:**
- Line 26: `render_template_string(template)` with user input → Jinja2 XSS reachable
- Line 35: `requests.get(url, headers={'Authorization': ...})` → header leak reachable
- Line 43: `yaml.load(raw)` without SafeLoader → arbitrary code exec reachable
- Line 50: `Fernet(key)` → cryptography CVE reachable

---

### 6. `src/main.go` — Go App Code

**Purpose:** Same — makes Go vulnerabilities reachable.

**Key lines for triage:**
- Line 27: `jwt.Parse(...)` → jwt-go none-algorithm CVE reachable
- Line 15: `ssh.ClientConfig{...}` → x/crypto SSH bypass reachable

---

### 7. `.github/workflows/trivy-scan.yml` — Trivy CI/CD Scan

**Purpose:** Runs Trivy on every push/PR and weekly. If HIGH/CRITICAL CVEs
are found, the workflow FAILS — which the harness intake can listen to
(`from: github.workflow_run.failure`).

**What it does:**
1. Scans the repo filesystem for vulnerable packages
2. Uploads SARIF results to GitHub Security tab (Code Scanning alerts)
3. Fails with exit code 1 if HIGH/CRITICAL found → triggers harness intake

---

## WHAT HAPPENS WHEN YOU PUSH THESE FILES

### Minute 0: Push to `main`
- GitHub starts scanning `package.json`, `requirements.txt`, `go.mod`
- Trivy GitHub Action runs

### Minute 5–10: Dependabot alerts appear
- ~14-16 Dependabot alerts show up under **Security → Dependabot alerts**
- Each alert has: CVE, package name, severity, fixed version

### Minute 10: Trivy workflow finishes
- If vulnerabilities found → workflow FAILS (red ✗)
- SARIF results appear under **Security → Code scanning alerts**

### Minute 10+: Harness takes over
- **Intake bot** reads the Dependabot alerts → creates Guardian tasks
- **Triage bot** analyzes each:
  - Reads CVE advisory
  - Searches code for reachable imports
  - Checks IPs from advisory on AbuseIPDB
  - Marks FP for unused packages (node-fetch, pillow)
  - Marks TP for reachable packages (lodash, express, jwt, etc.)
- **Fix bot** opens PRs for TP findings
- **Verify bot** confirms fixes after merge
- **Slack** gets notified at every milestone

---

## EXPECTED TEST OUTCOMES

| # | Package | Expected Verdict | Expected Path | Why |
|---|---------|-----------------|---------------|-----|
| 1 | lodash 4.17.20 | TP → Fix → Verify → Close | Happy path | `_.template()` in server.js = reachable, fix exists |
| 2 | pyyaml 5.4.1 | TP → Fix → Verify → Close | Happy path | `yaml.load()` in app.py = reachable, fix exists |
| 3 | x/crypto v0.17.0 | TP → Fix → Verify → Close | Happy path + AbuseIPDB enrichment | `ssh` in main.go = reachable, CVE has known exploit IPs |
| 4 | node-fetch 2.6.1 | FP → Close | Quick close | Not imported anywhere in code |
| 5 | pillow 8.3.1 | FP → Close | Quick close | Not imported anywhere in code |
| 6 | minimist 1.2.5 | TP or FP | Depends on triage | Indirect dep — triage decides if reachable |
| 7 | dgrijalva/jwt-go | TP → Escalate | No fix (replace library) | No drop-in fix — needs migration to golang-jwt/jwt |

---

## ENABLE DEPENDABOT (Required!)

Go to your repo → **Settings** → **Code security and analysis**:

- [x] **Dependency graph** → Enable
- [x] **Dependabot alerts** → Enable
- [x] **Dependabot security updates** → Enable (optional, for auto-PR suggestions)
- [x] **Code scanning** → Will be enabled by the Trivy workflow automatically

---

## QUICK VALIDATION

After pushing, verify everything works:

1. **Dependabot alerts:** Go to repo → Security tab → Dependabot → Should see 10+ alerts
2. **Trivy workflow:** Go to Actions tab → "Trivy Dependency Scan" → Should show a failed run (red ✗)
3. **Code scanning:** Go to Security tab → Code scanning → Should show SARIF results

Then tell Optimus: **"Build the SCA harness for this repo using test-ab-28"**
