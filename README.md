# Secure Coding Review — CodeAlpha Internship Task 3

Done by **Saad Lodhi** as part of the CodeAlpha Cybersecurity Internship.

This task involved auditing a deliberately vulnerable Python Flask web application using both static analysis (Bandit) and manual code review, then producing a fixed version and a full security report.

---

## What's in this repo

```
CodeAlpha_SecureCodeReview/
│
├── vulnerable_code/
│   └── vulnerable_app.py       ← original app with 12 vulnerabilities (for auditing)
│
├── fixed_code/
│   └── secure_app.py           ← fully fixed and hardened version
│
├── reports/
│   └── security_audit_report.html  ← full professional audit report (open in browser)
│
├── tools/
│   └── bandit_raw_output.txt   ← raw Bandit scanner output
│
└── requirements.txt
```

---

## Vulnerabilities Found & Fixed

| # | Vulnerability | Severity | Status |
|---|---|---|---|
| 01 | SQL Injection — Login endpoint | HIGH | Fixed |
| 02 | Cross-Site Scripting (XSS) | HIGH | Fixed |
| 03 | Command Injection — shell=True | HIGH | Fixed |
| 04 | Path Traversal — file read | MEDIUM | Fixed |
| 05 | Weak password hashing — MD5 | HIGH | Fixed |
| 06 | Insecure deserialization — pickle | HIGH | Fixed |
| 07 | Hardcoded credentials & secret key | MEDIUM | Fixed |
| 08 | Debug mode enabled in production | MEDIUM | Fixed |
| 09 | Sensitive data in error responses | MEDIUM | Fixed |
| 10 | Missing CSRF protection | MEDIUM | Fixed |
| 11 | No authentication on admin route | HIGH | Fixed |
| 12 | Server bound to 0.0.0.0 | LOW | Fixed |

---

## Tools Used

- **Bandit** — Python static analysis tool (PyCQA)
- **Manual review** — line-by-line inspection for logic flaws
- Classification based on **OWASP Top 10 (2021)** and **MITRE CWE**

---

## How to run the scanner yourself

```bash
pip install bandit

# scan the vulnerable version
bandit vulnerable_code/vulnerable_app.py

# scan the fixed version — should show 0 HIGH / 0 MEDIUM
bandit fixed_code/secure_app.py
```

---

## How to view the report

Open `reports/security_audit_report.html` in any browser. No server needed.

---

## Key fixes summary

- SQL injection → parameterized queries with `?` placeholders
- XSS → `markupsafe.escape()` + Jinja2 auto-escaping
- Command injection → whitelist validation + `shell=False` + list args
- Path traversal → `os.path.abspath()` + base directory check
- MD5 → bcrypt with salt and 12 rounds
- pickle → json with schema validation and key whitelisting
- Hardcoded secrets → environment variables via `os.environ.get()`
- Debug mode → always `False` in any deployment
- Error exposure → `logging` internally, generic messages to client
- CSRF → `secrets.token_hex()` per session + `secrets.compare_digest()` check
- Missing auth → `@login_required` and `@admin_required` decorators
- 0.0.0.0 → bound to `127.0.0.1` only

---

**Saad Lodhi | CodeAlpha Cybersecurity Internship — Task 3**
