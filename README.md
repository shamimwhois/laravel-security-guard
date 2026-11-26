# Laravel Security Guard (`laravel-security-guard`)

An Antigravity security-guard plugin for Laravel and modern PHP applications that audits, guards, hardens, and tests against **19 critical web and API vulnerability classes**.

## Coverage Matrix (All 19 Vulnerability Classes)

| # | Vulnerability | Primary Guard Domain |
| :- | :--- | :--- |
| 1 | **SQL Injection** | Injection & Input Guard |
| 2 | **Cross-Site Scripting (XSS)** | Injection & Input Guard |
| 3 | **Cross-Site Request Forgery (CSRF)** | Auth & Access Guard |
| 4 | **Broken Access Control (IDOR / Missing Policies)** | Auth & Access Guard |
| 5 | **Server-Side Request Forgery (SSRF)** | Edge & Supply Chain Guard |
| 6 | **Path Traversal & Zip Slip** | Injection & Input Guard |
| 7 | **Command Injection** | Injection & Input Guard |
| 8 | **Mass Assignment** | Auth & Access Guard |
| 9 | **Open Redirect** | Auth & Access Guard |
| 10 | **Leaked Secrets** | Edge & Supply Chain Guard |
| 11 | **Using Components with Known Vulnerabilities (CVEs)** | Edge & Supply Chain Guard |
| 12 | **Improper Assets Management (Debug Mode On)** | Edge & Supply Chain Guard |
| 13 | **Broken Authentication** | Auth & Access Guard |
| 14 | **Insecure Deserialization & `phar://` Chains** | Injection & Input Guard |
| 15 | **XML External Entity (XXE) Injection** | Injection & Input Guard |
| 16 | **Server-Side Template Injection (SSTI)** | Injection & Input Guard |
| 17 | **Clickjacking** | Edge & Supply Chain Guard |
| 18 | **CORS Misconfiguration** | Edge & Supply Chain Guard |
| 19 | **HTTP Request Smuggling** | Edge & Supply Chain Guard |

## What This Plugin Ships

- **Always-On Rules (`rules/AGENTS.md`)**: Enforces secure-by-default Laravel guardrails whenever the agent writes or modifies PHP, Blade, route, config, or proxy files.
- **Master Audit Skill (`skills/laravel-security-guard/`)**: End-to-end 19-point audit workflow, bundled zero-dependency Node.js static scanner (`scripts/laravel-security-scan.mjs`), and a Pest 3 security regression test catalog (`references/pest-security-tests.md`).
- **3 Focused Deep-Dive Skills**:
  - `laravel-injection-and-input-guard` (SQLi, XSS, Path Traversal, Command Injection, Deserialization, XXE, SSTI)
  - `laravel-auth-and-access-guard` (CSRF, Broken Access Control, Mass Assignment, Open Redirect, Broken Auth)
  - `laravel-edge-and-supply-chain-guard` (SSRF, Leaked Secrets, CVEs, Debug Mode / Assets, Clickjacking, CORS, HTTP Request Smuggling)
- **Specialist Subagent (`agents/laravel-security-auditor.md`)**: Dedicated AppSec auditor for deep multi-file Laravel security reviews, remediation, and Pest 3 security verification.
- **Active `PreToolUse` Guard Hook (`hooks.json` + `scripts/pre-write-guard.mjs`)**: Automatically inspects edits to Laravel `.php`, `.blade.php`, `.env`, and config files before writing, prompting for confirmation if high-confidence security hazards (e.g., hardcoded secrets, `APP_DEBUG=true`, raw SQL interpolation, `unserialize()`, `$guarded = []`, `LIBXML_NOENT`, `Blade::render($...)`, wildcard credentialed CORS) are introduced.

## Running the Bundled Scanner Manually

```bash
node ~/.gemini/config/plugins/laravel-security-guard/skills/laravel-security-guard/scripts/laravel-security-scan.mjs /path/to/laravel-app
```

Add `--json` for machine-readable output or `--fail-on-high` for CI enforcement.
