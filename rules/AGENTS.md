# Laravel Security Guard — Mandatory Defense Rules

Whenever designing, writing, editing, or reviewing Laravel or PHP code while this plugin is enabled, strictly enforce these 19 non-negotiable security guardrails. For full remediation recipes, scanner execution, or Pest 3 verification tests, load the `laravel-security-guard` skill or its domain skills (`laravel-injection-and-input-guard`, `laravel-auth-and-access-guard`, `laravel-edge-and-supply-chain-guard`).

## 1. SQL Injection
- NEVER concatenate or interpolate variables into `DB::raw()`, `whereRaw()`, `selectRaw()`, `orderByRaw()`, `havingRaw()`, `groupByRaw()`, or `DB::select()`. Always use `?` or named PDO parameter bindings.
- Validate any user-controlled `orderBy()` column, direction (`asc`|`desc`), or JSON path against a strict hardcoded allowlist.

## 2. Cross-Site Scripting (XSS)
- Default to escaped Blade output `{{ $var }}`. NEVER render untrusted input with `{!! $var !!}`, `v-html`, or `dangerouslySetInnerHTML` unless sanitized through a strict allowlist HTML sanitizer (e.g., HTML Purifier) and backed by a nonce-based Content Security Policy (CSP).
- Pass PHP data into inline JS using `Js::from($data)` rather than raw string interpolation. Validate URLs rendered in `href`/`src` against `https://`, `http://`, or relative paths (block `javascript:` and `data:` schemes).

## 3. Cross-Site Request Forgery (CSRF)
- Keep `ValidateCsrfToken` active on all stateful web routes and include `@csrf` in every HTML form.
- NEVER add wildcard exclusions (`'*'`, `'api/*'` on cookie-auth routes) to `validateCsrfTokens(except: [...])` in `bootstrap/app.php`. Restrict exceptions strictly to stateless webhook endpoints protected by HMAC signatures (`hash_equals()`).
- Never mutate state on `GET` routes; keep session cookies configured with `same_site => 'lax'` (or `'strict'`).

## 4. Broken Access Control (IDOR & Missing Authorization)
- Enforce authorization on EVERY sensitive endpoint via Form Request `authorize()`, Policies (`$this->authorize()` / `Gate::authorize()`), or `can:` route middleware.
- Apply `->scopeBindings()` on all nested route parameters (e.g., `/teams/{team}/invoices/{invoice}`) to eliminate cross-tenant IDOR.
- Use ULIDs/UUIDs instead of enumerable auto-increment IDs for public-facing resources; mark immutable Livewire public properties with `#[Locked]` and re-authorize inside every Livewire action.

## 5. Server-Side Request Forgery (SSRF)
- Before fetching any user-supplied URL (`Http::`, Guzzle, cURL, `file_get_contents`), enforce an `https`/`http` scheme allowlist, resolve ALL DNS A/AAAA records, and reject loopback, private, link-local, multicast, IPv6-mapped IPv4 (`::ffff:127.0.0.1`), and cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`).
- Disable automatic HTTP redirects (or re-validate every redirect hop) and pin the validated IP (`CURLOPT_RESOLVE`) to block DNS rebinding.

## 6. Path Traversal
- NEVER pass raw user input into `Storage::download()`, `response()->file()`, `file_get_contents()`, `include`/`require`, or filesystem deletes.
- Resolve uploaded/requested paths using `basename()` or server-generated random IDs (`Str::random(40)`), verify `realpath()` starts with the canonical base directory, inspect binary magic bytes via `finfo`, store uploads on private disks outside `public/`, and validate archive entry paths against Zip Slip (`../`).

## 7. Command Injection
- Avoid `exec()`, `shell_exec()`, `system()`, `passthru()`, `popen()`, `proc_open()`, and backticks.
- When invoking OS processes via `Illuminate\Support\Facades\Process`, ALWAYS pass arguments as an array (`Process::run(['convert', '--', $safeInput])`) — NEVER interpolate variables into a command string — and guard against option/argument injection using `--` and strict regex validation.

## 8. Mass Assignment
- NEVER set `protected $guarded = []` or call `Model::unguard()` in application code. Explicitly declare allowed attributes via `#[Fillable([...])]` or `$fillable` (never include `is_admin`, `role`, `balance`, `tenant_id`, or `email_verified_at`).
- NEVER pass `$request->all()` or `$request->input()` directly into `create()`, `update()`, or `fill()`. Always pass `$request->validated()` or typed DTO properties from a Form Request.
- Enable `Model::preventSilentlyDiscardingAttributes(! app()->isProduction())` in `AppServiceProvider::boot()`.

## 9. Open Redirect
- NEVER pass unvalidated user input directly to `redirect($url)`, `redirect()->to($url)`, or `redirect()->away($url)`.
- Restrict dynamic redirects to safe relative paths (must start with single `/` and NOT `//` or `/\`) or validate the parsed scheme + host against a strict hardcoded allowlist.

## 10. Leaked Secrets
- NEVER hardcode `APP_KEY`, database passwords, API keys, JWT secrets, webhook secrets, or private keys in PHP, Blade, JS, or config files; never commit `.env`.
- Read secrets exclusively via `config()` (backed by `env()` inside `config/*.php` only). Never expose secrets via `VITE_*` variables, Inertia shared props, error messages, or logs (scrub sensitive keys in Monolog).

## 11. Using Components with Known Vulnerabilities
- Run `composer audit --abandoned=fail` and `npm audit` (plus OSV-Scanner/Semgrep in CI) before shipping.
- Commit `composer.lock` and `package-lock.json`, keep Laravel and PHP on supported security branches, and replace abandoned packages promptly.

## 12. Improper Assets Management (Debug Mode On)
- Enforce `APP_DEBUG=false` and `APP_ENV=production` in production configs; never default `config/app.php` `debug` to `true`.
- Gate diagnostic/admin tools (Telescope, Horizon, Pulse, Nova, Log Viewer) behind strict authorization gates; disable Debugbar/Clockwork in production; never leave `phpinfo()`, test/debug routes, `.git/`, `.env`, `storage/logs`, or SQL dumps web-accessible.

## 13. Broken Authentication
- Hash passwords exclusively with `Hash::make()` (Bcrypt/Argon2id); ban `md5()`/`sha1()`. Enforce `Password::defaults()` strong password policies.
- Rate-limit login, registration, password reset, MFA/OTP, and token endpoints with `RateLimiter` / `throttle`.
- Regenerate session IDs on login/privilege change (`$request->session()->regenerate()`), invalidate + regenerate CSRF token on logout, enforce `secure`, `http_only`, and `same_site` session cookies, scope Sanctum tokens with least-privilege abilities and expiration, and verify tokens/HMACs with `hash_equals()`.

## 14. Insecure Deserialization
- NEVER call `unserialize()` on untrusted input (cookies, headers, request fields, cache keys, uploaded files). Always prefer `json_decode($data, true, 512, JSON_THROW_ON_ERROR)`. If legacy `unserialize()` is unavoidable, strictly enforce `['allowed_classes' => false]`.
- Reject `phar://` and unknown stream wrappers on any file path before filesystem calls to prevent PHAR gadget-chain RCE. Protect and rotate `APP_KEY`.

## 15. XML External Entity (XXE) Injection
- NEVER pass `LIBXML_NOENT` or `LIBXML_DTDLOAD` to `DOMDocument`, `SimpleXMLElement`, `simplexml_load_string()`, or `XMLReader`.
- Explicitly disable external entity resolution (and reject `<!DOCTYPE` / `<!ENTITY` declarations when DTDs are unneeded) when parsing XML, SOAP, SAML, RSS, SVG, or Office documents.

## 16. Server-Side Template Injection (SSTI)
- NEVER pass user-supplied strings to `Blade::render()`, `Blade::compileString()`, `eval()`, or server-side template compilers (Twig/Mustache/Smarty), and never write user content into `.blade.php` files.
- Use pre-authored static templates with escaped data variables or a strict non-executable placeholder map (`strtr()` over allowlisted `{{token}}` keys).

## 17. Clickjacking
- Attach a global `SecurityHeaders` middleware in `bootstrap/app.php` sending `X-Frame-Options: DENY` (or `SAMEORIGIN`) AND `Content-Security-Policy: frame-ancestors 'none'` (or explicit trusted origins), alongside `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Strict-Transport-Security`.

## 18. CORS Misconfiguration
- NEVER combine `'allowed_origins' => ['*']` with `'supports_credentials' => true` in `config/cors.php`, and NEVER reflect arbitrary request `Origin` headers or trust `Origin: null`.
- Use an explicit list of exact trusted origins (anchored regexes `^https://...$` if subdomains are required) and restrict `allowed_methods` and `allowed_headers` to what the API actually uses.

## 19. HTTP Request Smuggling
- Configure `TrustProxies` with explicit proxy IPs/CIDRs (avoid blind `*` outside controlled load balancers) and configure `TrustHosts` in `bootstrap/app.php` to stop `Host` / `X-Forwarded-Host` poisoning.
- Enforce strict HTTP/1.1 + HTTP/2 framing parity at edge proxies (Nginx/Apache/CDN -> PHP-FPM/Octane/FrankenPHP): reject ambiguous/duplicate `Content-Length` + `Transfer-Encoding` headers, disable unsafe HTTP/2->HTTP/1.1 downgrades, enable `ignore_invalid_headers on`, and ensure zero request-state leakage in Octane/FrankenPHP workers.
