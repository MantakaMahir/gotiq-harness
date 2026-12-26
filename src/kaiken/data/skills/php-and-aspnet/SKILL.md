---
name: php-and-aspnet
description: "Load when the target runs PHP (including Laravel or WordPress) or ASP.NET / ASP.NET Core: source exposure, debug pages, unsafe binding, ViewState, Event Validation and misconfiguration."
---

# PHP and ASP.NET

## When to use
- Expected result baseline: compare every malformed request with a normal request on the same route and test account. The safe result is a generic error, a rejection or inert data; the vulnerable result is source code, a secret, a debug dump or a changed authorization decision.
- The stack fingerprint is PHP, Laravel, WordPress, ASP.NET Web Forms, ASP.NET MVC or ASP.NET Core.
- You see `.php` routes, `PHPSESSID`, `X-Powered-By: PHP`, `ASP.NET_SessionId`, `__VIEWSTATE`, `__EVENTVALIDATION` or ASP.NET error pages.
- Only test endpoints in recorded scope. File reads should use harmless canary files or source you are authorized to read. Do not upload web shells, modify server state or attempt destructive deserialization.

## PHP

### Fingerprint and source exposure
1. Fetch the root, `/index.php`, `/phpinfo.php`, `/.env`, `/composer.json`, `/composer.lock`, backup and editor-swap suffixes and `/.git/config` only with `http_request` read-only GETs in scope.
- Try suffixes that expose source instead of executing it:
```text
/index.php~
/index.php.bak
/index.php.swp
/.index.php.swp
/config.php.old
```
- Expected safe result: 404 or a generic page, never PHP source code. Vulnerable result: the response contains PHP source, credentials, database names or application secrets. Mask secret values and stop after proving presence.
2. Check debug and framework pages: Laravel Ignition or debug error pages, WordPress debug output, raw PHP warnings and stack traces. Expected safe result: `display_errors` is off and production uses generic errors. Vulnerable result: stack trace, environment variables or SQL and file paths appear. Treat debug mode as information disclosure; pair with a real secret or access path before raising severity.

### File inclusion and wrappers
- On parameters such as `page`, `file`, `template`, `lang` or `view`, try a harmless wrapper read of an in-scope PHP source file:
```text
php://filter/convert.base64-encode/resource=index.php
php://filter/convert.base64-encode/resource=../config.php
```
- Expected safe result: the parameter is mapped to an allowlist or rejected, with no file contents. Vulnerable result: the response contains base64 text that decodes to PHP source or config. Decode locally with `python_exec`, redact secrets and keep the raw request id. `data://` and `php://input` inclusion usually needs approval and a controlled payload; prove a harmless marker first.
- Path traversal through download routes is covered in the `file-upload-path-traversal` pack.

### Type juggling and authentication quirks
- Test loose comparison and array parameters on login or token checks with your own test account:
```text
username=admin&password[]=x
{"username":"admin","password":["x"]}
{"token":"0e000000000000000000000000000000"}
```
- Expected safe result: modern PHP rejects array parameters with a type error or explicit validation, and strict comparisons reject magic-hash strings. Vulnerable result: authentication succeeds because an array makes `strcmp` or a loose comparison behave unexpectedly, or a loose hash comparison accepts a `0e...` value. A 500 error is a lead only unless it bypasses a check or leaks internals.
- Check password reset tokens, invite tokens and remember-me cookies for weak generation, no expiry or unserialization. Unsafe deserialization belongs to the `ssti-and-deserialization` pack.

### Framework and CMS checks
- Laravel: check `APP_DEBUG`, `APP_KEY`, exposed `.env`, Ignition debug pages, signed URL misuse, route model binding and mass assignment through `$fillable` gaps.
- WordPress: check the REST API (`/wp-json/wp/v2/users`), `xmlrpc.php`, plugin and theme file listings, `wp-config.php` backups, default admin login only on your own test account, and outdated plugin versions as leads. Do not run password sprays against production users.
- PHP configuration: `expose_php` leaks version, upload limits and execution order; uploaded `.php` files must not be executable from upload directories. Extension acceptance alone is not RCE; see the upload pack.

## ASP.NET

### Fingerprint and debug exposure
1. Look for `ASP.NET_SessionId`, `__VIEWSTATE`, `__VIEWSTATEGENERATOR`, `__EVENTVALIDATION`, `X-AspNet-Version`, `Server: Microsoft-IIS`, `.aspx`, `.asmx`, `.svc` and `/swagger`.
2. Fetch likely diagnostics endpoints read-only when in scope: `/trace.axd`, `/elmah.axd`, `/elmah`, `/swagger`, `/swagger/index.html`, `/health`, `/appsettings.json`, `/web.config`. Expected safe result: 404, 403 or a login page. Vulnerable result: request details, cookies, stack traces, connection strings or configuration are exposed. Mask secrets.
3. Check custom errors: request a malformed parameter and look for Yellow Screen of Death details, stack traces, assembly versions and file paths. Expected safe result: generic error page. Vulnerable result: detailed error with internal path or source. Debug output is a lead until it exposes secrets or an access path.

### ViewState and Event Validation (ASP.NET Web Forms)
- Fetch a page that contains `__VIEWSTATE`. A base64 decode helper using Python standard library:
```python
import base64

value = "..."
raw = base64.b64decode(value)
print(len(raw), raw[:24])
```
- Expected safe result: normal pages have a valid MAC protected by a server or machine key; tampering with `__VIEWSTATE` or removing it produces a MAC validation error, and the app rejects modified `__EVENTVALIDATION`. Vulnerable result: the server accepts a modified ViewState and performs an action or reveals data. `__VIEWSTATE` without a valid MAC is a lead, and exploitation often requires the machine key or a known lab configuration; do not attempt deserialization gadget chains without explicit lab approval.
- Check whether `__EVENTVALIDATION` and anti-forgery tokens are enforced for state-changing controls. A missing or disabled Event Validation check can allow posting a control event the page did not render. Test only on your test account.
- Check `machineKey` exposure in `web.config` backups or error pages: a leaked validation key is high impact because it allows ViewState forgery. Confirm only with a lab-style signed ViewState and a recorded action.

### ASP.NET Core and MVC
- Check overposting and model binding: send extra fields the UI does not render (`IsAdmin`, `Role`, `OwnerId`, `TenantId`, `Price`) on an update to your own test object, then read it back. Expected safe result: DTO or `[BindNever]`/allowlist ignores extra fields. Vulnerable result: the value persists and changes role, ownership or price; this is mass assignment.
- Check development environment leakage: developer exception pages, `/swagger` exposure and `appsettings.Development.json`. Expected safe result: production returns generic errors and docs require auth where needed.
- Check antiforgery: remove the token or change the content type on a cookie-authenticated action; see the `csrf` pack for the full cross-origin proof.
- Check static file and path handling, file upload, Razor or template injection (see `ssti-and-deserialization`) and known outdated component versions as leads only.

## Proof rule
- Show the exact request, response excerpt with secrets masked, and the control that should differ. PHP source disclosure needs actual source or a secret value from the response; wrapper inclusion needs decoded source or canary file content; type juggling needs a login or decision that succeeds only with the malformed type; ASP.NET diagnostics need exposed internals that matter; ViewState findings need an accepted modified state or an action, not only a decoded blob; overposting needs a before value, the write and an after read.
- Keep evidence redacted and do not paste full dumps, environment files or machine keys.

## False positive check
- The backup suffix returns the executed page output, not source code.
- The debug page appears only on your own test fixture or a 404 shell.
- A 500 error is generic and leaks no path, SQL or secret.
- Array parameters produce a clean validation error with no auth change.
- ViewState is already MAC-protected and the tampered request is rejected with a MAC error.
- Overposted fields are echoed in a verbose DTO but not persisted or used for authorization.
- The `.env` or backup file is a decoy with placeholder values.

## Limitations
- The sandbox has no PHP runtime, .NET runtime or ViewState/MachineKey forging tool. Use Python standard library to decode base64 and inspect structure, and have the operator provide a lab app or signing fixtures to generate valid test ViewState.
- File inclusion and upload probes use the same sandbox limits as `file-upload-path-traversal`: `http_request` for approved requests, sandbox sockets or curl after `shell-network` approval for raw bytes.
- Kaiken scope accepts `http(s)` URLs only. Do not attempt database or management ports outside the recorded HTTP surface.

## Retest property
- Source, backup and config files are not served, debug mode is off, wrappers and traversal are blocked by allowlists, array and magic-hash login inputs are rejected, ViewState MAC and Event Validation are enforced, overposting fields are ignored and diagnostics endpoints require auth. The old request fails while login and normal app use still work.

## Reporting notes
- Name the framework and version, route, parameter, exact payload, request ids, control result, data or access reached and the smallest fix. Mask secrets, keys and personal data.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `http_body` (MCP: `kaiken_http_body`), `read_file`, `search_files`, `terminal` (MCP: `kaiken_sandbox`) for `opengrep` and `rg` over PHP or ASP.NET source, `python_exec` (MCP: `kaiken_sandbox`) for base64 decoding, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/index.php~")`; for an approved login or update body `http_request(method="POST", url="{target_url}/login.php", headers={"Content-Type": "application/x-www-form-urlencoded"}, body="username=test-user&password[]=x", hypothesis_id="H-1")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including login POSTs, ViewState posts and overposting updates) needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- PHP manual, Security: https://www.php.net/manual/en/security.php
- OWASP PHP Configuration Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html
- Microsoft ASP.NET Core security: https://learn.microsoft.com/en-us/aspnet/core/security/
- Microsoft ASP.NET Web Forms: https://learn.microsoft.com/en-us/aspnet/web-forms/
- OWASP WSTG, Testing for HTTP Verb Tampering and related input validation: https://owasp.org/www-project-web-security-testing-guide/
