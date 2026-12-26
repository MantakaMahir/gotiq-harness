---
name: file-upload-path-traversal
description: "Load when testing upload, download, preview, import or archive endpoints that handle file names and paths."
---

# File upload and path traversal

## When to use
- Avatar, attachment, import, invoice and document upload endpoints.
- Download, preview, export, static and proxy routes that take a file name, path, key or template name.
- Archives, image processors, PDF and document converters.
- Only test targets listed in recorded scope. Use harmless canary files and a disposable test folder. Do not read real credential files or upload web shells.

## What Kaiken tools can and cannot send
- `http_request` supports `body_base64` for exact binary or multipart upload bodies with your own `Content-Type` header, so a small canary file can be sent through the logged HTTP path. Uploading a body is a write and needs the `http-write` approval.
- `http_request` allows dot segments and encoded delimiters only when the whole origin is in scope, no path deny rule applies, and an approved hypothesis whose target fits the URL or an active-tests grant exists. A path-scoped target or any path deny rule refuses traversal test forms.
- For probes `http_request` refuses, or for raw `curl --path-as-is` and `python3` socket scripts, use `python_exec` or `terminal` in the sandbox. Sandbox network is off until the operator records the `shell-network` approval; only recorded host and port pairs are reachable, and each relayed connection counts toward the budget.
- An archive that `http_request` cannot build can be assembled with standard-library `python3` `zipfile` in the sandbox. There is no `zip` command line tool in the image. Archive extraction that writes files is an approved write test only.

## Understand the surface
- Note the storage location, naming scheme, upload limit and whether files are served from the web root, a CDN or a download handler.
- Record validation and the order it runs in: extension allowlist or denylist, MIME type, magic bytes, image dimensions, antivirus and content disarm. A check after storage is weaker than a check before storage.
- Note every component that opens the file: image library, PDF or office converter, archive extractor, thumbnailer, OCR and malware scanner. A file that is merely stored is one finding; a parser that reads it is another.
- Find path parameters in download, preview, export, attachment and template routes. Trace how the server joins a base directory with the input and whether it checks the resolved path.

## High-value probes
1. **Baseline upload.** Upload a harmless text file such as `kaiken-baseline.txt` with known content `KAIKEN-BASELINE-1`. Expected result: a stored identifier or URL, or a clear refusal. Fetch the file back and confirm the exact bytes and response headers. Keep the request id as the control.
2. **Stored serving headers.** Upload a benign HTML or SVG canary that contains a harmless marker script, for example `<svg xmlns="http://www.w3.org/2000/svg" onload="document.title='kaiken-svg'"></svg>`, and request it from the served URL. Expected result: the server serves it as an attachment or `text/plain`, or refuses it. If it is served inline as `text/html` or `image/svg+xml` and a browser executes the marker, that is stored XSS with a documented execution proof. Check `Content-Type`, `Content-Disposition`, `X-Content-Type-Options` and `Content-Security-Policy`.
3. **Extension and name tricks.** In a test account, try a double extension (`kaiken.txt.php`), mixed case (`kaiken.pHp`), trailing dot or space (`kaiken.php.`), semicolon suffix and a NUL byte only where the stack accepts it. Expected safe result: rejection, neutral rename or storage that is not executed. Extension acceptance alone is not RCE. Proof needs the server to execute or interpret the file, for example returning the output of the harmless marker in the file when fetched.
4. **Path traversal on read.** With the approved path hypothesis, request a traversal that resolves outside the download root and points at a harmless canary file you know exists on the test host, for example `/etc/hostname` on a lab container or a file you planted through an approved path. Use one form per request:
```text
../kaiken-outside.txt
..%2fkaiken-outside.txt
..%5ckaiken-outside.txt
%2e%2e%2fkaiken-outside.txt
%252e%252e%252fkaiken-outside.txt
....//kaiken-outside.txt
/var/www/html/kaiken-outside.txt
```
   Expected safe result: 400, 403, 404 or a normalized path inside the intended folder. Vulnerable result: the response contains your canary content. Compare with a missing file to rule out a soft-404 page.
5. **Traversal in the upload filename.** Send a multipart part with `filename="../../kaiken-upload.txt"` and content `KAIKEN-UPLOAD-1`. Expected safe result: the server ignores the path part or rejects the name. If it stores outside the intended folder, prove it with a separate read you are authorized to make, not by guessing paths.
6. **Archive extraction.** Build a small zip in the sandbox with standard-library `zipfile` containing `../kaiken-zip.txt` and `ok.txt`. Submit it only when archive import is part of the scope and the write test is approved. Expected safe result: the entry is skipped or rejected. Vulnerable result: a harmless marker file appears outside the extraction folder.
```python
import base64, io, zipfile

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as archive:
    archive.writestr("ok.txt", "KAIKEN-OK")
    archive.writestr("../kaiken-zip.txt", "KAIKEN-ZIP-SLIP")
print(base64.b64encode(buf.getvalue()).decode())
```
7. **Path controls outside the app.** Try a path that resolves inside an allowed folder as a legitimate control, such as a known public file. A server that returns the same generic page for allowed and denied paths is not proven vulnerable.

- When using the sandbox for raw probes, `curl --path-as-is` keeps dot segments instead of collapsing them:
```bash
curl --path-as-is -sS -o /tmp/kaiken-out.txt -w "%{http_code} %{size_download}\n" "{target_url}/download?file=../../kaiken-outside.txt"
```
- Expected result: a status and size. A 200 with your canary content is proof only when the endpoint is in scope, the request was approved, and the control with a missing file differs.

## Proof rule
- Upload proof: show the stored file served with a response that causes the browser to execute your marker, or show a server-side parser acting on file contents in a way it should not, such as reading an external entity or executing a harmless command marker.
- Traversal proof: show the response contains the known canary content from outside the intended root, or that a file was stored or written outside the intended folder and you confirmed it with a separate read. A 200 status, a different length or a server error alone is not proof.
- Archive proof: show a harmless marker file created outside the extraction directory, confirmed by an allowed read, with the archive request id and a clean archive control.
- A `.php` upload served as plain text or a 404 is not RCE. Extension acceptance alone is not proof.
- Pair every proof request with a control: a normal upload or in-root file that succeeds, and a missing file or random path that fails.

## False positive check
- A 200 with the same HTML shell or size for every path is a SPA catch-all or soft 404.
- The server reflects the requested path in an error or redirect without reading the file.
- The upload was rejected, even if the response is a 200 HTML error page.
- The HTML or SVG was served with `Content-Disposition: attachment` or `text/plain`, so it does not execute.
- The path is normalized back into the intended directory by the server.
- A file you found was already public or planted by your own test.
- The marker came from the filename echoed in a listing, not from execution or file contents.

## Retest property
- Uploads are validated by content and served with safe headers and non-executable storage, and path inputs cannot resolve outside the intended directory after decoding, normalization or filename handling. The old execution, placement or traversal read fails while legitimate uploads and downloads still work.

## Reporting notes
- Capture the upload request, stored URL, response headers, traversal request and control pair, and what you confirmed outside the root. Redact real file contents and personal data.
- State the strongest observed effect: stored HTML execution, path read, file write, archive escape or only extension acceptance. Do not claim RCE from extension acceptance alone.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) with `body_base64` for canary uploads and approved path forms, `http_body` (MCP: `kaiken_http_body`) to read a stored response, `python_exec` and `terminal` (MCP: `kaiken_sandbox`) for raw `curl --path-as-is` or socket probes, `browser` (MCP: `kaiken_browser`) to confirm inline HTML or SVG execution, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/download?file=kaiken-baseline.txt")` for the baseline; after approval `http_request(method="POST", url="{target_url}/upload", headers={"Content-Type": "multipart/form-data; boundary=..."}, body_base64="...")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; raw sandbox network probes also need the `shell-network` approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- OWASP Path Traversal: https://owasp.org/www-community/attacks/Path_Traversal
- CWE-22, Path Traversal: https://cwe.mitre.org/data/definitions/22.html
- CWE-434, Unrestricted Upload of File with Dangerous Type: https://cwe.mitre.org/data/definitions/434.html
