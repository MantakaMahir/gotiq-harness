---
name: desktop-apps
description: "Load for Electron, Tauri or NW.js desktop apps: renderer bridges, IPC handlers, custom protocols, deep links, navigation and update channels."
---

# Desktop apps

## When to use
- A desktop app uses Electron, Tauri or NW.js, or you can inspect its installer, ASAR archive, resources or update feed.
- Source code or extracted app files are in the workspace, or the update endpoint and deep-link scheme are in scope.
- Only test apps and endpoints in recorded scope. Do not run destructive native actions or install untrusted builds on a shared host.

## Authority map
- Extract or read the app package only if the binary or source is in scope. List `package.json`, main process scripts, preload scripts, renderer bundles and update configuration.
- Map main process, preload, renderer and any native helper. The renderer is untrusted web content; the preload bridge and IPC handlers are the boundary.
- Check `nodeIntegration`, `contextIsolation`, `sandbox`, `webSecurity`, `allowRunningInsecureContent`, `enableRemoteModule` and `webviewTag` settings in `BrowserWindow` and `webPreferences`.
- Check `BrowserWindow` options: `preload`, `loadURL` with user-controlled origin, `will-navigate`, `setWindowOpenHandler` and `will-attach-webview`.
- For Tauri, map the command allowlist in `tauri.conf.json`, scopes in capabilities, asset protocol and custom URI scheme handlers. The same boundary question applies: can web content call a native command with arbitrary arguments?
- There is no dedicated ASAR extractor in the sandbox. Use `read_file`, `search_files` and Python standard-library tools on extracted files or operator-provided files; treat the archive as untrusted data.

## High-value checks
- **IPC handlers.** List `ipcMain.handle` and `ipcMain.on` channels. Check whether the handler validates the sender frame origin and arguments. A bridge that exposes arbitrary shell, file read, URL fetch or native module calls is a direct path. Expected safe result: the handler validates sender and arguments and only performs a narrow typed action. Vulnerable result: a renderer page from an in-scope or attacker origin invokes the channel and reads a canary file or opens a harmless URL.
- **Context bridge.** Check for broad APIs such as `invoke(channel, ...)`, `send`, `openPath`, `readFile`, `exec`, `shell.openExternal` or raw filesystem exposure instead of narrow typed methods. Expected safe result: only specific functions with validated arguments are exposed.
- **Navigation and windows.** A missing navigation allowlist can load an out-of-scope remote page inside the privileged window. Check `window.open` and target-name reuse. Expected safe result: navigation and new windows are limited to allowed origins and external links use a safe handler.
- **Custom protocols and deep links.** `app://`, `custom://` handlers that map paths to local files, read arbitrary files or pass untrusted data into the main process. Expected safe result: scheme inputs are parsed and constrained to app resources; vulnerable result: a crafted link reads a known canary file or triggers a privileged action.
- **Permissions and storage.** Camera, microphone, clipboard, notifications, file system and OAuth callbacks. Check token storage in plain text and whether other origins can reach it. Expected safe result: tokens are stored in the OS keychain or protected storage and origin checks apply.
- **Updates and dependencies.** Unsigned update feed, HTTP update URL, writable install path, native modules and outdated runtime versions. Expected safe result: updates are signed and use HTTPS with a pinned feed; an HTTP or unsigned feed is a lead until a replacement update is proven.
- **Secrets.** Check bundled config, source maps and `resources` for API keys or signing secrets. A public client key is not a finding unless privilege or scope proves abuse. Use `gitleaks` on extracted files and `opengrep` for risky patterns.

## Proof rule
- For web-controlled input, show the exact page, navigation or IPC message that reaches a native action, and the file, command, window or secret reached. Pair it with a control message from an unwrapped or same-origin context that behaves differently.
- Use a harmless file read or canary URL in scope. Do not run destructive native actions.
- A configuration flag such as `nodeIntegration: true` is a lead until an in-scope page reaches a native effect. Name the source, the bridge and the native sink.

## False positive check
- The app is already patched or the distributed build differs from the source tree. Confirm the build or version tested.
- The renderer input is trusted local content that cannot be reached from a web page, deep link or imported document.
- The IPC channel exists but rejects the origin or the argument shape.
- The file read is intentionally user-selected through a native file dialog with no path control.
- The secret is a public client key intended for distribution.

## Retest property
- The renderer is isolated, IPC handlers validate sender and arguments, navigation and external links are restricted, custom protocols resolve only app resources, and updates are signed. The old message, link or page no longer reaches the native action while normal app use works.

## Reporting notes
- Name the product and version, file or IPC channel, required interaction, exact proof and fix. Include screenshots or logs only when masked.
- Do not report missing hardening flags alone without a demonstrated native reach.

## With Kaiken
- Tools: `read_file`, `search_files`, `http_request` (MCP: `kaiken_http_request`) for an in-scope update feed or callback endpoint, `terminal` (MCP: `kaiken_sandbox`) for `gitleaks`, `opengrep` and `rg` on workspace files, `oob_start` (MCP: `kaiken_oob`) for a local callback listener, `load_skill`.
- Ready call: `search_files(query="contextBridge")`; `terminal("opengrep scan --config /opt/kaiken/rules/opengrep-minimal.yml --quiet /workspace")`; `http_request(method="GET", url="{target_url}/latest.json")` for an in-scope update feed.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- Electron security checklist: https://www.electronjs.org/docs/latest/tutorial/security
- Electron context isolation: https://www.electronjs.org/docs/latest/tutorial/context-isolation
- Tauri security documentation: https://tauri.app/security/
- OWASP Desktop App Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Desktop_App_Security_Cheat_Sheet.html
