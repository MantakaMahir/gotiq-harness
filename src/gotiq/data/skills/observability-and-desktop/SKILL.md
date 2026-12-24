---
name: observability-and-desktop
description: "Load for Grafana, Prometheus, Alertmanager or Electron apps: exposed dashboards, data-source proxy, deep links and renderer bridges."
---

# Observability stacks and desktop apps

## When to use
- The target exposes Grafana, Prometheus, Alertmanager, Kibana, Jaeger or another monitoring and admin dashboard.
- A desktop app uses Electron, Tauri or NW.js, or you can inspect its installer, ASAR archive or update feed.
- Only test instances in recorded scope. Do not change dashboards, data sources, alerts or desktop settings unless the engagement explicitly allows it.

## Grafana and Prometheus

### Map the deployment
- Identify Grafana version, org, anonymous mode, login providers, public dashboards and snapshot features.
- Identify Prometheus, Alertmanager, exporters, node_exporter and metrics endpoints. Prometheus and Alertmanager often have no authentication by default; exposure is the finding when they show useful targets or credentials.
- Check headers, base URL, reverse proxy paths, default admin credentials only if provided by the engagement, and plugin or data-source listings.

### High-value checks
- Known CVEs by version: path traversal and file read in older Grafana, SQL expression or DuckDB issues, snapshot authorization bypass, open redirect plus stored XSS chains. Verify the exact version and a safe proof before filing.
- Data-source proxy: Grafana can proxy requests to configured data sources. If a low-privilege or anonymous user can create or edit a data source, or use the proxy endpoint for an existing one, it may become SSRF to internal hosts and cloud metadata.
- Snapshot and sharing endpoints: check unauthenticated snapshot access, stored XSS in snapshot HTML, and whether a snapshot exposes secrets or internal URLs.
- Plugins and MCP boundaries: plugins run with server authority. Check plugin update paths, signatures, MCP or alert integrations that trust user-controlled URLs.
- Dashboards and variables: template variables can trigger queries to data sources. Check whether a viewer can change a query target or read another org's data.
- Prometheus: `/api/v1/targets`, `/api/v1/status/config`, `/api/v1/rules`, `/api/v1/alerts` and `/graph` can leak internal inventory, scrape credentials, labels and service topology.
- Alertmanager: silences, receivers and webhook configs may leak credentials or allow alert suppression if unauthenticated.

### Prove it
- Show the exact version and endpoint, what data or internal reach was obtained, and a control request without the low-privilege token.
- For SSRF through a data source, use an in-scope loopback or canary URL; do not scan internal networks.
- Redact credentials, tokens, labels that contain personal data and any secret in scrape configs.

## Electron and desktop apps

### Authority map
- Extract the app package (ASAR, installer, resources) only if the binary or source is in scope. List `package.json`, main process scripts, preload scripts, renderer bundles and update configuration.
- Map main process, preload, renderer and any native helper. The renderer is untrusted web content; the preload bridge and IPC handlers are the boundary.
- Check `nodeIntegration`, `contextIsolation`, `sandbox`, `webSecurity`, `allowRunningInsecureContent`, `enableRemoteModule` and `webviewTag`.
- Check `BrowserWindow` options: `webPreferences`, `preload`, `loadURL` with user-controlled origin, `will-navigate`, `setWindowOpenHandler`, `will-attach-webview`.

### High-value checks
- IPC handlers: list `ipcMain.handle` and `ipcMain.on` channels. Check whether the handler validates sender frame origin and arguments. A bridge that exposes arbitrary shell, file read, URL fetch or native module calls is a direct path.
- Context bridge: check for broad APIs such as `invoke(channel, ...)`, `send`, `openPath`, `readFile`, `exec`, `shell.openExternal` or raw `fs` exposure instead of narrow typed methods.
- Navigation and windows: missing navigation allowlist can load an out-of-scope remote page inside the privileged window. Check `window.open` and target-name reuse.
- Custom protocols and deep links: `app://`, `custom://` handlers that map paths to local files, read arbitrary files or pass untrusted data into the main process.
- Permissions and storage: camera, microphone, clipboard, notifications, file system and OAuth callbacks. Check token storage in plain text and whether other origins can reach it.
- Updates and dependencies: unsigned update feed, HTTP update URL, writable install path, native modules, known Electron or Chromium CVEs.
- Secrets: check bundled config, source maps and `resources` for API keys or signing secrets. A public client key is not a finding unless privilege or scope proves abuse.

### Prove it
- For web-controlled input, show the exact page, navigation or IPC message that reaches a native action, and the file, command, window or secret reached.
- Pair with a control message from an unwrapped or same-origin context that behaves differently.
- Do not run destructive native actions. Use a harmless file read or canary in scope.

## Retest property
- Dashboards require authentication and least privilege, data-source creation and proxy access are restricted, exposed metrics and Alertmanager endpoints are protected, and old CVEs are patched. Electron apps isolate the renderer, validate IPC sender and arguments, restrict navigation and expose only narrow typed bridge methods. The old request or message fails while normal use works.

## Reporting notes
- Name the product and version, endpoint or IPC channel, required privilege, exact proof and fix.
- Do not report exposed internal hostnames, versions or missing headers alone without a demonstrated data or action reach.
