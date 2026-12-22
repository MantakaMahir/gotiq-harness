---
name: xxe
description: "Load when an endpoint or uploaded document is parsed as XML and may resolve external entities."
---

# XML external entity injection

## When to use
- XML request bodies, SOAP services and SAML endpoints.
- File uploads parsed as XML: SVG, DOCX, XLSX, PPTX, RSS, config imports.
- Any parser that accepts DTDs or external entities.
- Only test targets listed in recorded scope.

## Understand the surface
- Locate XML parsers and their library defaults: Java, .NET, PHP, Python, Node.
- Check whether the endpoint accepts XML content types and whether it also accepts JSON.
- For file formats, identify which parts are XML and parsed server-side.
- Read error output for parser names and version hints.

## High-value probes
- Baseline a valid XML document and note the normal response.
- Send a simple entity inside an element and inside an attribute.
- External entity with a harmless local file: `<!ENTITY xxe SYSTEM "file:///etc/hostname">` then use `&xxe;` in the body. On Windows try `file:///c:/windows/win.ini`.
- Parameter entity pointing to a DTD on a host you control to confirm blind XXE.
- Tiny expansion probe to check DTD processing, with low entity counts. Stop at the first sign of expansion.
- XInclude probe: `<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="file:///etc/hostname"/>`.
- For SVG, put the DTD at the top of the uploaded file, then fetch the processed image or report.
- Do not read credential files or source code. A harmless hostname proof is enough.

## Prove it
- Show the parser resolving the entity: the response contains the harmless file content, or your listener receives a request from the target.
- For blind XXE, show the callback log with the target's IP and timestamp.
- Parser errors that mention DTDs are a lead. They confirm the DTD was seen. Prefer a resolution proof.
- If only internal entity expansion works, label it as entity expansion with lower impact.

## Retest property
- DTD processing and external entity resolution are disabled. The old file-content proof and the OOB callback no longer occur while valid XML still parses.

## Reporting notes
- Capture the XML body, response snippet and callback log. Redact hostnames and paths if sensitive.
- Avoid claiming file read or RCE from one error message or from internal entity expansion alone.
