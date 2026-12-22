---
name: file-upload-path-traversal
description: "Load when testing upload, download, preview, import or archive endpoints that handle file names and paths."
---

# File upload and path traversal

## When to use
- Avatar, attachment, import and document upload endpoints.
- Download, preview, export and static routes that take a file name or path.
- Archives, image processors, PDF and document converters.
- Only test targets listed in recorded scope.

## Understand the surface
- Note storage location, naming scheme and whether files are served from the web root.
- Check validation: extension, MIME type, magic bytes, size, content scanning.
- Note components that process the file after upload: image libraries, antivirus, converters.
- Find path parameters in download and preview routes, and how they join base directories.

## High-value probes
- Upload a harmless text file with a normal name as a baseline.
- Try a double extension (`gotiq.txt.php`), mixed case, trailing dot or space, and a null byte if the stack allows it.
- Upload a benign HTML or SVG file with a marker script and check if it is served inline as executable content.
- Read Content-Type and Content-Disposition on the served file. Inline HTML or SVG is a stored XSS path.
- Traversal on download routes: try `../`, `..%2f`, `..%5c`, double encoding and absolute paths to read a harmless file outside the folder.
- Set `filename="../../gotiq.txt"` in the upload. Check where the stored file lands.
- Archive extraction: a small zip with one `../` entry that writes a harmless file. Run only as an approved write test in disposable space.
- Do not upload web shells or run code unless the program allows it and you have approval.

## Prove it
- Show the server stored or served the file in a way it should not: inline HTML or JS, a file outside the intended directory, or content from outside the download root.
- For traversal, reading a known harmless file outside the base folder is stronger than a 200. Compare with a missing file to rule out soft-404 pages.
- A `.php` upload served as plain text is not RCE. Check what the response does.

## Retest property
- Uploads are restricted by content and served with safe headers, and path inputs cannot resolve outside the intended directory. The old placement, script or traversal read fails while legitimate uploads still work.

## Reporting notes
- Capture upload request, stored URL, response headers and the traversal pair. Redact real file contents.
- Avoid claiming RCE from extension acceptance alone. State the strongest observed effect.
