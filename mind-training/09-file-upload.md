# 📁 File Upload Vulnerabilities

File upload is the most underestimated attack surface. Every upload is a question: "What does the server DO with this file after accepting it?"
SVG alone gives you XSS + XXE + SSRF in one file. Pays $500–$5K standalone, but chains to Critical regularly.

## Triggers — What to Look For

- **Any file upload field**: Profile pictures, attachments, document imports, CSV uploads, media libraries, lecture materials, plugin uploads
- **SVG accepted**: SVGs are XML documents — they can contain inline JavaScript, external entity declarations, and SSRF-triggering hrefs
- **Server renders or previews uploads**: Thumbnail generation, PDF preview, image resizing — all parse the file, triggering embedded payloads
- **Content-Type trusted from client**: Server uses the client-sent MIME type instead of validating file magic bytes
- **Uploaded files served from same origin**: Files accessible at `app.com/uploads/file.ext` execute in the application's security context
- **No file extension allowlist**: Server uses a blocklist (blocking `.php`, `.jsp`) instead of an allowlist (only allowing `.png`, `.jpg`)

## Mind Training — Patterns from Real Bugs

1. **"SVG is not an image — it's an XML document that can execute JavaScript"**
   → Every SVG upload is three vulns in one file: embed `<script>` for XSS, add `<!ENTITY>` declarations for XXE, include `<image href="http://internal">` for SSRF. If an app accepts SVG, test all three immediately.

2. **"Double extension exploits server parsing order — .php.jpg vs .jpg.php"**
   → Apache with `AddHandler` processes `.php.jpg` as PHP because it finds a known handler in the extension chain. Nginx with misconfigured `fastcgi_pass` processes `/uploads/avatar.jpg/x.php` via path traversal. The extension order matters per server.

3. **"Upload .htaccess itself to turn any directory into a code execution zone"**
   → If the upload directory is Apache-served and you can control filenames, upload a `.htaccess` file containing `AddType application/x-httpd-php .jpg`. Now every `.jpg` in that directory executes as PHP. The filename IS the vulnerability.

4. **"Magic bytes beat Content-Type validation — GIF89a header makes anything pass as GIF"**
   → Prepend `GIF89a` (6 bytes) to a PHP/JSP file. Server-side checks using `file` command or `getimagesize()` see a valid GIF header. But the web server still processes it by extension. Magic byte validation without extension enforcement = bypass.

5. **"JS file upload as lecture materials = same-origin XSS on every student's browser"**
   → pretalx (2026), CVE-2026-41241: Conference management platform allowed speakers to upload JavaScript files as lecture materials. Files were served from the main domain without `Content-Disposition: attachment`. Any attendee clicking the link executed arbitrary JS in the application context — stored XSS on the entire user base.

6. **"Image processors are code execution engines — ImageMagick, Pillow, libvips all have CVE histories"**
   → ImageTragick (CVE-2016-3714) allowed RCE via crafted image files processed by ImageMagick. Modern equivalents exist in Pillow (Python), Sharp (Node.js), and libvips. If the server resizes, converts, or thumbnails your upload, the image processor IS the attack surface.

7. **"Polyglot files pass validation AND execute — a file can be BOTH a valid image and valid code"**
   → A JPEG file with PHP code injected after the image data passes `getimagesize()` validation and executes as PHP when accessed directly. The file is simultaneously a valid image and valid PHP script.

8. **"ZIP/archive upload = path traversal via filename entries (Zip Slip)"**
   → Snyk (2018) disclosed Zip Slip across dozens of libraries: archive entries with names like `../../../etc/cron.d/shell` extract outside the intended directory. Any feature accepting ZIP uploads (bulk import, theme upload, plugin install) is a candidate.

9. **"Content-Disposition missing = browser renders instead of downloads"**
   → If uploaded files are served without `Content-Disposition: attachment` header, the browser renders them inline. HTML files execute JavaScript, SVG files run embedded scripts, and even PDF files can trigger PDF.js vulnerabilities. The missing header turns file storage into XSS.

10. **"Race condition upload — upload then access before validation deletes it"**
    → Some apps upload first, validate second, delete if invalid. If you can access the uploaded file URL in the milliseconds between upload and deletion, the malicious file executes. Use parallel requests: one uploading, hundreds requesting the file path.

11. **"CSV injection is a file upload bug — formulas in CSV execute in Excel"**
    → Export features that generate CSV often include user-controlled data. If user input like `=CMD("calc")` ends up in a CSV cell, it executes when opened in Excel/LibreOffice. Upload CSV with formula payloads to test import features too.

12. **"EXIF metadata in images survives resizing — XSS payload in EXIF Comment field"**
    → Some apps display EXIF metadata (camera info, GPS coordinates) from uploaded images. Inject XSS payloads into EXIF fields like Comment or Artist using `exiftool`. If the app renders EXIF data without encoding, it's stored XSS via image upload.

## Validation Checklist

- [ ] **File accepted**: Malicious file type is accepted by the upload endpoint without error
- [ ] **File accessible**: Uploaded file can be retrieved via a predictable or disclosed URL
- [ ] **Payload executes**: XSS fires in browser, XXE exfiltrates data, SSRF triggers callback, or code executes server-side
- [ ] **Same-origin serving**: File is served from the application's domain (not a separate CDN/storage domain with different origin)
- [ ] **No Content-Disposition**: File is rendered inline by the browser, not forced as download
- [ ] **Reproducible**: Full steps from upload to exploitation documented

## Escalation Paths

- **SVG XSS → Account Takeover**: SVG with JS that steals session cookies/tokens — one click on the "image" link = full ATO
- **File Upload → RCE**: Upload a web shell (.php, .jsp, .aspx) via extension bypass — direct server compromise
- **Upload → SSRF**: SVG with internal URL references processed by server-side renderer — access cloud metadata, internal services
- **CSV/XLSX Upload → Formula Injection → Client-side RCE**: Crafted spreadsheet formulas execute on admin machines during export review
- **Zip Slip → Arbitrary File Write → RCE**: Overwrite server config files, cron jobs, or SSH authorized_keys

## NEXT — Related Classes for Chaining

- **→ [03-xss.md](03-xss.md)**: SVG upload XSS and same-origin JS upload are stored XSS variants — report as XSS with file upload as the vector
- **→ [05-ssrf.md](05-ssrf.md)**: SVG/PDF server-side rendering triggers SSRF — chain upload → SSRF → cloud metadata
- **→ [08-ssti.md](08-ssti.md)**: Upload template files (.html, .twig, .j2) that get server-rendered — file upload → SSTI → RCE
