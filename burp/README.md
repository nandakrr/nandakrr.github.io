# Burp XML to ARTEX HAR UI

This static tool converts Burp Suite **Save items** XML exports to HAR 1.2 files that ARTEX's **Functions → Traffic → Import HAR** accepts.

## Local use

From Windows PowerShell:

```powershell
node D:\ChatGPT\research\tools\burp-har-ui\serve.mjs
```

Open `http://127.0.0.1:8790/`. Choose the Burp XML file, run Inventory, select exact hosts, optionally click path branches, and Convert. For large conversions, use Chrome/Edge and choose an output folder. In Firefox, the page pauses at each part so you can click **Download part and continue**.

Each part is at most 16 MiB and 500 entries, below ARTEX's 32 MiB and 2,000-entry per-import limits. One exchange exceeding 16 MiB is reported as skipped; the page never silently truncates its body. The file is streamed, so the whole XML is never loaded into memory.

The selected file and generated HARs remain local. There are no external dependencies, fetch calls, analytics, or capture storage. The page's Content Security Policy blocks network connections. Generated HARs retain captured headers and bodies, including cookies and authorization values.

## GitHub Pages

Copy `index.html`, `style.css`, `app.mjs`, and `core.mjs` into a `burp-har/` directory of your `nandakrr.github.io` repository. Publish that branch/folder with GitHub Pages. Then open `https://nandakrr.github.io/burp-har/`.

Publish **only these four source files**. Never commit Burp XML, HAR, session tokens, or generated imports. A public static page can process the file inside your browser, but you must trust the JavaScript served by that page and your GitHub account. For sensitive captures, the local loopback server is the simpler trust boundary.

## Limits

- Supports Burp XML items whose request and response are base64 encoded (the standard Save items format).
- The timestamp offset defaults to your browser's current local offset. Change it if Burp produced the export in a different time zone.
- An individual exchange above 16 MiB is listed as skipped. Large folders can generate many parts; import them one by one in ARTEX.
- Imported HAR is historical traffic. It does not by itself create a live authenticated session for ARTEX agents.
