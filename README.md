# PolicyForge Lite (v0.2)

A tiny **static** web tool that generates simple policy packs for **Chrome / Edge** on Windows:

- **Baseline** (minimal): Safe Browsing / SmartScreen
- **Extensions**: allowlist / blocklist / force-install (with update URL)

## Deploy (GitHub Pages)
This repo is a static site.

1. Put these files in the **root** of your repo:
   - `index.html`
   - `styles.css`
   - `app.js`

2. GitHub → **Settings → Pages**
   - Source: **Deploy from a branch**
   - Branch: `main` (or `master`)
   - Folder: `/ (root)`

3. Save. GitHub Pages will publish your site.

## Local test
Open `index.html` in a browser (or use any static server).

## Notes
- Chrome JSON output is a simple key/value policy representation.
- For Windows testing/deployment, the tool also provides `.reg` output.
- Verify:
  - `chrome://policy`
  - `edge://policy`
