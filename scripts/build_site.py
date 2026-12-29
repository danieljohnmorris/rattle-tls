#!/usr/bin/env python3
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
"""Generate the static documentation portal and manual for rattle-tls (`site/`)."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

from site_kit import (
    SEARCH_AND_PROOF_JS,
    SYNTAX_CSS,
    highlight_rattle,
    load_rejected_bug,
    parse_crate_apis,
    render_code_block,
    trim_compiler_output,
)

ROOT = Path(__file__).resolve().parent.parent
MLKEM_GUIDE = "https://github.com/danieljohnmorris/rattle-tls/blob/main/docs/mlkem.md"
SIG_GUIDE = "https://github.com/danieljohnmorris/rattle-tls/blob/main/docs/sig.md"
X509_GUIDE = "https://github.com/danieljohnmorris/rattle-tls/blob/main/docs/x509.md"
SITE = ROOT / "site"

CRATE_ORDER = [
    ("tls", "rattle_tls"),
    ("record", "rattle_tls_record"),
    ("handshake", "rattle_tls_handshake"),
    ("core", "rattle_tls_core"),
    ("wire", "rattle_tls_wire"),
    ("x509", "rattle_tls_x509"),
    ("mlkem", "rattle_tls_mlkem"),
    ("aes", "rattle_tls_aes"),
    ("crypto", "rattle_tls_crypto"),
    ("kdf", "rattle_tls_kdf"),
    ("p256", "rattle_tls_p256"),
    ("sig", "rattle_tls_sig"),
]

MANUAL_CHAPTERS = [
    ("manual/index.html", "1. Getting Started"),
    ("manual/defaults.html", "2. Sensible Defaults"),
    ("manual/features.html", "3. Protocol Features & Interop"),
    ("manual/vulnerabilities.html", "4. Vulnerabilities Prevented"),
    ("manual/providers.html", "5. Providers & Verifiers"),
    ("manual/claims.html", "6. Proofs & Claims Table"),
    ("manual/porting.html", "7. Comparisons & Benchmarking"),
]


def rel_prefix(rel_path: str) -> str:
    return "../" * rel_path.count("/")


def slugify(text: str) -> str:
    s = re.sub(r"<[^>]+>", "", text).lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s or "section"


def add_heading_ids(body: str) -> tuple[str, list[tuple[str, str]]]:
    toc: list[tuple[str, str]] = []

    def repl(m: re.Match[str]) -> str:
        inner = m.group(1)
        plain = re.sub(r"<[^>]+>", "", inner)
        sid = slugify(plain)
        toc.append((sid, plain))
        return f'<h2 id="{sid}">{inner}</h2>'

    return re.sub(r"<h2>(.*?)</h2>", repl, body), toc


def code_block(code: str, lang: str = "rattle", filename: str = "") -> str:
    return render_code_block(code, lang=lang, filename=filename)


def render_header(rel_path: str, active_nav: str) -> str:
    p = rel_prefix(rel_path)
    links = [
        ("manual/index.html", "Manual", "manual"),
        ("api.html", "API", "api"),
        ("manual/features.html", "Features", "features"),
        ("manual/claims.html", "Claims & Proofs", "claims"),
        ("manual/vulnerabilities.html", "Security", "security"),
    ]
    nav_html = []
    for href, label, key in links:
        cls = ' class="is-active"' if key == active_nav else ""
        nav_html.append(f'<a href="{p}{href}"{cls}>{label}</a>')
    return f"""<div class="stack-bar" role="navigation" aria-label="Rattle ecosystem">
  <div class="stack-bar-inner">
    <a class="stack-brand" href="https://x.com/danielmorris" target="_blank" rel="noopener noreferrer">@danielmorris</a>
    <nav class="stack-links">
    <a href="https://danieljohnmorris.github.io/rattle-async/">rattle-async</a>
    <a href="https://danieljohnmorris.github.io/rattle-tls/" class="is-active">rattle-tls</a>
    <a href="https://danieljohnmorris.github.io/rattle-pg/">rattle-pg</a>
    <a href="https://danieljohnmorris.github.io/rattle-migrate/">rattle-migrate</a>
    <a href="https://danieljohnmorris.github.io/rattle-jobs/">rattle-jobs</a>
    <a href="https://danieljohnmorris.github.io/rattle-probe/">rattle-probe</a>
    <a href="https://danieljohnmorris.github.io/rattle-prop/">rattle-prop</a>
    <a href="https://danieljohnmorris.github.io/rattle-cli/">rattle-cli</a>
    <a href="https://maraca.dev">maraca.dev</a>
    <a href="https://rattle-lang.org">rattle-lang.org</a>
    </nav>
  </div>
</div>
<header class="site-header">
  <div class="header-inner">
    <a class="brand" href="{p}index.html" aria-label="rattle-tls home">
      <img class="brand-logo logo-light" src="{p}assets/logo.svg" alt="rattle-tls" height="28">
      <img class="brand-logo logo-dark" src="{p}assets/logo-dark.svg" alt="rattle-tls" height="28">
    </a>
    <nav class="top-nav" aria-label="Primary">
      {"".join(nav_html)}
    </nav>
    <div class="header-actions">
      <button type="button" class="search-trigger" id="search-trigger" aria-label="Search manual and API">
        <span>Search</span><span class="search-kbd">&#8984;K</span>
      </button>
      <a class="icon-link" href="https://danieljohnmorris.github.io/rattle-async/">rattle-async</a>
      <a class="icon-link" href="https://github.com/danieljohnmorris/rattle-tls">GitHub</a>
      <button type="button" class="theme-toggle" id="theme-toggle" aria-label="Toggle color theme">Theme</button>
      <button type="button" class="menu-toggle" id="menu-toggle" aria-label="Toggle navigation" aria-expanded="false">Menu</button>
    </div>
  </div>
  <div class="mobile-drawer" id="mobile-drawer" hidden>
    <nav class="mobile-nav" aria-label="Mobile navigation">
      {"".join(nav_html)}
      <a href="{p}manual/porting.html">Comparisons</a>
      <a href="https://danieljohnmorris.github.io/rattle-async/">rattle-async</a>
      <a href="https://github.com/danieljohnmorris/rattle-tls">GitHub</a>
    </nav>
  </div>
</header>"""


def render_footer(rel_path: str) -> str:
    p = rel_prefix(rel_path)
    return f"""<footer class="site-footer">
  <div class="footer-inner">
    <div class="footer-col">
      <div class="footer-title">rattle-tls</div>
      <p class="footer-note">Pure-Rattle TLS 1.3 client and server library. Apache-2.0 licensed.</p>
    </div>
    <div class="footer-col">
      <div class="footer-heading">Manual</div>
      <a href="{p}manual/index.html">Getting Started</a>
      <a href="{p}manual/defaults.html">Sensible Defaults</a>
      <a href="{p}manual/providers.html">Providers &amp; Verifiers</a>
      <a href="{p}api.html">API Reference</a>
      <a href="{p}manual/porting.html">Comparisons &amp; Benchmarks</a>
    </div>
    <div class="footer-col">
      <div class="footer-heading">Assurance</div>
      <a href="{p}manual/claims.html">Proofs &amp; Claims Table</a>
      <a href="{p}manual/vulnerabilities.html">Vulnerabilities Prevented</a>
      <a href="https://github.com/danieljohnmorris/rattle-tls/blob/main/SECURITY.md">Security Policy</a>
      <a href="https://github.com/danieljohnmorris/rattle-tls/blob/main/ROADMAP.md">Roadmap</a>
    </div>
    <div class="footer-col">
      <div class="footer-heading">Ecosystem</div>
      <a href="https://danieljohnmorris.github.io/rattle-async/">rattle-async runtime</a>
      <a href="https://danieljohnmorris.github.io/rattle-pg/">rattle-pg (PostgreSQL)</a>
      <a href="https://github.com/danieljohnmorris/rattle-jobs">rattle-jobs (Job Queue)</a>
      <a href="https://github.com/danieljohnmorris/rattle-migrate">rattle-migrate (Migrations)</a>
      <a href="https://github.com/danieljohnmorris/rattle-probe">rattle-probe (TLS/PQ CLI)</a>
      <a href="https://maraca.dev">maraca.dev registry</a>
      <a href="https://rattle-lang.org">rattle-lang.org</a>
      <a href="https://github.com/danieljohnmorris/rattle-tls">GitHub repository</a>
      <a href="https://github.com/danieljohnmorris/rattle-tls/releases">Releases</a>
    </div>
  </div>
</footer>"""


def render_shell(
    rel_path: str,
    title: str,
    description: str,
    active_nav: str,
    main_html: str,
    body_class: str = "",
) -> str:
    p = rel_prefix(rel_path)
    page_title = title if title == "rattle-tls" else f"{title} | rattle-tls"
    cls_attr = f' class="{body_class}"' if body_class else ""
    return f"""<!DOCTYPE html>
<html lang="en" data-root="{p}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(page_title)}</title>
  <meta name="description" content="{html.escape(description)}">
  <meta property="og:title" content="{html.escape(page_title)}">
  <meta property="og:description" content="{html.escape(description)}">
  <meta property="og:image" content="https://danieljohnmorris.github.io/rattle-tls/assets/social-preview.png">
  <meta name="twitter:card" content="summary_large_image">
  <link rel="stylesheet" href="{p}styles.css">
  <script>
    (function () {{
      try {{
        var q = window.location.search;
        var saved = q.indexOf("theme=dark") !== -1 ? "dark" : (q.indexOf("theme=light") !== -1 ? "light" : localStorage.getItem("rt-theme"));
        var dark = saved ? saved === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
        if (dark) document.documentElement.setAttribute("data-theme", "dark");
      }} catch (e) {{}}
    }})();
  </script>
</head>
<body{cls_attr}>
  <a class="skip-link" href="#content">Skip to content</a>
  {render_header(rel_path, active_nav)}
  {main_html}
  {render_footer(rel_path)}
  <div class="search-backdrop" id="search-backdrop" hidden>
    <div class="search-dialog" role="dialog" aria-modal="true" aria-label="Search rattle-tls docs">
      <div class="search-input-row">
        <input class="search-input" id="search-input" type="search" placeholder="Search manual chapters, proofs, and public API symbols..." autocomplete="off">
        <button type="button" class="copy-btn" id="search-close">Esc</button>
      </div>
      <div class="search-results" id="search-results"></div>
    </div>
  </div>
  <script src="{p}app.js"></script>
</body>
</html>
"""


def render_manual_page(
    rel_path: str,
    title: str,
    lead: str,
    active_nav: str,
    body_html: str,
) -> str:
    p = rel_prefix(rel_path)
    body_with_ids, toc = add_heading_ids(body_html)

    side_items = []
    for href, label in MANUAL_CHAPTERS:
        cls = ' class="is-current"' if href == rel_path else ""
        side_items.append(f'<li><a href="{p}{href}"{cls}>{html.escape(label)}</a></li>')

    idx = next((i for i, (href, _) in enumerate(MANUAL_CHAPTERS) if href == rel_path), -1)
    prev_link = ""
    next_link = ""
    if idx > 0:
        ph, pl = MANUAL_CHAPTERS[idx - 1]
        prev_link = f'<a class="pager-link prev" href="{p}{ph}"><span class="pager-dir">Previous chapter</span><span class="pager-label">{html.escape(pl)}</span></a>'
    if 0 <= idx and idx + 1 < len(MANUAL_CHAPTERS):
        nh, nl = MANUAL_CHAPTERS[idx + 1]
        next_link = f'<a class="pager-link next" href="{p}{nh}"><span class="pager-dir">Next chapter</span><span class="pager-label">{html.escape(nl)}</span></a>'

    toc_html = ""
    if toc:
        items = "".join(f'<li><a href="#{sid}">{html.escape(label)}</a></li>' for sid, label in toc)
        toc_html = f'<aside class="docs-toc" aria-label="On this page"><div class="toc-title">On this page</div><ul>{items}</ul></aside>'

    main_html = f"""<div class="docs-shell">
  <aside class="docs-sidebar" id="docs-sidebar" aria-label="Manual chapters">
    <div class="side-title">The rattle-tls Manual</div>
    <ul>{"".join(side_items)}</ul>
  </aside>
  <main id="content" class="docs-article">
    <button type="button" class="sidebar-toggle" id="sidebar-toggle" aria-expanded="false">Manual chapters</button>
    <article class="prose">
      <h1>{html.escape(title)}</h1>
      <p class="lead">{lead}</p>
      {body_with_ids}
      <nav class="doc-pager" aria-label="Chapter navigation">{prev_link}{next_link}</nav>
    </article>
  </main>
  {toc_html}
</div>"""
    return render_shell(rel_path, title, lead, active_nav, main_html, body_class="page-docs")


STYLES_CSS = """/* rattle-tls documentation styles: restrained stone-and-spruce editorial layout */
:root {
  --bg: #fafaf9;
  --bg-elev: #ffffff;
  --bg-subtle: #f5f5f4;
  --bg-code: #f4f4f2;
  --border: #e7e5e4;
  --border-strong: #d6d3d1;
  --ink: #1c1917;
  --ink-muted: #57534e;
  --ink-soft: #78716c;
  --accent: #0f766e;
  --accent-hover: #115e59;
  --accent-soft: #f0fdfa;
  --accent-border: #99f6e4;
  --notice-bg: #f5f5f4;
  --notice-border: #a8a29e;
  --radius: 6px;
  --font-serif: "Newsreader", "Iowan Old Style", "Palatino Linotype", Georgia, serif;
  --font-sans: "Inter", ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

[data-theme="dark"] {
  --bg: #0d1110;
  --bg-elev: #121816;
  --bg-subtle: #151d1a;
  --bg-code: #111917;
  --border: #24302c;
  --border-strong: #354741;
  --ink: #f5f5f4;
  --ink-muted: #a8a29e;
  --ink-soft: #78716c;
  --accent: #2dd4bf;
  --accent-hover: #5eead4;
  --accent-soft: #132a27;
  --accent-border: #115e59;
  --notice-bg: #151d1a;
  --notice-border: #445750;
}

*, *::before, *::after { box-sizing: border-box; }

html {
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 16px;
  line-height: 1.68;
  -webkit-font-smoothing: antialiased;
  scroll-padding-top: 80px;
}

body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  background: var(--bg);
  color: var(--ink);
}

::selection { background: var(--accent-soft); color: var(--ink); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 3px; }

.skip-link {
  position: absolute;
  left: -9999px;
  top: 8px;
  background: var(--accent);
  color: #ffffff;
  padding: 8px 14px;
  border-radius: 4px;
  text-decoration: none;
  font-weight: 600;
  z-index: 200;
}
.skip-link:focus { left: 12px; }

/* Header */
.stack-bar {
  background: var(--bg-subtle);
  border-bottom: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.4;
}
.stack-bar-inner {
  max-width: 1180px;
  margin: 0 auto;
  padding: 7px 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  overflow-x: auto;
  scrollbar-width: none;
}
.stack-bar-inner::-webkit-scrollbar { display: none; }
.stack-bar .stack-brand {
  color: var(--ink);
  font-weight: 600;
  text-decoration: none;
  white-space: nowrap;
  flex-shrink: 0;
}
.stack-bar .stack-brand:hover {
  color: var(--accent);
}
.stack-links {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: nowrap;
  white-space: nowrap;
}
.stack-bar a {
  color: var(--ink-muted);
  text-decoration: none;
  white-space: nowrap;
  transition: color 0.15s ease;
}
.stack-bar a:hover {
  color: var(--ink);
}
.stack-bar a.is-active {
  color: var(--accent);
  font-weight: 600;
}

.site-header {
  position: relative;
  z-index: 100;
  background: var(--bg);
  border-bottom: 1px solid var(--border);
}

.header-inner {
  max-width: 1180px;
  margin: 0 auto;
  height: 60px;
  padding: 0 24px;
  display: flex;
  align-items: center;
  gap: 24px;
}

.brand { display: inline-flex; align-items: center; text-decoration: none; flex-shrink: 0; }
.brand-logo { display: block; height: 28px; width: auto; }
.logo-dark { display: none; }
[data-theme="dark"] .logo-light { display: none; }
[data-theme="dark"] .logo-dark { display: block; }

.top-nav {
  display: flex;
  align-items: center;
  gap: 4px;
  margin-right: auto;
}
.top-nav a {
  color: var(--ink-muted);
  text-decoration: none;
  font-size: 0.92rem;
  font-weight: 500;
  padding: 6px 10px;
  border-radius: 5px;
}
.top-nav a:hover { color: var(--ink); background: var(--bg-subtle); }
.top-nav a.is-active { color: var(--accent); background: var(--accent-soft); }

.header-actions { display: flex; align-items: center; gap: 10px; }
.icon-link {
  color: var(--ink-muted);
  text-decoration: none;
  font-size: 0.88rem;
  font-weight: 500;
  padding: 6px 8px;
  border-radius: 5px;
}
.icon-link:hover { color: var(--ink); background: var(--bg-subtle); }

.theme-toggle, .menu-toggle {
  appearance: none;
  background: var(--bg-elev);
  color: var(--ink);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 5px 10px;
  font-family: inherit;
  font-size: 0.84rem;
  font-weight: 500;
  cursor: pointer;
}
.theme-toggle:hover, .menu-toggle:hover { border-color: var(--border-strong); }
.menu-toggle { display: none; }

.mobile-drawer {
  border-top: 1px solid var(--border);
  background: var(--bg);
  padding: 12px 24px 18px;
}
.mobile-nav { display: flex; flex-direction: column; gap: 6px; }
.mobile-nav a {
  color: var(--ink);
  text-decoration: none;
  padding: 8px 10px;
  border-radius: 5px;
  font-weight: 500;
}
.mobile-nav a:hover { background: var(--bg-subtle); }

/* Landing page: quiet rustls.dev typographic spine */
.home-main { flex: 1; }

.hero-quiet {
  max-width: 760px;
  margin: 0 auto;
  padding: 76px 24px 48px;
  text-align: center;
}

.hero-mark {
  display: inline-flex;
  justify-content: center;
  margin-bottom: 24px;
}
.hero-mark img { height: 46px; width: auto; }

.hero-quiet h1 {
  margin: 0 0 18px;
  font-family: var(--font-serif);
  font-weight: 600;
  font-size: clamp(2.1rem, 4.4vw, 3.05rem);
  line-height: 1.16;
  letter-spacing: -0.02em;
}

.hero-sub {
  margin: 0 auto 28px;
  max-width: 58ch;
  font-size: 1.08rem;
  color: var(--ink-muted);
}

.install-pill {
  display: inline-flex;
  align-items: center;
  gap: 12px;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 7px 10px 7px 15px;
  margin-bottom: 24px;
  font-family: var(--font-mono);
  font-size: 0.9rem;
}
.install-pill code { background: none; padding: 0; color: var(--ink); }
.install-pill .prompt { color: var(--ink-soft); user-select: none; }

.hero-cta { display: flex; justify-content: center; flex-wrap: wrap; gap: 12px; }

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 10px 18px;
  border-radius: 6px;
  font-size: 0.94rem;
  font-weight: 600;
  text-decoration: none;
}
.btn-primary {
  background: var(--accent);
  color: #ffffff;
  border: 1px solid var(--accent);
}
[data-theme="dark"] .btn-primary { color: #0d1110; }
.btn-primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
.btn-secondary {
  background: var(--bg-elev);
  color: var(--ink);
  border: 1px solid var(--border-strong);
}
.btn-secondary:hover { background: var(--bg-subtle); }

.audit-band {
  max-width: 820px;
  margin: 0 auto 24px;
  padding: 0 24px;
}
.audit-box {
  border-left: 3px solid var(--notice-border);
  background: var(--notice-bg);
  padding: 14px 18px;
  border-radius: 0 6px 6px 0;
  font-size: 0.92rem;
  color: var(--ink-muted);
}
.audit-box strong { color: var(--ink); }
.audit-box a { color: var(--accent); }

.section {
  max-width: 980px;
  margin: 0 auto;
  padding: 48px 24px;
  border-top: 1px solid var(--border);
}

.section h2 {
  margin: 0 0 10px;
  font-family: var(--font-serif);
  font-size: 1.75rem;
  font-weight: 600;
  letter-spacing: -0.015em;
}
.section-lead {
  margin: 0 0 28px;
  max-width: 62ch;
  color: var(--ink-muted);
}

/* 3-column rule-topped editorial pillars */
.trio {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 28px;
}
.trio-col {
  padding-top: 16px;
  border-top: 2px solid var(--border-strong);
}
.trio-col h3 {
  margin: 0 0 8px;
  font-family: var(--font-serif);
  font-size: 1.22rem;
  font-weight: 600;
}
.trio-col p { margin: 0; font-size: 0.94rem; color: var(--ink-muted); }

/* Sync vs Async switcher */
.mode-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 16px;
}
.mode-tab {
  appearance: none;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  color: var(--ink-muted);
  font-family: inherit;
  font-size: 0.9rem;
  font-weight: 600;
  padding: 7px 14px;
  border-radius: 5px;
  cursor: pointer;
}
.mode-tab:hover { color: var(--ink); border-color: var(--border-strong); }
.mode-tab.is-active {
  color: var(--accent);
  background: var(--accent-soft);
  border-color: var(--accent-border);
}

.mode-panel { display: none; }
.mode-panel.is-active { display: block; }
.mode-caption { margin: 0 0 10px; color: var(--ink-muted); font-size: 0.94rem; }

/* Assurance 2x2 list */
.assurance-list {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 20px 36px;
}
.assurance-item h3 {
  margin: 0 0 6px;
  font-size: 1rem;
  font-weight: 700;
}
.assurance-item p { margin: 0; font-size: 0.93rem; color: var(--ink-muted); }

/* Manual layout */
.docs-shell {
  flex: 1;
  max-width: 1180px;
  width: 100%;
  margin: 0 auto;
  display: grid;
  grid-template-columns: 240px minmax(0, 1fr) 210px;
  gap: 36px;
  padding: 32px 24px 72px;
  align-items: start;
}

.docs-sidebar {
  position: sticky;
  top: 24px;
  max-height: calc(100vh - 48px);
  overflow-y: auto;
  padding-right: 12px;
  border-right: 1px solid var(--border);
}
.side-title {
  font-family: var(--font-serif);
  font-size: 0.98rem;
  font-weight: 600;
  color: var(--ink);
  margin: 0 0 12px;
  padding: 0 8px;
}
.docs-sidebar ul { list-style: none; margin: 0; padding: 0; }
.docs-sidebar li { margin: 3px 0; }
.docs-sidebar a {
  display: block;
  padding: 6px 8px;
  border-radius: 5px;
  font-size: 0.89rem;
  color: var(--ink-muted);
  text-decoration: none;
}
.docs-sidebar a:hover { color: var(--ink); background: var(--bg-subtle); }
.docs-sidebar a.is-current {
  color: var(--accent);
  background: var(--accent-soft);
  font-weight: 600;
}

.sidebar-toggle {
  display: none;
  appearance: none;
  background: var(--bg-elev);
  color: var(--ink);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 8px 12px;
  font-family: inherit;
  font-size: 0.9rem;
  font-weight: 500;
  margin-bottom: 20px;
  cursor: pointer;
}

.docs-article { min-width: 0; }
.prose { max-width: 68ch; width: 100%; min-width: 0; }
.prose code, .home-main code { overflow-wrap: break-word; }
.prose h1 {
  margin: 0 0 12px;
  font-family: var(--font-serif);
  font-size: clamp(1.9rem, 3.2vw, 2.45rem);
  font-weight: 600;
  line-height: 1.18;
  letter-spacing: -0.02em;
}
.prose .lead {
  font-size: 1.06rem;
  color: var(--ink-muted);
  margin: 0 0 28px;
}
.prose h2 {
  margin: 40px 0 12px;
  font-family: var(--font-serif);
  font-size: 1.44rem;
  font-weight: 600;
  line-height: 1.3;
  padding-top: 12px;
  border-top: 1px solid var(--border);
}
.prose h3 { margin: 24px 0 8px; font-size: 1.05rem; font-weight: 600; }
.prose p { margin: 0 0 16px; }
.prose ul, .prose ol { margin: 0 0 18px; padding-left: 22px; }
.prose li { margin: 6px 0; }
.prose a { color: var(--accent); text-decoration: underline; text-underline-offset: 2px; }
.prose a:hover { color: var(--accent-hover); }

.prose code, .home-main code {
  font-family: var(--font-mono);
  font-size: 0.87em;
  background: var(--bg-code);
  padding: 2px 5px;
  border-radius: 4px;
}

.callout {
  border-left: 3px solid var(--accent);
  background: var(--bg-subtle);
  padding: 14px 18px;
  margin: 22px 0;
  border-radius: 0 6px 6px 0;
  font-size: 0.95rem;
}
.callout p:last-child { margin-bottom: 0; }

/* Code blocks */
.code-wrap {
  margin: 16px 0 22px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  background: var(--bg-code);
  max-width: 100%;
}
.code-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 12px;
  border-bottom: 1px solid var(--border);
  background: var(--bg-subtle);
  font-size: 0.8rem;
  color: var(--ink-soft);
  font-family: var(--font-mono);
}
.copy-btn {
  appearance: none;
  background: var(--bg-elev);
  color: var(--ink-muted);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 3px 9px;
  font-family: var(--font-sans);
  font-size: 0.78rem;
  font-weight: 500;
  cursor: pointer;
}
.copy-btn:hover { color: var(--ink); border-color: var(--border-strong); }
.code-wrap pre {
  margin: 0;
  padding: 14px 16px;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 0.855rem;
  line-height: 1.56;
}
.code-wrap pre code { background: none; padding: 0; font-size: inherit; }

/* Tables */
.table-scroll { overflow-x: auto; margin: 18px 0 24px; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.9rem;
  font-variant-numeric: tabular-nums;
}
th, td {
  text-align: left;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  font-weight: 600;
  background: var(--bg-subtle);
  white-space: nowrap;
}

.docs-toc { position: sticky; top: 24px; font-size: 0.84rem; }
.toc-title { font-weight: 700; margin-bottom: 10px; }
.docs-toc ul { list-style: none; margin: 0; padding: 0; border-left: 1px solid var(--border); }
.docs-toc a { display: block; padding: 4px 0 4px 12px; color: var(--ink-soft); text-decoration: none; }
.docs-toc a:hover { color: var(--ink); }

.doc-pager {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
  margin-top: 44px;
  padding-top: 24px;
  border-top: 1px solid var(--border);
}
.pager-link {
  display: flex;
  flex-direction: column;
  padding: 12px 16px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  text-decoration: none !important;
  background: var(--bg-elev);
}
.pager-link:hover { border-color: var(--accent); background: var(--bg-subtle); }
.pager-link.next { text-align: right; grid-column: 2; }
.pager-dir { font-size: 0.78rem; color: var(--ink-soft); }
.pager-label { font-size: 0.95rem; font-weight: 600; color: var(--ink); }

/* Footer */
.site-footer {
  border-top: 1px solid var(--border);
  background: var(--bg-subtle);
  padding: 40px 24px;
  margin-top: auto;
}
.footer-inner {
  max-width: 1120px;
  margin: 0 auto;
  display: grid;
  grid-template-columns: 1.5fr repeat(3, minmax(0, 1fr));
  gap: 28px;
}
.footer-title { font-family: var(--font-serif); font-weight: 600; font-size: 1.08rem; margin-bottom: 8px; }
.footer-note { margin: 0; color: var(--ink-muted); font-size: 0.88rem; max-width: 30ch; }
.footer-heading { font-weight: 600; font-size: 0.86rem; margin-bottom: 10px; }
.footer-col { display: flex; flex-direction: column; gap: 6px; }
.footer-col a { color: var(--ink-muted); text-decoration: none; font-size: 0.88rem; }
.footer-col a:hover { color: var(--accent); }

@media (max-width: 1080px) {
  .docs-shell { grid-template-columns: 224px minmax(0, 1fr); }
  .docs-toc { display: none; }
}

@media (max-width: 860px) {
  .top-nav, .icon-link { display: none; }
  .menu-toggle { display: inline-flex; }
  .trio { grid-template-columns: 1fr; }
  .assurance-list { grid-template-columns: 1fr; }
  .footer-inner { grid-template-columns: 1fr 1fr; }
  .docs-shell { grid-template-columns: 1fr; padding-top: 20px; }
  .docs-sidebar {
    display: none;
    position: static;
    max-height: none;
    border-right: none;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px;
    margin-bottom: 16px;
    background: var(--bg-subtle);
  }
  .docs-sidebar.is-open { display: block; }
  .sidebar-toggle { display: inline-flex; }
}

@media (max-width: 560px) {
  .hero-quiet { padding: 48px 18px 36px; }
  .header-inner { padding: 0 16px; }
  .section { padding: 36px 18px; }
  .footer-inner { grid-template-columns: 1fr; }
  .doc-pager { grid-template-columns: 1fr; }
  .pager-link.next { grid-column: auto; text-align: left; }
}
"""

APP_JS = """(function () {
  var themeBtn = document.getElementById("theme-toggle");
  function syncThemeLabel() {
    if (!themeBtn) return;
    var isDark = document.documentElement.getAttribute("data-theme") === "dark";
    themeBtn.textContent = isDark ? "Light" : "Dark";
  }
  syncThemeLabel();
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var isDark = document.documentElement.getAttribute("data-theme") === "dark";
      if (isDark) {
        document.documentElement.removeAttribute("data-theme");
        try { localStorage.setItem("rt-theme", "light"); } catch (e) {}
      } else {
        document.documentElement.setAttribute("data-theme", "dark");
        try { localStorage.setItem("rt-theme", "dark"); } catch (e) {}
      }
      syncThemeLabel();
    });
  }

  var menuBtn = document.getElementById("menu-toggle");
  var drawer = document.getElementById("mobile-drawer");
  if (menuBtn && drawer) {
    menuBtn.addEventListener("click", function () {
      var open = !drawer.hasAttribute("hidden");
      if (open) {
        drawer.setAttribute("hidden", "");
        menuBtn.setAttribute("aria-expanded", "false");
      } else {
        drawer.removeAttribute("hidden");
        menuBtn.setAttribute("aria-expanded", "true");
      }
    });
  }

  var sideBtn = document.getElementById("sidebar-toggle");
  var sidebar = document.getElementById("docs-sidebar");
  if (sideBtn && sidebar) {
    sideBtn.addEventListener("click", function () {
      var open = sidebar.classList.toggle("is-open");
      sideBtn.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  var tabs = document.querySelectorAll("[data-mode-tab]");
  var panels = document.querySelectorAll("[data-mode-panel]");
  tabs.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var id = btn.getAttribute("data-mode-tab");
      tabs.forEach(function (t) {
        var active = t.getAttribute("data-mode-tab") === id;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
      });
      panels.forEach(function (p) {
        p.classList.toggle("is-active", p.getAttribute("data-mode-panel") === id);
      });
    });
  });

  document.querySelectorAll("[data-copy-text]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.getAttribute("data-copy-text") || "";
      if (navigator.clipboard) {
        navigator.clipboard.writeText(text).then(function () {
          var prev = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(function () { btn.textContent = prev; }, 1400);
        });
      }
    });
  });

  document.querySelectorAll("[data-copy-code]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var wrap = btn.closest(".code-wrap");
      var code = wrap ? wrap.querySelector("pre code") : null;
      if (code && navigator.clipboard) {
        navigator.clipboard.writeText(code.textContent || "").then(function () {
          var prev = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(function () { btn.textContent = prev; }, 1400);
        });
      }
    });
  });
})();
"""


def build_index() -> str:
    sync_code = code_block(
        """use rattle_tls::sync::TlsStream;

let Ok(mut tls) = TlsStream::connect("api.github.com", 443) else {
    return 1;
};
let req = b"GET /zen HTTP/1.1\\r\\nHost: api.github.com\\r\\nUser-Agent: rattle-tls\\r\\nConnection: close\\r\\n\\r\\n";
tls.write_all(req)?;
let mut body = Vec::new();
let _ = tls.read_to_end(&mut body);""",
        filename="sync_client.rt",
    )

    async_code = code_block(
        """use rattle_async::run_local;
use rattle_tls::connect_stream;

let _ = run_local(|h| async move {
    let tcp = h.tcp_connect_str("example.com:443").await.ok()?;
    let mut tls = connect_stream(tcp, "example.com").await.ok()?;
    tls.write_all(b"GET / HTTP/1.1\\r\\nHost: example.com\\r\\nConnection: close\\r\\n\\r\\n").await.ok()?;
    let mut buf = [0u8; 4096];
    let n = tls.read(&mut buf).await.ok()?;
    println!("group={} bytes={n}", tls.negotiated_group_name());
    Some(())
});""",
        filename="async_client.rt",
    )

    cli_code = code_block(
        """# Connect to a public HTTPS endpoint and inspect negotiated cipher, group, and ALPN
./build/tls_client-arm64-macos example.com 443 --path /
# connected (async): cipher=TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 alpn=http/1.1

# Serve TLS 1.3 with a PEM certificate and optional client CA for mTLS
./build/tls_server-arm64-macos --listen 127.0.0.1:8443 --cert cert.pem --key key.pem""",
        lang="sh",
        filename="terminal",
    )

    main = f"""<main id="content" class="home-main">
  <section class="hero-quiet">
    <div class="hero-mark">
      <img class="logo-light" src="assets/logo.svg" alt="rattle-tls">
      <img class="logo-dark" src="assets/logo-dark.svg" alt="rattle-tls">
    </div>
    <h1>A modern TLS 1.3 library for Rattle.</h1>
    <p class="hero-sub">
      Pure-Rattle RFC 8446 TLS 1.3, ordered X.509 chain checks, and hybrid post-quantum <code>X25519MLKEM768</code>
      with zero C dependencies and fail-closed defaults.
    </p>
    <div class="install-pill">
      <span class="prompt">$</span>
      <code>maraca add rattle_tls</code>
      <button type="button" class="copy-btn" data-copy-text="maraca add rattle_tls">Copy</button>
    </div>
    <div class="hero-cta">
      <a class="btn btn-primary" href="manual/index.html">Read the Manual</a>
      <a class="btn btn-secondary" href="api.html">API Reference</a>
    </div>
  </section>

  <div class="audit-band">
    <div class="audit-box">
      <strong>Audit status:</strong> <code>rattle-tls</code> has <strong>not</strong> undergone an independent third-party human cryptographic audit.
      Review the <a href="manual/claims.html">Claims Table</a> and <a href="https://github.com/danieljohnmorris/rattle-tls/blob/main/SECURITY.md">SECURITY.md</a> before adopting it for sensitive workloads.
    </div>
  </div>

  <section class="section" aria-label="Core approach">
    <div class="trio">
      <div class="trio-col">
        <h3>Safe by default</h3>
        <p>TLS 1.3 only. No SSL, no TLS 1.2, no CBC modes, no RSA key transport. Clients load OS root certificates and <code>getrandom</code> entropy automatically and fail closed when trust is missing.</p>
      </div>
      <div class="trio-col">
        <h3>Post-quantum ready</h3>
        <p>Clients offer FIPS 203 <code>X25519MLKEM768</code> alongside <code>X25519</code> in one flight, negotiating hybrid PQ in 1-RTT with peers like Cloudflare and OpenSSL 4.1 while falling back cleanly to classical peers.</p>
      </div>
      <div class="trio-col">
        <h3>Async or sync</h3>
        <p>Use <code>TlsStream&lt;S&gt;</code> over any <code>rattle-async</code> transport, or call <code>rattle_tls::sync::TlsStream::connect</code> directly on blocking sockets with zero async runtime required.</p>
      </div>
    </div>
  </section>

  {build_proof_widget()}

  <section class="section">
    <h2>Two APIs, one protocol engine</h2>
    <p class="section-lead">Start with blocking sockets in a CLI tool, or layer async TLS over <code>rattle-async</code> inside a high-concurrency server.</p>
    <div class="mode-tabs" role="tablist" aria-label="API examples">
      <button type="button" class="mode-tab is-active" role="tab" aria-selected="true" data-mode-tab="sync">Blocking (sync)</button>
      <button type="button" class="mode-tab" role="tab" aria-selected="false" data-mode-tab="async">Async (rattle-async)</button>
      <button type="button" class="mode-tab" role="tab" aria-selected="false" data-mode-tab="cli">CLI tools</button>
    </div>
    <div class="mode-panel is-active" data-mode-panel="sync">
      <p class="mode-caption">No async runtime needed. Maraca 0.1.3 lists no calls for these methods with 0.5.0. An empty audit does not verify them.</p>
      {sync_code}
    </div>
    <div class="mode-panel" data-mode-panel="async">
      <p class="mode-caption">API illustration only. Add <code>rattle_async</code> for <code>run_local</code> first. Maraca 0.1.3 still refuses <code>connect_stream</code> in 0.5.0 under default policy.</p>
      {async_code}
    </div>
    <div class="mode-panel" data-mode-panel="cli">
      <p class="mode-caption">Build the client and server from <code>examples/tls_client</code> and <code>examples/tls_server</code> before running these commands.</p>
      {cli_code}
    </div>
  </section>

  <section class="section">
    <h2>Verification boundary</h2>
    <p class="section-lead">Every assurance claim is scoped explicitly rather than bundled into a vague security slogan. <a href="manual/claims.html">Read the full Claims Table &rarr;</a></p>
    <div class="assurance-list">
      <div class="assurance-item">
        <h3>Proved in standalone AnTT kernels</h3>
        <p>Handshake state machines, zero plaintext before <code>Finished</code>, 64-bit AEAD nonce non-wrap, at-most-once HRR, mTLS gating, PSK constraints, ALPN/cipher offer intersection, and X.509 wildcard and CA rules.</p>
      </div>
      <div class="assurance-item">
        <h3>Checked in ARM64 disassembly</h3>
        <p>Branch patterns and limits on the number of recognized fixed-loop branches in 14 selected helpers on macOS and Linux. This does not prove constant-time execution.</p>
      </div>
      <div class="assurance-item">
        <h3>Tested live and offline</h3>
        <p>NIST SP 800-38D, FIPS 202/203, RFC 7748/8032/8448, and Wycheproof KATs, plus 13 bidirectional OpenSSL 4.1.0 interop tests and live public HTTPS runs against <code>example.com</code>, <code>api.github.com</code>, and <code>maraca.dev</code>.</p>
      </div>
      <div class="assurance-item">
        <h3>Assumed (TCB)</h3>
        <p>OS <code>getrandom</code> entropy, system root CA bundles, kernel sockets, Rattle compiler codegen, and CPU microarchitectural behavior remain outside formal proof scope.</p>
      </div>
    </div>
  </section>
</main>"""
    return render_shell(
        "index.html",
        "rattle-tls",
        "A pure-Rattle TLS 1.3 client and server library with ordered X.509 chain checks, hybrid post-quantum X25519MLKEM768, and AnTT-proved protocol kernels.",
        "",
        main,
    )


def build_manual_pages() -> dict[str, str]:
    pages: dict[str, str] = {}

    pages["manual/index.html"] = render_manual_page(
        "manual/index.html",
        "1. Getting Started",
        "Install the library, check application policy and explore the blocking and asynchronous APIs.",
        "manual",
        f"""
<h2>Installing rattle_tls</h2>
<p>All twelve packages are on <a href="https://maraca.dev">maraca.dev</a> at 0.5.0:</p>
{code_block("maraca add rattle_tls@0.5.0", lang="sh")}
<p><strong>Installation is not permission to run.</strong> Maraca 0.1.3 default policy refuses calls such as <code>connect_with_config</code> before compilation (E2001). The examples below illustrate the APIs. Keep policy intact and check the <a href="https://github.com/danieljohnmorris/rattle-tls#registry-compatibility">published versus source matrix</a>. An empty audit call list is inconclusive.</p>
<p>Manifests for Shed (<code>Shed.toml</code> / <code>Rattle.toml</code>), Bazel (<code>MODULE.bazel</code> / <code>BUILD.bazel</code>), <code>rattlebell.json</code>, and <code>snekpm.toml</code> are also maintained at the repository root.</p>

<h2>Synchronous HTTPS client (no async runtime)</h2>
<p>With 0.5.0 the sync example builds, but Maraca 0.1.3 records no calls for these methods. A passing audit does not establish their functional verification.</p>
<p>If your program is a CLI tool or blocking service, use <code>rattle_tls::sync::TlsStream</code> directly. It resolves DNS, loads OS root certificates, draws OS randomness, and negotiates TLS 1.3 (including <code>X25519MLKEM768</code> when supported by the peer):</p>
{code_block("""use rattle_tls::sync::TlsStream;

#[partial]
#[unconfined]
fn main() -> u8 {
    let Ok(mut tls) = TlsStream::connect("api.github.com", 443) else {
        return 1;
    };
    if tls.write_all(b"GET /zen HTTP/1.1\\r\\nHost: api.github.com\\r\\n").is_err() {
        return 1;
    }
    if tls.write_all(b"User-Agent: rattle-tls\\r\\nConnection: close\\r\\n\\r\\n").is_err() {
        return 1;
    }
    let mut body = Vec::new();
    let _ = tls.read_to_end(&mut body);
    println!("{}", core::str::from_utf8(body.as_slice()).unwrap_or(""));
    0
}""", filename="src/main.rt")}

<h2>Asynchronous HTTPS client (rattle-async)</h2>
<p>Add the runtime before copying this example. The TLS dependency brings in <code>rattle_async_core</code>, not the <code>run_local</code> runtime.</p>
{code_block("maraca add rattle_async@0.8.0", lang="sh")}
<p>Even with both dependencies, Maraca 0.1.3 refuses <code>rattle_tls::connect_stream</code> from 0.5.0 under <code>used_functional</code> (E2001). The following illustrates the API only.</p>
{code_block("""use rattle_async::run_local;
use rattle_tls::connect_stream;

#[partial]
#[unconfined]
fn main() -> u8 {
    let res = run_local(|h| async move {
        let tcp = h.tcp_connect_str("example.com:443").await.ok()?;
        let mut tls = connect_stream(tcp, "example.com").await.ok()?;
        let req = b"GET / HTTP/1.1\\r\\nHost: example.com\\r\\nConnection: close\\r\\n\\r\\n";
        tls.write_all(req).await.ok()?;
        let mut buf = [0u8; 4096];
        let n = tls.read(&mut buf).await.ok()?;
        println!("cipher={} group={} bytes={n}", tls.negotiated_cipher_name(), tls.negotiated_group_name());
        Some(())
    });
    if matches!(res, Ok(Some(()))) { 0 } else { 1 }
}""", filename="src/async_get.rt")}

<h2>Running a TLS 1.3 server</h2>
<p>Load an Ed25519 or ECDSA P-256 PEM certificate chain and private key with <code>ServerConfig::from_pem_files</code> (which auto-detects the signing key algorithm):</p>
{code_block("""use rattle_tls::{ServerConfig, TlsStream};

let cfg = ServerConfig::from_pem_files("cert.pem", "key.pem")?;
let mut tls = TlsStream::accept(tcp_stream, cfg).await?;""", filename="server.rt")}

<h2>Included CLI tools</h2>
<p>These repository builds require the <a href="https://github.com/danieljohnmorris/rattle-tls/blob/main/CONTRIBUTING.md#reproduce-ci">Apple Silicon maintainer toolchain</a> and <code>RATTLE_ASYNC_ROOT</code> set to a local rattle-async 0.8.0 checkout. Supply your own certificate and key for the server.</p>
{code_block("""python3 scripts/build.py examples/tls_client/src/main.rt --target arm64-macos --o3 -o build/tls_client
./build/tls_client example.com 443 --path /

python3 scripts/build.py examples/tls_server/src/main.rt --target arm64-macos --o3 -o build/tls_server
./build/tls_server --listen 127.0.0.1:8443 --cert cert.pem --key key.pem""", lang="sh")}
""",
    )

    pages["manual/defaults.html"] = render_manual_page(
        "manual/defaults.html",
        "2. Sensible Defaults",
        "Why safe TLS 1.3 settings require zero configuration and how opt-out escape hatches are named explicitly.",
        "manual",
        f"""
<h2>Fail-closed trust by default</h2>
<p><code>ClientConfig::new(server_name)</code> returns <code>Result&lt;ClientConfig, TlsError&gt;</code>. It loads system root CAs from OS trust locations and obtains 32 bytes of fresh entropy from the OS CSPRNG. If system roots cannot be loaded, configuration fails immediately rather than silently disabling verification.</p>
<p>To authenticate against a private or test CA, call <code>ClientConfig::with_root_store(server_name, store)</code>. Skipping certificate verification requires calling the explicitly named testing-only constructor:</p>
{code_block("""// Testing only: never call in production code.
let cfg = ClientConfig::dangerous_skip_cert_verification("localhost", seed);""", filename="testing_only.rt")}
<p>Even if a caller mutates internal fields, the handshake engine enforces a fail-closed check: if no verifier or root store is configured and <code>dangerous_skip_cert_verify</code> is false, the handshake aborts with <code>TlsError::CertificateVerifyFailed</code> and sends an RFC 8446 fatal alert.</p>

<h2>TLS 1.3 only</h2>
<p><code>rattle-tls</code> does not implement SSL 2/3, TLS 1.0, TLS 1.1, or TLS 1.2. Every <code>ServerHello</code> must carry <code>supported_versions = 0x0304</code>; downgrade attempts are rejected immediately and proved unreachable by the AnTT state-machine kernel.</p>

<h2>Cipher suite preference</h2>
<p>By default, <code>CryptoProvider::default_provider()</code> offers all three standard RFC 8446 AEAD suites:</p>
<ol>
  <li><code>TLS_AES_128_GCM_SHA256</code> (<code>0x1301</code>)</li>
  <li><code>TLS_AES_256_GCM_SHA384</code> (<code>0x1302</code>)</li>
  <li><code>TLS_CHACHA20_POLY1305_SHA256</code> (<code>0x1303</code>)</li>
</ol>

<h2>Hybrid post-quantum key exchange</h2>
<p>By default, clients send two key shares in <code>ClientHello</code>: <code>X25519MLKEM768</code> (<code>0x11ec</code>, 1,216 bytes) and classical <code>X25519</code> (<code>0x001d</code>, 32 bytes), while also advertising <code>secp256r1</code> (<code>0x0017</code>) in <code>supported_groups</code>. Post-quantum servers select <code>X25519MLKEM768</code> in 1-RTT, classical X25519 servers select <code>X25519</code> in 1-RTT with zero extra round trip, and P-256-only servers trigger a single <code>HelloRetryRequest</code>.</p>
""",
    )

    pages["manual/features.html"] = render_manual_page(
        "manual/features.html",
        "3. Protocol Features & Interop",
        "Supported RFC 8446 capabilities, certificate algorithms, and live OpenSSL 4.1.0 interoperability coverage.",
        "features",
        f"""
<h2>Cryptographic and protocol support</h2>
<p>To use a single package without the TLS stack, see <a href="{X509_GUIDE}">X.509 certificates and explicit trust anchors</a>, <a href="{SIG_GUIDE}">ECDSA and RSA signature verification</a> or the <a href="{MLKEM_GUIDE}">standalone ML-KEM example</a>.</p>
<div class="table-scroll">
  <table>
    <thead><tr><th>Category</th><th>Supported in v0.5.0</th></tr></thead>
    <tbody>
      <tr><td>Protocol version</td><td>TLS 1.3 (RFC 8446) client and server</td></tr>
      <tr><td>AEAD cipher suites</td><td><code>TLS_AES_128_GCM_SHA256</code> (<code>0x1301</code>), <code>TLS_AES_256_GCM_SHA384</code> (<code>0x1302</code>), <code>TLS_CHACHA20_POLY1305_SHA256</code> (<code>0x1303</code>)</td></tr>
      <tr><td>Key exchange groups</td><td><code>X25519MLKEM768</code> (<code>0x11ec</code>, FIPS 203), <code>X25519</code> (<code>0x001d</code>), <code>secp256r1</code> (<code>0x0017</code>, with HRR)</td></tr>
      <tr><td>Certificate signature verification</td><td>Ed25519, ECDSA P-256 (SHA-256), ECDSA P-384 (SHA-384), RSA-PSS and RSA PKCS#1 v1.5 (2048/3072/4096-bit)</td></tr>
      <tr><td>Server signing keys</td><td>Ed25519 (RFC 8032), ECDSA P-256 (RFC 6979 deterministic) via PKCS#8 or SEC1 PEM</td></tr>
      <tr><td>Extensions &amp; lifecycle</td><td>SNI, ALPN (<code>h2</code>, <code>http/1.1</code>), <code>HelloRetryRequest</code> + cookies, mutual TLS (mTLS), 1-RTT PSK resumption, post-handshake <code>KeyUpdate</code></td></tr>
      <tr><td>X.509</td><td>DER and PEM, ordered server and client chains, validity, CA and path length, key usage, leaf EKU and DNS names. No revocation checks or general path building.</td></tr>
      <tr><td>Not implemented</td><td>TLS 1.2 or older, 0-RTT early data, OCSP stapling / CRLs, renegotiation, compression</td></tr>
    </tbody>
  </table>
</div>

<h2>Live OpenSSL 4.1.0 interoperability matrix (13/13)</h2>
<p><code>scripts/test_openssl_interop.sh</code> runs thirteen live loopback handshakes against OpenSSL 4.1.0 in both directions:</p>
<ol>
  <li><code>rattle-tls</code> client to OpenSSL server: <code>TLS_CHACHA20_POLY1305_SHA256</code> (<code>0x1303</code>)</li>
  <li><code>rattle-tls</code> client to OpenSSL server: <code>TLS_AES_128_GCM_SHA256</code> (<code>0x1301</code>)</li>
  <li><code>rattle-tls</code> client to OpenSSL server: <code>TLS_AES_256_GCM_SHA384</code> (<code>0x1302</code>)</li>
  <li><code>rattle-tls</code> client to OpenSSL server: ALPN <code>h2</code> negotiation</li>
  <li><code>rattle-tls</code> client to OpenSSL server: <code>HelloRetryRequest</code> forced onto <code>P-256</code></li>
  <li><code>rattle-tls</code> client to OpenSSL server: fail-closed rejection of untrusted self-signed cert</li>
  <li><code>rattle-tls</code> client to OpenSSL server: mutual TLS (client auth accepted)</li>
  <li><code>rattle-tls</code> client to OpenSSL server: 1-RTT PSK session ticket resumption</li>
  <li>OpenSSL client to <code>rattle-tls</code> server: Ed25519 certificate</li>
  <li>OpenSSL client to <code>rattle-tls</code> server: ECDSA P-256 certificate (RFC 6979)</li>
  <li>OpenSSL client to <code>rattle-tls</code> server: mutual TLS (trusted client accepted, unauthenticated client rejected)</li>
  <li><code>rattle-tls</code> client to OpenSSL server: hybrid post-quantum <code>X25519MLKEM768</code></li>
  <li>OpenSSL client to <code>rattle-tls</code> server: hybrid post-quantum <code>X25519MLKEM768</code></li>
</ol>

<h2>Live public HTTPS targets</h2>
<p><code>tests/test_pq_and_sync.rt --live</code> and <code>examples/tls_client</code> verify live public HTTPS handshakes and HTTP 200 responses against <code>example.com</code> (<code>X25519MLKEM768</code>), <code>maraca.dev</code> (<code>X25519MLKEM768</code>), and <code>api.github.com</code> (<code>X25519</code>) using both the async and sync APIs.</p>
""",
    )

    pages["manual/vulnerabilities.html"] = render_manual_page(
        "manual/vulnerabilities.html",
        "4. Vulnerabilities Prevented",
        "Protocol and implementation bug classes eliminated by design, plus honest scope limits.",
        "security",
        """
<h2>Memory safety and zero C parser surface</h2>
<p>Every ASN.1 DER decoder, TLS record parser, key schedule, and cryptographic primitive is written in pure Rattle with zero C code, zero FFI bindings, and zero <code>unsafe</code> pinning. Heartbleed-style buffer over-reads, uninitialized memory disclosure, and manual pointer arithmetic bugs in wire parsers are eliminated at compile time.</p>

<h2>Protocol bug classes eliminated</h2>
<ul>
  <li><strong>Version downgrade and legacy attacks (POODLE, BEAST, Lucky13, ROBOT, FREAK, Logjam)</strong>: SSL and TLS 1.0/1.1/1.2, CBC cipher suites, RSA key exchange, and finite-field DHE are completely absent.</li>
  <li><strong>State-machine confusion (earlyccs, skipping <code>Finished</code>, second HRR loops)</strong>: handshake transitions are governed by AnTT-proved <code>#![total]</code> state machines; application plaintext before <code>Connected</code> or after <code>Closed</code> is mathematically unreachable in the proved kernel.</li>
  <li><strong>AEAD nonce reuse by wraparound</strong>: 64-bit record sequence counters saturate and close the session before wrapping back to zero.</li>
  <li><strong>Certificate SPKI spoofing</strong>: <code>extract_ed25519_spki_pubkey</code> parses strict ASN.1 DER <code>Certificate -&gt; TBSCertificate -&gt; SubjectPublicKeyInfo</code> rather than scanning raw bytes, preventing an attacker from embedding an Ed25519 SPKI byte sequence inside a Subject CN field.</li>
  <li><strong>Overbroad wildcard certificates</strong>: RFC 6125 matching rejects two-label TLD wildcards (such as <code>*.com</code>), partial-label wildcards, and multi-label wildcard spans.</li>
  <li><strong>Small-subgroup X25519 shared secrets</strong>: RFC 7748 section 6.1 all-zero shared secrets are rejected in constant time.</li>
  <li><strong>Invalid ML-KEM-768 encapsulation keys</strong>: coefficient decoding strictly enforces <code>&lt; 3329</code> per FIPS 203, and decapsulation uses branchless implicit rejection via <code>mlkem_ct_select_32</code>.</li>
</ul>

<h2>Constant-time discipline and scope limits</h2>
<p><code>scripts/check_ct_asm.py</code> checks conditional branch patterns and counts recognized fixed-loop branches in 14 selected helpers in ARM64 probe binaries on macOS and Linux. It does not track secret data flow or prove constant-time execution of an algorithm.</p>

<div class="callout"><p><strong>Honest boundary:</strong> Disassembly inspection catches compiler-introduced branches, but it is not a formal hardware timing proof against CPU microarchitectural side channels, nor is it a substitute for an independent third-party human cryptographic audit.</p></div>
""",
    )

    pages["manual/providers.html"] = render_manual_page(
        "manual/providers.html",
        "5. Providers & Verifiers",
        "Customize cipher policy with CryptoProvider and plug in custom certificate trust checks with ServerCertVerifier.",
        "manual",
        f"""
<h2>Selecting a CryptoProvider</h2>
<p><code>CryptoProvider</code> lets applications choose a cipher and key-exchange policy without rewriting handshake code:</p>
<div class="table-scroll">
  <table>
    <thead><tr><th>Constructor</th><th>Ciphers</th><th>Hybrid PQ (<code>X25519MLKEM768</code>)</th></tr></thead>
    <tbody>
      <tr><td><code>CryptoProvider::default_provider()</code></td><td><code>0x1301</code>, <code>0x1302</code>, <code>0x1303</code></td><td>Enabled (with 1-RTT X25519 fallback)</td></tr>
      <tr><td><code>CryptoProvider::classical_provider()</code></td><td><code>0x1301</code>, <code>0x1302</code>, <code>0x1303</code></td><td>Disabled (classical X25519 / P-256 only)</td></tr>
      <tr><td><code>CryptoProvider::aes_gcm_only_provider()</code></td><td><code>0x1301</code>, <code>0x1302</code></td><td>Enabled</td></tr>
    </tbody>
  </table>
</div>
{code_block("""use rattle_tls::{ClientConfig, CryptoProvider};

let cfg = ClientConfig::new("example.com")?
    .with_crypto_provider(CryptoProvider::classical_provider());""", filename="provider_policy.rt")}

<h2>Plugging in a ServerCertVerifier</h2>
<p>By default, clients verify server chains with <code>WebPkiServerVerifier</code> against OS roots (or a custom <code>RootCertStore</code>). For certificate pinning or internal trust logic, implement <code>ServerCertVerifier</code> or use the built-in <code>PinnedCertVerifier</code>:</p>
{code_block("""use rattle_tls::{ClientConfig, PinnedCertVerifier};
use rattle_tls_crypto::sha256;
use std::sync::Arc;

let expected_leaf_sha256: [u8; 32] = sha256(leaf_cert_der);
let verifier = Arc::new(PinnedCertVerifier::new(expected_leaf_sha256));

let cfg = ClientConfig::new("internal.service")?
    .with_cert_verifier(verifier);""", filename="pinned_verifier.rt")}

<p>The <code>ServerCertVerifier</code> trait uses plain synchronous methods (no <code>async fn</code> in traits) so it works identically in both async <code>TlsStream&lt;S&gt;</code> and blocking <code>rattle_tls::sync::TlsStream</code>, and remains compatible with AnTT verification.</p>
""",
    )

    pages["manual/claims.html"] = render_manual_page(
        "manual/claims.html",
        "6. Proofs & Claims Table",
        "What AnTT checks, what the tests exercise and which assumptions remain.",
        "claims",
        f"""
<h2>Claims table</h2>
<p>Linux CI checks the contracts in the production <code>core</code>, <code>crypto</code>, <code>sig</code> and <code>x509</code> crates. For example, the handshake transitions have their own postconditions in <code>core/src/fsm.rt</code>. The three kernels below are separate programs. Their proofs do not cover the TLS transport or establish SHA-256 equivalence. The standalone maths in <code>specs/</code> is checked separately.</p>
<div class="table-scroll">
  <table>
    <thead><tr><th>Component</th><th>Claim</th><th>Status</th><th>Evidence</th></tr></thead>
    <tbody>
      <tr><td>core kernel</td><td>No plaintext before <code>Connected</code> or after <code>Closed</code>; TLS 1.3 only; fatal alerts close; 64-bit nonce non-wrap; record bounds; ALPN and two-suite cipher intersection</td><td><strong>Kernel proof</strong></td><td><code>verify_tls_core.rt</code> (<code>0 axioms</code>, <code>0 holes</code>, 3 targets, 8 negative mutations)</td></tr>
      <tr><td>advanced kernel</td><td>At-most-once HRR; cipher-to-hash binding; mTLS client cert + CV + Finished gating; PSK lifetime &amp; binder checks; X.509 <code>KeyUsage</code>/<code>EKU</code></td><td><strong>Kernel proof</strong></td><td><code>verify_tls_advanced.rt</code> (<code>0 axioms</code>, <code>0 holes</code>, 3 targets, 6 negative mutations)</td></tr>
      <tr><td>x509 kernel</td><td>Non-empty bounded chains, validity window, CA intermediate requirement, RFC 6125 TLD wildcard rejection, <code>KeyUpdate</code> seq reset</td><td><strong>Kernel proof</strong></td><td><code>verify_x509.rt</code> (<code>0 axioms</code>, <code>0 holes</code>, 3 targets, 5 negative mutations)</td></tr>
      <tr><td><code>crates/wire</code></td><td><code>is_hrr_random</code> does not panic</td><td><strong>Compiler annotation</strong></td><td><code>#[never_panics]</code> on that function, not the whole parser</td></tr>
      <tr><td><code>crates/crypto</code></td><td>SHA-256 terminates and equals its model. FIPS 180-4 covers messages shorter than 2<sup>61</sup> bytes.</td><td><strong>Production library proof</strong></td><td><code>scripts/prove_crypto.py --negative</code> checks eleven refusals and restoration</td></tr>
      <tr><td><code>crates/crypto</code></td><td>X25519 returns the modeled bytes. Public keys use base 9. Checked exchange rejects all-zero results and preserves other results.</td><td><strong>Partial correctness</strong> against a fixed-width model, not field equivalence or termination</td><td>Five additional proof refusals; RFC 7748 runtime vectors</td></tr>
      <tr><td><code>crates/mlkem</code></td><td>Key generation output lengths and rejection of wrong-length inputs on return</td><td><strong>Partial correctness</strong>, not totality, panic freedom or FIPS 203 equivalence</td><td><code>scripts/check_hybrid_share.sh</code> checks library proofs, consumer policy and runtime exchange separately</td></tr>
      <tr><td>14 secret-handling helpers</td><td>Branch patterns and limits on the number of recognized fixed-loop branches, not a secret-flow or timing proof</td><td><strong>ARM64 disassembly heuristic</strong></td><td><code>scripts/check_ct_asm.py</code> on <code>arm64-macos</code> and <code>aarch64-linux</code></td></tr>
      <tr><td>Wire interoperability</td><td>13/13 OpenSSL 4.1.0 scenarios + live public HTTPS (async &amp; sync)</td><td><strong>Tested</strong></td><td><code>scripts/test_openssl_interop.sh</code> + <code>tests/test_pq_and_sync.rt --live</code></td></tr>
      <tr><td>Adversarial code review</td><td>Multi-round review (<code>DeepSeek-V4.1-Flash-1214-Uncensored</code>)</td><td><strong>AI-assisted (not human-audited)</strong></td><td><a href="https://github.com/danieljohnmorris/rattle-tls/blob/main/docs/security-audit-deepseek.md">Audit report</a></td></tr>
      <tr><td>OS CSPRNG, OS roots, sockets, compiler, CPU</td><td>Randomness quality, CA store integrity, kernel networking, codegen, microarchitecture</td><td><strong>Assumed (TCB)</strong></td><td>Outside AnTT and disassembly scope</td></tr>
    </tbody>
  </table>
</div>

<h2>Reproducing the checks</h2>
<p>Start with the <a href="https://github.com/danieljohnmorris/rattle-tls/blob/main/CONTRIBUTING.md">Linux setup and proof commands</a>. For the published refusal and the separate source runtime check, see the <a href="{MLKEM_GUIDE}">ML-KEM consumer</a>. The maintainer commands below use the separate macOS compiler fork and local transport build.</p>
{code_block("""python3 scripts/ci_check.py
python3 scripts/prove.py --suite all --target arm64-macos --negative
python3 scripts/prove.py --suite all --target aarch64-linux
python3 scripts/prove.py --suite all --target x86_64-linux
python3 scripts/build.py tests/ct_asm_probe.rt --target arm64-macos -o build/ct_asm_probe-arm64-macos
python3 scripts/check_ct_asm.py build/ct_asm_probe-arm64-macos
bash scripts/test_openssl_interop.sh build/tls_interop-arm64-macos""", lang="sh")}
""",
    )

    pages["manual/porting.html"] = render_manual_page(
        "manual/porting.html",
        "7. Comparisons & Benchmarking",
        "How rattle-tls compares to rustls and other Rattle libraries, and how to measure handshake and record throughput.",
        "manual",
        f"""
<h2>Comparison with rustls and Go crypto/tls</h2>
<div class="table-scroll">
  <table>
    <thead><tr><th>Dimension</th><th>rattle-tls 0.5.0</th><th>rustls (Rust)</th><th>Go crypto/tls</th></tr></thead>
    <tbody>
      <tr><td>Implementation</td><td>Pure Rattle (zero C, zero asm)</td><td>Rust + <code>aws-lc-rs</code> / <code>ring</code> (C/asm)</td><td>Go + hand-written assembly crypto</td></tr>
      <tr><td>TLS versions</td><td>TLS 1.3 only</td><td>TLS 1.2 and 1.3</td><td>TLS 1.0 to 1.3 (1.2+ default)</td></tr>
      <tr><td>Post-quantum hybrid</td><td><code>X25519MLKEM768</code> (default on)</td><td><code>X25519MLKEM768</code></td><td><code>X25519MLKEM768</code></td></tr>
      <tr><td>Formal protocol proofs</td><td>3 AnTT kernels (<code>0 axioms</code>, <code>0 holes</code>)</td><td>Extensive fuzzing and testing</td><td>Extensive fuzzing and testing</td></tr>
      <tr><td>Hardware crypto acceleration</td><td>Not yet (pure software Rattle)</td><td>AES-NI, ARMv8 Crypto, AVX2</td><td>AES-NI, ARMv8 Crypto, AVX2</td></tr>
      <tr><td>Human crypto audit</td><td>None yet</td><td>Multiple independent audits</td><td>Widely audited and deployed</td></tr>
    </tbody>
  </table>
</div>

<h2>Other Rattle libraries</h2>
<ul>
  <li><code>apenugon/tls13</code>: synchronous pure-Rattle TLS 1.3 client with a minimal API.</li>
  <li><code>openssl-rattle</code>: C FFI bindings to OpenSSL when you need TLS 1.2 or hardware-accelerated libcrypto.</li>
  <li><code>rattle_noise</code>: Noise protocol transport for peer-to-peer protocols that do not use X.509 or TLS.</li>
</ul>

<h2>Benchmarking notes</h2>
<p>Always build with <code>--o3</code> when measuring TLS latency or throughput. Unoptimized debug builds run pure-software algebraic AES S-boxes and CIOS Montgomery arithmetic roughly 5x to 15x slower than <code>-O3</code> builds. Because <code>rattle-tls</code> has no hardware AES intrinsics yet, <code>ChaCha20-Poly1305</code> (<code>0x1303</code>) is faster than software <code>AES-GCM</code> for large bulk transfers.</p>
{code_block("""python3 scripts/build.py examples/tls_client/src/main.rt \\
  --target arm64-macos --o3 -o build/tls_client-arm64-macos-o3
time ./build/tls_client-arm64-macos-o3 example.com 443 --path /""", lang="sh")}
""",
    )

    return pages


def build_redirect(target: str, title: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="refresh" content="0; url={target}">
  <link rel="canonical" href="{target}">
  <title>Redirecting to {html.escape(title)} | rattle-tls</title>
</head>
<body>
  <p>Redirecting to <a href="{target}">{target}</a>...</p>
</body>
</html>
"""


def build_proof_widget() -> str:
    bug = load_rejected_bug(ROOT)
    contract_code = code_block(
        """#![total]

pub fn can_exchange_app_data(role: u8, state: u8) -> u8
    requires valid { (role ≤ 1) × (state ≤ 7) }
    ensures is_bool { result ≤ 1 }
    ensures client_exact { (role ≡ 0) → ((result ≡ 1) ↔ (state ≡ 6)) }
    ensures server_exact { (role ≡ 1) → ((result ≡ 1) ↔ (state ≡ 2)) }
{
    if role == ROLE_CLIENT {
        if state == C_CONNECTED { 1 } else { 0 }
    } else if state == S_CONNECTED {
        1
    } else {
        0
    }
}""",
        lang="rattle",
        filename=bug["source_file"],
    )
    diff_and_diag = (
        f"- {bug['original_line']}\n"
        f"+ {bug['mutated_line']}\n\n"
        + trim_compiler_output(bug["compiler_output"])
    )
    rejected_code = code_block(diff_and_diag, lang="diff", filename="rattle theorem (mutated)")
    return f"""<section class="section">
    <h2>Compile-time handshake contracts</h2>
    <p class="section-lead">In the standalone handshake kernel, the client may exchange application data only in <code>Connected</code>. Changing this guard leaves a proof obligation open. The production library has its own contract check.</p>
    <div class="proof-tabs" role="tablist" aria-label="Verified contract versus injected bug">
      <button type="button" class="proof-tab is-active" role="tab" aria-selected="true" data-proof-tab="verified">Verified contract</button>
      <button type="button" class="proof-tab" role="tab" aria-selected="false" data-proof-tab="bug">Inject a 1-line bug</button>
    </div>
    <div class="proof-panel is-active" data-proof-panel="verified">
      <p class="proof-meta">Checked by <a href="https://github.com/danieljohnmorris/rattle-tls/blob/main/{bug['proof_file']}"><code>{bug['proof_file']}</code></a> (<code>0 axioms</code>, <code>0 holes</code> across all three targets). <a href="manual/claims.html">Read the full Claims Table &rarr;</a></p>
      {contract_code}
    </div>
    <div class="proof-panel" data-proof-panel="bug">
      <p class="proof-meta">Mutation <code>{html.escape(bug['mutation_id'])}</code> permits application plaintext while still in <code>C_WAIT_FIN</code>. Verbatim AnTT compiler rejection:</p>
      {rejected_code}
    </div>
  </section>"""


def build_api_page(crate_apis: list[dict]) -> str:
    total = sum(len(c["items"]) for c in crate_apis)
    chunks: list[str] = [
        f"<p>Generated directly from <code>pub</code> items, doc comments, and contract clauses across all {len(crate_apis)} crates ({total} documented public symbols). Press <code>&#8984;K</code> or <code>Ctrl+K</code> from any page to search symbols.</p>"
    ]
    for c in crate_apis:
        cname = c["crate"]
        items = c["items"]
        cid = slugify(cname)
        chunks.append(f'<div class="api-crate-head"><h2 id="{cid}">{html.escape(cname)}</h2><span class="api-count">{len(items)} public items</span></div>')
        for it in items:
            badges = f'<span class="api-kind">{html.escape(it["kind"])}</span>'
            if it["never_panics"]:
                badges += '<span class="api-badge-proof">#[never_panics]</span>'
            elif it["contracts"]:
                badges += '<span class="api-badge-proof">requires/ensures</span>'
            sig_html = highlight_rattle(it["signature"])
            doc_html = ""
            if it["doc"]:
                rendered_doc = re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(it["doc"]))
                doc_html = f'<p class="api-doc">{rendered_doc}</p>'
            contracts_html = ""
            if it["contracts"]:
                c_txt = "\n".join(it["contracts"])
                contracts_html = f'<pre class="api-contracts"><code class="language-rattle">{highlight_rattle(c_txt)}</code></pre>'
            chunks.append(
                f'<div class="api-item" id="{html.escape(it["slug"])}">'
                f'<div class="api-item-head">{badges}'
                f'<a class="api-name" href="#{html.escape(it["slug"])}">{html.escape(it["name"])}</a>'
                f'<span class="api-loc">{html.escape(it["file"])}:{it["line"]}</span></div>'
                f'<pre class="api-sig"><code class="language-rattle">{sig_html}</code></pre>'
                f'{doc_html}{contracts_html}</div>'
            )
    return render_manual_page(
        "api.html",
        "API Reference",
        "Public structs, traits, enums, and functions extracted directly from the rattle-tls source crates.",
        "api",
        "\n".join(chunks),
    )


def build_search_index(crate_apis: list[dict]) -> list[dict]:
    entries: list[dict] = []
    for href, label in MANUAL_CHAPTERS:
        entries.append({"kind": "page", "title": label, "meta": "Manual", "href": href, "text": label})
    entries.append({"kind": "page", "title": "API Reference", "meta": "Reference", "href": "api.html", "text": "API reference public structs functions"})
    for c in crate_apis:
        cname = c["crate"]
        for it in c["items"]:
            entries.append({
                "kind": "api",
                "title": f"{cname}::{it['name']}",
                "meta": f"{it['kind']} in {it['file']}",
                "href": f"api.html#{it['slug']}",
                "text": f"{it['signature']} {it['doc']}",
            })
    return entries


def main() -> None:
    (SITE / "manual").mkdir(parents=True, exist_ok=True)
    (SITE / "assets").mkdir(parents=True, exist_ok=True)

    crate_apis = parse_crate_apis(ROOT, CRATE_ORDER)
    search_index = build_search_index(crate_apis)

    outputs: dict[str, str] = {
        "styles.css": STYLES_CSS + "\n" + SYNTAX_CSS,
        "app.js": APP_JS.replace("})();", SEARCH_AND_PROOF_JS + "\n})();"),
        "index.html": build_index(),
        "api.html": build_api_page(crate_apis),
        "guide.html": build_redirect("manual/index.html", "Getting Started"),
        "proofs.html": build_redirect("manual/claims.html", "Proofs and Claims Table"),
        "security.html": build_redirect("manual/vulnerabilities.html", "Vulnerabilities Prevented"),
        "search-index.json": json.dumps(search_index, indent=2) + "\n",
    }
    outputs.update(build_manual_pages())

    for rel, content in outputs.items():
        path = SITE / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    sym_count = sum(len(c["items"]) for c in crate_apis)
    print(f"Generated {len(outputs)} files under {SITE} ({sym_count} API symbols indexed)")


if __name__ == "__main__":
    main()
