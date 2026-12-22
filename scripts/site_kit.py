#!/usr/bin/env python3
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
"""Build-time Rattle/AnTT syntax highlighter, .rt public API parser, and search-index generator."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

RATTLE_KEYWORDS = {
    "as", "async", "await", "break", "const", "continue", "crate", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match",
    "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static",
    "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while",
}

PROOF_KEYWORDS = {
    "requires", "ensures", "invariant", "decreases", "ghost", "pin", "specs",
    "theorem", "lemma", "proof", "unfolding", "grind_qf", "default_tactic",
}

RATTLE_TYPES = {
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128",
    "isize", "bool", "char", "str", "String", "Vec", "Option", "Result", "Arc",
    "Box", "Mutex", "Poll", "Context", "Future", "Waker", "Task", "Pin",
}

RATTLE_TOKEN_RE = re.compile(
    r"(?P<comment>//[^\n]*)"
    r"|(?P<attr>#!?\[[^\]]+\])"
    r"|(?P<bstr>b\"(?:\\.|[^\"\\])*\")"
    r"|(?P<str>\"(?:\\.|[^\"\\])*\")"
    r"|(?P<bchar>b'(?:\\.|[^'\\])')"
    r"|(?P<life>'[A-Za-z_][A-Za-z0-9_]*\b)"
    r"|(?P<proofop>[≡→↔≤≥×¬⊎⟦⟧⊢ℕ])"
    r"|(?P<num>\b0x[0-9a-fA-F_]+(?:[ui](?:8|16|32|64|128|size))?|\b[0-9][0-9_]*(?:[ui](?:8|16|32|64|128|size))?\b)"
    r"|(?P<macro>\b[a-z_][a-z0-9_]*!)"
    r"|(?P<ident>\b[A-Za-z_][A-Za-z0-9_]*\b)"
)

SHELL_TOKEN_RE = re.compile(
    r"(?P<comment>#[^\n]*)"
    r"|(?P<str>\"(?:\\.|[^\"\\])*\"|'[^']*')"
    r"|(?P<flag>(?<!\S)--?[A-Za-z0-9][A-Za-z0-9_-]*)"
    r"|(?P<cmd>(?:^|(?<=&& )|(?<=; ))[A-Za-z0-9_./-]+)"
)


def highlight_rattle(code: str) -> str:
    out: list[str] = []
    pos = 0
    for m in RATTLE_TOKEN_RE.finditer(code):
        if m.start() > pos:
            out.append(html.escape(code[pos:m.start()]))
        kind = m.lastgroup
        tok = m.group(0)
        esc = html.escape(tok)
        if kind == "comment":
            out.append(f'<span class="tok-comment">{esc}</span>')
        elif kind == "attr":
            if any(k in tok for k in ("total", "partial", "unconfined", "never_panics", "default_in_dyn")):
                out.append(f'<span class="tok-proof-attr">{esc}</span>')
            else:
                out.append(f'<span class="tok-attr">{esc}</span>')
        elif kind in ("str", "bstr", "bchar"):
            out.append(f'<span class="tok-string">{esc}</span>')
        elif kind == "life":
            out.append(f'<span class="tok-life">{esc}</span>')
        elif kind == "proofop":
            out.append(f'<span class="tok-proof">{esc}</span>')
        elif kind == "num":
            out.append(f'<span class="tok-number">{esc}</span>')
        elif kind == "macro":
            out.append(f'<span class="tok-macro">{esc}</span>')
        elif kind == "ident":
            if tok in PROOF_KEYWORDS:
                out.append(f'<span class="tok-proof">{esc}</span>')
            elif tok in RATTLE_KEYWORDS:
                out.append(f'<span class="tok-kw">{esc}</span>')
            elif tok in RATTLE_TYPES or (tok[0].isupper() and any(c.islower() for c in tok)):
                out.append(f'<span class="tok-type">{esc}</span>')
            elif tok.isupper() and len(tok) >= 2:
                out.append(f'<span class="tok-const">{esc}</span>')
            else:
                nxt = code[m.end():m.end() + 1]
                if nxt == "(":
                    out.append(f'<span class="tok-fn">{esc}</span>')
                else:
                    out.append(esc)
        pos = m.end()
    if pos < len(code):
        out.append(html.escape(code[pos:]))
    return "".join(out)


def highlight_shell(code: str) -> str:
    lines_out: list[str] = []
    for line in code.splitlines():
        if line.lstrip().startswith("#"):
            lines_out.append(f'<span class="tok-comment">{html.escape(line)}</span>')
            continue
        out: list[str] = []
        pos = 0
        for m in SHELL_TOKEN_RE.finditer(line):
            if m.start() > pos:
                out.append(html.escape(line[pos:m.start()]))
            kind = m.lastgroup
            esc = html.escape(m.group(0))
            if kind == "comment":
                out.append(f'<span class="tok-comment">{esc}</span>')
            elif kind == "str":
                out.append(f'<span class="tok-string">{esc}</span>')
            elif kind == "flag":
                out.append(f'<span class="tok-attr">{esc}</span>')
            elif kind == "cmd":
                out.append(f'<span class="tok-fn">{esc}</span>')
            pos = m.end()
        if pos < len(line):
            out.append(html.escape(line[pos:]))
        lines_out.append("".join(out))
    return "\n".join(lines_out)


def highlight_diff(code: str) -> str:
    lines_out: list[str] = []
    for line in code.splitlines():
        esc = html.escape(line)
        if line.startswith("-") and not line.startswith("---"):
            lines_out.append(f'<span class="tok-del">{esc}</span>')
        elif line.startswith("+") and not line.startswith("+++"):
            lines_out.append(f'<span class="tok-add">{esc}</span>')
        elif line.startswith("error:") or "goal " in line or "RuntimeError:" in line:
            lines_out.append(f'<span class="tok-err">{esc}</span>')
        elif line.startswith("  -->") or line.startswith("[prove]"):
            lines_out.append(f'<span class="tok-comment">{esc}</span>')
        else:
            lines_out.append(esc)
    return "\n".join(lines_out)


def highlight_code(code: str, lang: str) -> tuple[str, str]:
    clean = code.strip("\n")
    norm = lang.lower()
    if norm in ("rust", "rattle", "rt", "antt"):
        return highlight_rattle(clean), "language-rattle"
    if norm in ("sh", "bash", "shell"):
        return highlight_shell(clean), "language-sh"
    if norm in ("diff", "diagnostic"):
        return highlight_diff(clean), "language-diff"
    return html.escape(clean), f"language-{html.escape(norm)}"


def render_code_block(code: str, lang: str = "rattle", filename: str = "") -> str:
    highlighted, cls = highlight_code(code, lang)
    label_txt = filename if filename else ("rattle" if lang in ("rust", "rattle", "rt") else lang)
    label = f'<span class="code-file">{html.escape(label_txt)}</span>'
    return (
        '<div class="code-wrap">'
        f'<div class="code-bar">{label}'
        '<button type="button" class="copy-btn" data-copy-code aria-label="Copy code">Copy</button>'
        "</div>"
        f'<pre><code class="{cls}">{highlighted}</code></pre>'
        "</div>"
    )


PUB_ITEM_RE = re.compile(
    r"^(?P<indent>[ \t]*)pub\s+"
    r"(?:(?P<async>async\s+))?"
    r"(?P<kind>fn|struct|enum|trait|const|type)\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)


def parse_crate_apis(repo_root: Path, crate_order: list[tuple[str, str]]) -> list[dict]:
    """Scan crates/*/src/**/*.rt for public items, doc comments, and proof attributes/clauses."""
    crates_out: list[dict] = []
    for folder, crate_name in crate_order:
        src_dir = repo_root / "crates" / folder / "src"
        if not src_dir.exists():
            continue
        items: list[dict] = []
        seen: set[tuple[str, str, str]] = set()
        # X.509 selectively re-exports items from its public modules.
        exports = {}
        if folder == "x509":
            lib = (src_dir / "lib.rt").read_text(encoding="utf-8")
            for module, names in re.findall(r"pub use (\w+)::\{([^}]+)\};", lib):
                exports[module] = set(re.findall(r"\w+", names))
        for rt_file in sorted(src_dir.rglob("*.rt")):
            rel_file = str(rt_file.relative_to(repo_root))
            lines = rt_file.read_text(encoding="utf-8").splitlines()
            doc_buf: list[str] = []
            attr_buf: list[str] = []
            current_impl = ""
            i = 0
            while i < len(lines):
                raw = lines[i]
                st = raw.strip()
                if st.startswith("///"):
                    doc_buf.append(st[3:].strip())
                    i += 1
                    continue
                if st.startswith("#[") and "fn " not in st:
                    attr_buf.append(st)
                    i += 1
                    continue
                if st.startswith("impl") and "{" in st:
                    m_impl = re.search(r"impl(?:<[^>]+>)?\s+(?:[A-Za-z0-9_:<>]+\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)", st)
                    if m_impl:
                        current_impl = m_impl.group(1)
                    doc_buf = []
                    attr_buf = []
                    i += 1
                    continue
                if raw == "}":
                    current_impl = ""
                    doc_buf = []
                    attr_buf = []
                    i += 1
                    continue

                # Handle inline `#[partial] pub fn ...`
                scan_line = raw
                inline_attrs = re.findall(r"#\[[^\]]+\]", st)
                if inline_attrs and "pub " in st:
                    scan_line = re.sub(r"#\[[^\]]+\]\s*", "", raw)
                    attr_buf.extend(inline_attrs)

                m = PUB_ITEM_RE.match(scan_line)
                if m:
                    indent = len(m.group("indent"))
                    kind = m.group("kind")
                    name = m.group("name")
                    owner = current_impl if (indent > 0 and kind == "fn" and current_impl) else ""
                    display_name = f"{owner}::{name}" if owner else name
                    if rt_file.stem in exports and (owner or name) not in exports[rt_file.stem]:
                        display_name = f"{rt_file.stem}::{display_name}"

                    # Capture full signature up to `{` or `;` plus requires/ensures lines
                    sig_lines = [scan_line.strip()]
                    j = i + 1
                    while j < len(lines) and "{" not in sig_lines[-1] and not sig_lines[-1].endswith(";") and len(sig_lines) < 12:
                        nxt = lines[j].strip()
                        if nxt.startswith(("{", "requires ", "ensures ")):
                            break
                        sig_lines.append(nxt)
                        if "{" in nxt or nxt.endswith(";"):
                            break
                        j += 1
                    # Also look ahead for requires/ensures clauses right after signature
                    contracts: list[str] = []
                    while j < len(lines) and len(contracts) < 8:
                        nxt = lines[j].strip()
                        if nxt.startswith(("requires ", "ensures ")):
                            contracts.append(nxt)
                            j += 1
                        else:
                            break

                    sig = " ".join(sig_lines)
                    if kind == "fn":
                        inline = re.match(r"^([^{}]+?)\s+((?:ensures|requires)\s+\{[^{}]*\})", sig)
                        if inline:
                            sig = inline.group(1)
                            contracts.insert(0, inline.group(2))
                        contracts = [re.sub(r"\}\s+\{$", "}", clause) for clause in contracts]
                    if "{" in sig and kind in ("fn", "struct", "enum", "trait"):
                        sig = sig.split("{", 1)[0].strip()
                    sig = re.sub(r"\s+", " ", sig)

                    never_panics = any("never_panics" in a for a in attr_buf)
                    has_contract = bool(contracts) or never_panics
                    key = (crate_name, kind, display_name)
                    raw_doc = " ".join(doc_buf).strip()
                    raw_doc = re.sub(r"(\d)\s*[\u2013\u2014]\s*(\d)", r"\1-\2", raw_doc)
                    raw_doc = re.sub(r"\s*[\u2013\u2014]\s*", "; ", raw_doc)
                    if key not in seen:
                        seen.add(key)
                        slug = re.sub(r"[^a-z0-9]+", "-", f"{crate_name}-{display_name}".lower()).strip("-")
                        items.append({
                            "crate": crate_name,
                            "kind": kind,
                            "name": display_name,
                            "slug": slug,
                            "signature": sig,
                            "doc": raw_doc,
                            "attrs": list(dict.fromkeys(attr_buf)),
                            "contracts": contracts,
                            "never_panics": never_panics,
                            "has_contract": has_contract,
                            "file": rel_file,
                            "line": i + 1,
                        })
                    doc_buf = []
                    attr_buf = []
                    i = max(i + 1, j)
                    continue

                if st != "":
                    doc_buf = []
                    attr_buf = []
                i += 1
        crates_out.append({"crate": crate_name, "folder": folder, "items": items})
    return crates_out


def load_rejected_bug(repo_root: Path) -> dict:
    p = repo_root / "docs" / "rejected-bug-example.json"
    return json.loads(p.read_text(encoding="utf-8"))


def trim_compiler_output(raw: str) -> str:
    """Keep the exact verbatim AnTT diagnostic up to 'found 1 error' (omit local Python traceback)."""
    lines = raw.splitlines()
    kept: list[str] = []
    for ln in lines:
        if ln.startswith("Traceback (most recent call last):"):
            break
        kept.append(ln.replace("/private<tmp>/mut.rt", "verify_mutated.rt"))
    kept.append("-> rattle theorem exited with code 1 (0 binary bytes emitted)")
    return "\n".join(kept)


SYNTAX_CSS = """
/* Build-time Rattle + AnTT syntax highlighting tokens (WCAG AA light & dark) */
.tok-kw { color: #1d4ed8; font-weight: 500; }
.tok-type { color: #0f766e; }
.tok-fn { color: #6d28d9; }
.tok-string { color: #b45309; }
.tok-number { color: #0369a1; }
.tok-const { color: #9a3412; }
.tok-macro { color: #7c3aed; }
.tok-life { color: #be123c; }
.tok-comment { color: #64748b; font-style: italic; }
.tok-attr { color: #475569; }
.tok-proof { color: #9333ea; font-weight: 600; }
.tok-proof-attr { color: #7e22ce; font-weight: 600; }
.tok-del { display: block; background: rgba(220, 38, 38, 0.12); color: #991b1b; padding: 0 4px; border-radius: 3px; }
.tok-add { display: block; background: rgba(22, 163, 74, 0.12); color: #166534; padding: 0 4px; border-radius: 3px; }
.tok-err { color: #b91c1c; font-weight: 600; }

[data-theme="dark"] .tok-kw { color: #93c5fd; }
[data-theme="dark"] .tok-type { color: #5eead4; }
[data-theme="dark"] .tok-fn { color: #c4b5fd; }
[data-theme="dark"] .tok-string { color: #fcd34d; }
[data-theme="dark"] .tok-number { color: #7dd3fc; }
[data-theme="dark"] .tok-const { color: #fdba74; }
[data-theme="dark"] .tok-macro { color: #d8b4fe; }
[data-theme="dark"] .tok-life { color: #fda4af; }
[data-theme="dark"] .tok-comment { color: #94a3b8; }
[data-theme="dark"] .tok-attr { color: #cbd5e1; }
[data-theme="dark"] .tok-proof { color: #e879f9; font-weight: 600; }
[data-theme="dark"] .tok-proof-attr { color: #f0abfc; font-weight: 600; }
[data-theme="dark"] .tok-del { background: rgba(239, 68, 68, 0.22); color: #fecaca; }
[data-theme="dark"] .tok-add { background: rgba(34, 197, 94, 0.2); color: #bbf7d0; }
[data-theme="dark"] .tok-err { color: #fca5a5; }

/* Verified Contract vs Inject Bug interactive widget */
.proof-tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.proof-tab {
  appearance: none;
  background: var(--bg);
  color: var(--ink-muted);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 7px 14px;
  font-family: inherit;
  font-size: 0.9rem;
  font-weight: 600;
  cursor: pointer;
}
.proof-tab:hover { color: var(--ink); border-color: var(--border-strong); }
.proof-tab.is-active { color: var(--accent); background: var(--accent-soft); border-color: var(--accent-border); }
.proof-panel { display: none; }
.proof-panel.is-active { display: block; }
.proof-meta { font-size: 0.9rem; color: var(--ink-muted); margin: 0 0 12px; }
.proof-meta a { color: var(--accent); }

/* API Reference items */
.api-crate-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  margin-top: 40px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
}
.api-crate-head h2 { margin: 0; border: 0; padding: 0; }
.api-count { font-size: 0.84rem; color: var(--ink-soft); font-family: var(--font-mono); }
.api-item {
  padding: 14px 0;
  border-bottom: 1px solid var(--border);
}
.api-item-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}
.api-kind {
  font-family: var(--font-mono);
  font-size: 0.74rem;
  font-weight: 600;
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  color: var(--ink-muted);
}
.api-badge-proof {
  font-family: var(--font-mono);
  font-size: 0.74rem;
  font-weight: 600;
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  color: var(--accent);
}
.api-name {
  font-family: var(--font-mono);
  font-weight: 600;
  font-size: 0.95rem;
  color: var(--ink);
  text-decoration: none;
}
.api-name:hover { color: var(--accent); text-decoration: underline; }
.api-loc { margin-left: auto; font-family: var(--font-mono); font-size: 0.78rem; color: var(--ink-soft); }
.api-sig {
  margin: 4px 0 6px;
  padding: 8px 12px;
  background: var(--bg-code);
  border: 1px solid var(--border);
  border-radius: 6px;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 0.83rem;
  line-height: 1.5;
}
.api-doc { margin: 6px 0 0; font-size: 0.92rem; color: var(--ink-muted); }
.api-contracts {
  margin: 8px 0 0;
  padding: 8px 12px;
  border-left: 3px solid var(--accent);
  background: var(--bg-subtle);
  font-family: var(--font-mono);
  font-size: 0.8rem;
  overflow-x: auto;
}

/* Search button & Cmd+K modal */
.search-trigger {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  background: var(--bg-subtle);
  color: var(--ink-muted);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 5px 10px;
  font-family: inherit;
  font-size: 0.84rem;
  cursor: pointer;
}
.search-trigger:hover { color: var(--ink); border-color: var(--border-strong); }
.search-kbd {
  font-family: var(--font-mono);
  font-size: 0.74rem;
  padding: 1px 5px;
  border: 1px solid var(--border);
  border-radius: 4px;
  background: var(--bg);
}

.search-backdrop {
  position: fixed;
  inset: 0;
  z-index: 500;
  background: rgba(15, 23, 42, 0.55);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: 72px 16px 24px;
}
.search-backdrop[hidden] { display: none; }
.search-dialog {
  width: 100%;
  max-width: 620px;
  background: var(--bg);
  border: 1px solid var(--border-strong);
  border-radius: 10px;
  overflow: hidden;
  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.25);
}
.search-input-row {
  display: flex;
  align-items: center;
  padding: 12px 14px;
  border-bottom: 1px solid var(--border);
  gap: 10px;
}
.search-input {
  flex: 1;
  border: 0;
  outline: 0;
  background: transparent;
  color: var(--ink);
  font-family: inherit;
  font-size: 1rem;
}
.search-results {
  max-height: 400px;
  overflow-y: auto;
  padding: 8px;
}
.search-hit {
  display: flex;
  flex-direction: column;
  padding: 9px 12px;
  border-radius: 6px;
  text-decoration: none;
  color: var(--ink);
}
.search-hit:hover, .search-hit:focus { background: var(--accent-soft); outline: none; }
.search-hit-title { font-weight: 600; font-size: 0.93rem; }
.search-hit-meta { font-size: 0.8rem; color: var(--ink-soft); font-family: var(--font-mono); }
.search-empty { padding: 18px 12px; color: var(--ink-soft); font-size: 0.9rem; }
@media (max-width: 560px) { .search-kbd { display: none; } }
"""


SEARCH_AND_PROOF_JS = """
  var pTabs = document.querySelectorAll("[data-proof-tab]");
  var pPanels = document.querySelectorAll("[data-proof-panel]");
  pTabs.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var id = btn.getAttribute("data-proof-tab");
      pTabs.forEach(function (t) {
        var active = t.getAttribute("data-proof-tab") === id;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
      });
      pPanels.forEach(function (p) {
        p.classList.toggle("is-active", p.getAttribute("data-proof-panel") === id);
      });
    });
  });

  var searchBtn = document.getElementById("search-trigger");
  var backdrop = document.getElementById("search-backdrop");
  var input = document.getElementById("search-input");
  var resultsEl = document.getElementById("search-results");
  var closeBtn = document.getElementById("search-close");
  var indexData = null;

  function rootPrefix() {
    return (document.documentElement.getAttribute("data-root") || "");
  }

  function loadIndex(cb) {
    if (indexData) return cb(indexData);
    var inline = document.getElementById("search-index-inline");
    if (inline && inline.textContent) {
      try { indexData = JSON.parse(inline.textContent); return cb(indexData); } catch (e) {}
    }
    fetch(rootPrefix() + "search-index.json")
      .then(function (r) { return r.json(); })
      .then(function (d) { indexData = d; cb(d); })
      .catch(function () { indexData = []; cb([]); });
  }

  function renderHits(q) {
    if (!resultsEl) return;
    loadIndex(function (items) {
      var needle = (q || "").trim().toLowerCase();
      var matches = items.filter(function (it) {
        if (!needle) return it.kind === "page";
        return (it.title + " " + it.meta + " " + (it.text || "")).toLowerCase().indexOf(needle) !== -1;
      }).slice(0, 18);
      if (!matches.length) {
        resultsEl.innerHTML = '<div class="search-empty">No matching guides or symbols.</div>';
        return;
      }
      var p = rootPrefix();
      function esc(s) {
        return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
      }
      resultsEl.innerHTML = matches.map(function (it) {
        return '<a class="search-hit" href="' + p + it.href + '">' +
          '<span class="search-hit-title">' + esc(it.title) + '</span>' +
          '<span class="search-hit-meta">' + esc(it.meta) + '</span>' +
          '</a>';
      }).join("");
    });
  }

  function openSearch() {
    if (!backdrop) return;
    backdrop.removeAttribute("hidden");
    renderHits(input ? input.value : "");
    if (input) { input.focus(); input.select(); }
  }
  function closeSearch() {
    if (!backdrop) return;
    backdrop.setAttribute("hidden", "");
  }

  if (searchBtn) searchBtn.addEventListener("click", openSearch);
  if (closeBtn) closeBtn.addEventListener("click", closeSearch);
  if (backdrop) {
    backdrop.addEventListener("click", function (e) {
      if (e.target === backdrop) closeSearch();
    });
  }
  if (input) {
    input.addEventListener("input", function () { renderHits(input.value); });
  }
  document.addEventListener("keydown", function (e) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (backdrop && backdrop.hasAttribute("hidden")) openSearch(); else closeSearch();
    } else if (e.key === "Escape") {
      closeSearch();
    }
  });
"""
