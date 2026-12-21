(function () {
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

})();
