/* Security assessment report — client behavior. No dependencies. Progressive:
   the report is fully readable with JS disabled; this adds filter/sort/theme,
   a live result count, clickable status readout, and an animated risk gauge. */
(function () {
  "use strict";

  /* ---- Theme toggle (persisted) ---- */
  var root = document.documentElement;
  var stored = null;
  try { stored = localStorage.getItem("rt-theme"); } catch (e) {}
  if (stored) root.setAttribute("data-theme", stored);

  function isDark() {
    return root.getAttribute("data-theme") === "dark" ||
      (!root.getAttribute("data-theme") &&
        window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  }
  var toggle = document.querySelector(".theme-toggle");
  if (toggle) {
    var syncToggle = function () { toggle.textContent = isDark() ? "☀ Light" : "☾ Dark"; };
    toggle.addEventListener("click", function () {
      var next = isDark() ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("rt-theme", next); } catch (e) {}
      syncToggle();
    });
    syncToggle();
  }

  /* ---- Risk gauge: drawn at its score in the markup; replayed from 0 here ---- */
  var reduce = !!window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var arc = document.getElementById("gauge-arc");
  if (arc && !reduce) {
    var finalArc = arc.getAttribute("stroke-dasharray");
    arc.style.transition = "none";
    arc.setAttribute("stroke-dasharray", "0 100");
    arc.getBoundingClientRect(); // commit the start value before animating
    arc.style.transition = "";
    arc.setAttribute("stroke-dasharray", finalArc);
  }

  function scrollToEl(el) {
    if (el) el.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
  }

  /* ---- Findings filter / search / sort ---- */
  var table = document.getElementById("findings-table");
  var searchBox = document.getElementById("finding-search");
  var emptyHint = document.getElementById("findings-empty");
  var countEl = document.getElementById("findings-count");
  var clearBtn = document.getElementById("clear-filters");
  var totalFindings = countEl ? (parseInt(countEl.getAttribute("data-total"), 10) || 0) : 0;

  var activeSeverities = new Set();
  var searchTerm = "";
  var matchers = [];

  /* Every word must match. An IPv4 (with optional port) matches exactly, so
     10.0.0.1 does not return 10.0.0.10. */
  function setSearch(value) {
    searchTerm = value.trim().toLowerCase();
    matchers = searchTerm.split(/\s+/).filter(Boolean).map(function (word) {
      if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(word)) {
        var re = new RegExp("(^|[^\\d.])" + word.replace(/\./g, "\\.") + "(?!\\d)");
        return function (hay) { return re.test(hay); };
      }
      return function (hay) { return hay.indexOf(word) !== -1; };
    });
  }

  function evidenceOf(row) {
    var next = row.nextElementSibling;
    return next && next.classList.contains("evidence-row") ? next : null;
  }

  function rows() {
    return table ? Array.prototype.slice.call(table.querySelectorAll("tbody tr.frow")) : [];
  }
  function filtersActive() { return activeSeverities.size > 0 || searchTerm.length > 0; }

  function updateChrome(shown) {
    if (countEl) {
      countEl.textContent = filtersActive()
        ? (shown + " of " + totalFindings + " shown")
        : (totalFindings + " total");
    }
    if (clearBtn) clearBtn.classList.toggle("hidden", !filtersActive());
    // Dim severity bands not in the active filter so the spine reflects state.
    document.querySelectorAll("[data-sev-filter]").forEach(function (el) {
      var sev = el.getAttribute("data-sev-filter");
      el.classList.toggle("dimmed", activeSeverities.size > 0 && !activeSeverities.has(sev));
    });
  }

  function applyFilters() {
    var shown = 0;
    rows().forEach(function (row) {
      var sev = row.getAttribute("data-sev");
      var hay = (row.getAttribute("data-search") || "").toLowerCase();
      var sevOk = activeSeverities.size === 0 || activeSeverities.has(sev);
      var textOk = matchers.every(function (match) { return match(hay); });
      var visible = sevOk && textOk;
      row.classList.toggle("hidden", !visible);
      var ev = evidenceOf(row);
      if (ev) ev.classList.toggle("hidden", !visible);
      if (visible) shown++;
    });
    if (emptyHint) emptyHint.classList.toggle("hidden", shown !== 0);
    updateChrome(shown);
  }

  function setSeverity(sev, pressed) {
    if (pressed) activeSeverities.add(sev); else activeSeverities.delete(sev);
    document.querySelectorAll('[data-sev-filter="' + sev + '"], .stat[data-sev="' + sev + '"]').forEach(function (el) {
      el.setAttribute("aria-pressed", pressed ? "true" : "false");
    });
    applyFilters();
  }
  function toggleSeverity(sev) { setSeverity(sev, !activeSeverities.has(sev)); }

  document.querySelectorAll("[data-sev-filter]").forEach(function (el) {
    if (el.classList.contains("empty")) return;
    el.addEventListener("click", function () { toggleSeverity(el.getAttribute("data-sev-filter")); });
  });

  if (searchBox) {
    searchBox.addEventListener("input", function () {
      setSearch(searchBox.value);
      applyFilters();
    });
  }

  function clearAll() {
    activeSeverities.clear();
    if (searchBox) searchBox.value = "";
    setSearch("");
    document.querySelectorAll("[data-sev-filter], .stat[data-sev]").forEach(function (el) {
      el.setAttribute("aria-pressed", "false");
    });
    applyFilters();
  }
  if (clearBtn) clearBtn.addEventListener("click", function () {
    clearAll();
    if (searchBox) searchBox.focus(); // the button has just hidden itself
  });

  /* ---- Status readout: severity stats filter; the rest jump to a section ---- */
  document.querySelectorAll(".statusline .stat").forEach(function (el) {
    el.addEventListener("click", function () {
      var sev = el.getAttribute("data-sev");
      var jump = el.getAttribute("data-jump");
      if (sev) { toggleSeverity(sev); scrollToEl(document.getElementById("findings")); }
      else if (jump) { scrollToEl(document.getElementById(jump)); }
    });
  });

  /* ---- Sort ---- */
  var sortState = { key: "severity", dir: -1 };
  function markSort() {
    document.querySelectorAll("th.sortable").forEach(function (th) {
      th.classList.remove("sort-asc", "sort-desc");
      th.removeAttribute("aria-sort");
      if (th.getAttribute("data-sort") === sortState.key) {
        th.classList.add(sortState.dir === 1 ? "sort-asc" : "sort-desc");
        th.setAttribute("aria-sort", sortState.dir === 1 ? "ascending" : "descending");
      }
    });
  }
  function sortBy(key) {
    if (!table) return;
    var tbody = table.querySelector("tbody");
    if (sortState.key === key) sortState.dir *= -1;
    else { sortState.key = key; sortState.dir = key === "severity" ? -1 : 1; }
    var pairs = rows().map(function (row) { return { row: row, ev: evidenceOf(row) }; });
    function attr(p, name) { return p.row.getAttribute("data-" + name) || ""; }
    function num(p, name) { return parseFloat(attr(p, name)) || 0; }
    pairs.sort(function (a, b) {
      var main = key === "severity"
        ? num(a, key) - num(b, key)
        : attr(a, key).localeCompare(attr(b, key), undefined, { numeric: true });
      if (!main && key === "host") main = num(a, "port") - num(b, "port");
      return main * sortState.dir || num(b, "severity") - num(a, "severity");
    });
    pairs.forEach(function (p) { tbody.appendChild(p.row); if (p.ev) tbody.appendChild(p.ev); });
    markSort();
  }
  document.querySelectorAll("th.sortable").forEach(function (th) {
    var btn = th.querySelector("button");
    if (btn) btn.addEventListener("click", function () { sortBy(th.getAttribute("data-sort")); });
  });

  /* ---- Details: visible in the markup, collapsed here ---- */
  function setOpen(btn, open) {
    var ev = document.getElementById(btn.getAttribute("data-target"));
    if (ev) ev.classList.toggle("open", open);
    btn.textContent = open ? "\u2212" : "+";
    btn.setAttribute("aria-expanded", open ? "true" : "false");
  }
  document.querySelectorAll(".expand-btn").forEach(function (btn) {
    setOpen(btn, false);
    btn.addEventListener("click", function () {
      setOpen(btn, btn.getAttribute("aria-expanded") !== "true");
    });
  });

  /* ---- Link to one finding (#f-...) ---- */
  function openLinked() {
    var row = location.hash.indexOf("#f-") === 0 && document.getElementById(location.hash.slice(1));
    if (!row) return;
    if (row.classList.contains("hidden")) clearAll();
    var btn = row.querySelector(".expand-btn");
    if (btn) setOpen(btn, true);
    row.scrollIntoView({ block: "start" });
  }
  window.addEventListener("hashchange", openLinked);

  /* ---- Print: unfold CVE lists, then restore them ---- */
  var unfolded = [];
  window.addEventListener("beforeprint", function () {
    unfolded = Array.prototype.slice.call(document.querySelectorAll("details:not([open])"));
    unfolded.forEach(function (d) { d.open = true; });
  });
  window.addEventListener("afterprint", function () {
    unfolded.forEach(function (d) { d.open = false; });
  });

  /* ---- Keyboard: "/" focuses search, Esc clears filters ---- */
  document.addEventListener("keydown", function (e) {
    if (e.key === "/" && searchBox && document.activeElement !== searchBox) {
      e.preventDefault(); searchBox.focus();
    } else if (e.key === "Escape") {
      if (document.activeElement === searchBox) searchBox.blur();
      if (filtersActive()) clearAll();
    }
  });

  /* ---- Exports ---- */
  var dataEl = document.getElementById("report-data");
  var data = null;
  if (dataEl) { try { data = JSON.parse(dataEl.textContent); } catch (e) {} }

  function download(name, text, type) {
    var blob = new Blob([text], { type: type });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url; a.download = name; document.body.appendChild(a); a.click();
    document.body.removeChild(a); URL.revokeObjectURL(url);
  }

  var jsonBtn = document.getElementById("export-json");
  if (jsonBtn && data) {
    jsonBtn.addEventListener("click", function () {
      download("assessment.json", JSON.stringify(data, null, 2), "application/json");
    });
  }
  var navBtn = document.getElementById("export-navigator");
  var navEl = document.getElementById("navigator-data");
  if (navBtn && navEl) {
    navBtn.addEventListener("click", function () {
      download("navigator.json", navEl.textContent, "application/json");
    });
  }

  var mdBtn = document.getElementById("copy-markdown");
  if (mdBtn) {
    var mdLabel = mdBtn.textContent, mdTimer = 0;
    var flash = function (text) {
      mdBtn.textContent = text;
      clearTimeout(mdTimer);
      mdTimer = setTimeout(function () { mdBtn.textContent = mdLabel; }, 1400);
    };
    mdBtn.addEventListener("click", function () {
      var md = document.getElementById("markdown-source");
      var text = md ? md.textContent : "";
      var save = function () { download("assessment.md", text, "text/markdown"); flash("Downloaded"); };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { flash("Copied"); }, save);
      } else {
        save();
      }
    });
  }

  /* ---- Initial sync ---- */
  markSort();
  updateChrome(totalFindings);
  openLinked();
  // Browsers restore the search box on Back: apply what it says.
  window.addEventListener("pageshow", function () {
    if (searchBox && searchBox.value) { setSearch(searchBox.value); applyFilters(); }
  });
})();
