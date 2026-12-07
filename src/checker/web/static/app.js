// Checker-Tool HUD.
// Security note: all values are written with textContent (never innerHTML), and the
// server has already sanitized + defanged them. Keep it that way.
"use strict";

(() => {
  const HEADERS = { "Content-Type": "application/json", "X-Requested-With": "checker-hud" };
  const VERDICT_CLASS = { Malicious: "v-mal", Suspicious: "v-sus", Clean: "v-clean", Unknown: "v-unk" };
  const STATUS_LABEL = {
    ok: "ok", not_found: "not found", skipped: "skipped", rate_limited: "rate limited", error: "error",
  };
  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 52;
  const HEARTBEAT_MS = 60_000;
  const AUTH_CLASS = { pass: "ok", fail: "bad", softfail: "warn", none: "", neutral: "" };

  const $ = (id) => document.getElementById(id);
  let sources = [];
  let currentReport = null;
  let navStack = []; // parent reports while a nested report (email > file > URL) is shown
  let activeHistoryId = null;
  let maxEmlBytes = 25_000_000;
  let maxFileBytes = 50_000_000;
  let activeSubmit = false; // the opt-in active-lookup capability (off unless enabled server-side)
  let busy = false; // one scan at a time: a second click/drop is ignored, not raced
  let historyQuery = "";
  let historyTimer = null;
  let historySeq = 0; // only the newest history request may render

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  async function api(path, { method = "GET", body, raw } = {}) {
    const headers = raw === undefined ? HEADERS : { ...HEADERS, "Content-Type": "application/octet-stream" };
    const res = await fetch(path, {
      method,
      headers,
      body: raw !== undefined ? raw : body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      credentials: "same-origin",
    });
    let data = null;
    try { data = await res.json(); } catch { /* non-JSON error page */ }
    if (!res.ok) throw new Error(errorText(data, res.status));
    return data;
  }

  function errorText(data, status) {
    if (data && typeof data.detail === "string") return data.detail;
    if (data && Array.isArray(data.detail) && data.detail[0] && data.detail[0].msg) {
      return String(data.detail[0].msg);
    }
    return `Request failed (HTTP ${status}).`;
  }

  // --- sources ---------------------------------------------------------------
  async function loadStatus() {
    try {
      const status = await api("/api/status");
      sources = status.sources || [];
      if (status.max_eml_bytes) maxEmlBytes = status.max_eml_bytes;
      if (status.max_file_bytes) maxFileBytes = status.max_file_bytes;
      activeSubmit = Boolean(status.active_submit);
      if (status.tlp) $("export-tlp").value = status.tlp;
      $("version").textContent = `${status.app} v${status.version}`;
      renderSources();
    } catch (err) {
      showError(`Could not reach the Checker-Tool backend: ${err.message}`);
    }
  }

  function renderSources() {
    const box = $("sources");
    box.replaceChildren();
    for (const src of sources) {
      const pill = el("span", "source-pill" + (src.configured ? " ready" : ""), src.display_name);
      pill.title = src.configured
        ? `${src.display_name}: ready (${src.types.join(", ")})`
        : `${src.display_name}: add ${src.key_env} to .env to enable`;
      box.append(pill);
    }
    const missing = sources.filter((s) => !s.configured);
    const banner = $("keys-banner");
    if (missing.length) {
      banner.textContent =
        `${missing.length} source(s) need an API key: ${missing.map((s) => s.key_env).filter((v, i, a) => a.indexOf(v) === i).join(", ")}. ` +
        "Add them to the .env file and restart the app. Until then those checks are skipped.";
      banner.hidden = false;
    } else {
      banner.hidden = true;
    }
  }

  // --- scanning --------------------------------------------------------------
  async function runScan(event) {
    event.preventDefault();
    if (busy) return;
    const indicator = $("indicator").value.trim();
    if (!indicator) { $("indicator").focus(); return; }
    hideError();
    setBusy(true);
    try {
      const report = await api("/api/scan", {
        method: "POST",
        body: { indicator, type: $("type").value || null, use_cache: !$("fresh").checked },
      });
      activeHistoryId = null;
      showReport(report);
      await loadHistory();
    } catch (err) {
      showError(err.message);
      if (!currentReport) $("empty").hidden = false;
    } finally {
      setBusy(false);
    }
  }

  // --- email files -----------------------------------------------------------
  async function scanEmlFile(file) {
    $("eml-file").value = ""; // so picking the same file again always triggers
    if (!file || busy) return;
    hideError();
    // The server decides email vs. file from the content (a .eml name isn't needed).
    const limit = Math.max(maxEmlBytes, maxFileBytes);
    if (file.size > limit) {
      showError(`That file is larger than the ${Math.round(limit / 1_000_000)} MB limit.`);
      return;
    }
    const offline = $("offline").checked;
    setBusy(true, offline ? `Analyzing ${file.name} (offline)…` : `Analyzing ${file.name} and looking up what's inside…`);
    try {
      const data = await file.arrayBuffer();
      const params = new URLSearchParams({
        filename: file.name.slice(0, 255),
        use_cache: String(!$("fresh").checked),
        lookups: String(!offline),
      });
      const password = $("file-password").value;
      if (password) params.set("password", password.slice(0, 300));
      const report = await api(`/api/scan-upload?${params}`, { method: "POST", raw: data });
      activeHistoryId = null;
      showReport(report);
      await loadHistory();
    } catch (err) {
      showError(err.message);
      if (!currentReport) $("empty").hidden = false;
    } finally {
      setBusy(false);
    }
  }

  // --- bulk ------------------------------------------------------------------
  function toggleBulk() {
    const panel = $("bulk-panel");
    panel.hidden = !panel.hidden;
    $("bulk-toggle").setAttribute("aria-expanded", String(!panel.hidden));
    if (!panel.hidden) $("bulk-text").focus();
  }

  async function runBulk() {
    if (busy) return;
    const text = $("bulk-text").value;
    if (!text.trim()) { $("bulk-text").focus(); return; }
    hideError();
    setBusy(true, "Extracting indicators and scanning each one…");
    $("bulk-results").replaceChildren();
    $("bulk-summary").textContent = "";
    try {
      const data = await api("/api/scan-bulk", {
        method: "POST",
        body: { text, use_cache: !$("fresh").checked },
      });
      renderBulk(data);
      await loadHistory();
    } catch (err) {
      showError(err.message);
    } finally {
      setBusy(false);
      if (!currentReport) $("empty").hidden = false;
    }
  }

  function renderBulk(data) {
    const items = data.items || [];
    const counts = {};
    for (const it of items) counts[it.verdict || "Error"] = (counts[it.verdict || "Error"] || 0) + 1;
    const order = ["Malicious", "Suspicious", "Unknown", "Clean", "Error"];
    const parts = order.filter((v) => counts[v]).map((v) => `${counts[v]} ${v.toLowerCase()}`);
    const summary = `${items.length} scanned${data.found > items.length ? ` of ${data.found}` : ""}: ${parts.join(", ")}`;
    $("bulk-summary").textContent = summary;
    announce(summary);
    const rank = (v) => { const i = order.indexOf(v || "Error"); return i < 0 ? order.length : i; };
    const sorted = [...items].sort((a, b) => rank(a.verdict) - rank(b.verdict) || (b.score || 0) - (a.score || 0));
    $("bulk-results").replaceChildren(...sorted.map((it) => {
      const li = el("li");
      const btn = el("button", "child-row");
      btn.type = "button";
      btn.append(
        el("span", `dot ${VERDICT_CLASS[it.verdict] || ""}`),
        el("span", "chip", it.type),
        el("span", "child-ioc", it.input),
        el("span", `child-verdict ${VERDICT_CLASS[it.verdict] || ""}`,
          it.error ? "error" : `${it.verdict} · ${formatNumber(it.score)}`),
      );
      if (it.error) {
        btn.disabled = true;
        btn.title = it.error;
      } else if (it.history_id) {
        btn.title = it.summary || "Open the full report";
        btn.addEventListener("click", () => openHistory(it.history_id));
      } else {
        btn.disabled = true;
      }
      li.append(btn);
      return li;
    }));
  }

  // --- decrypt ---------------------------------------------------------------
  function toggleDecrypt() {
    const panel = $("decrypt-panel");
    panel.hidden = !panel.hidden;
    $("decrypt-toggle").setAttribute("aria-expanded", String(!panel.hidden));
    if (!panel.hidden) { loadAddons(); $("hash-text").focus(); }
  }

  // --- setup / health -------------------------------------------------------
  const SETUP_MARK = { ok: "✓", warn: "!", info: "·", error: "✗" };
  let setupInstallScript = "";

  function installAllScript(missing) {
    if (!missing.length) return "";
    const lines = ["# Checker-Tool optional tools — review, then run. sudo lines need your password.", ""];
    for (const a of missing) {
      lines.push(`# ${a.name} — ${a.unlocks}`);
      for (const cmd of a.install) lines.push(cmd);
      if (a.note) lines.push(`#   note: ${a.note}`);
      lines.push("");
    }
    return lines.join("\n").trim() + "\n";
  }

  function toggleSetup() {
    const panel = $("setup-panel");
    panel.hidden = !panel.hidden;
    $("setup-toggle").setAttribute("aria-expanded", String(!panel.hidden));
    if (!panel.hidden) loadSetup();
  }

  function installRow(a) {
    const row = el("div", "addon" + (a.available ? " ready" : ""));
    const left = el("div");
    const mark = el("span", "addon-mark", a.available ? "✓" : "○");
    left.append(mark, el("strong", null, a.name), el("span", "muted", ` — ${a.unlocks}`));
    row.append(left);
    if (a.available) {
      row.append(el("span", "addon-have", "installed"));
    } else {
      const install = a.note ? `${a.install.join("  ")}  (${a.note})` : a.install.join("  ");
      const cell = el("div", "addon-install");
      const btn = el("button", "btn-ghost", "Copy");
      btn.type = "button";
      btn.addEventListener("click", () => copy(install, btn));
      cell.append(el("code", "addon-cmd", install), btn);
      row.append(cell);
    }
    return row;
  }

  async function loadSetup() {
    const checks = $("setup-checks");
    const addonsBox = $("setup-addons");
    try {
      const [doctor, addons] = await Promise.all([api("/api/doctor"), api("/api/addons")]);
      checks.replaceChildren();
      for (const [group, items] of Object.entries(doctor.groups || {})) {
        checks.append(el("div", "setup-group", group));
        for (const c of items) {
          const row = el("div", `setup-check st-${c.status}`);
          row.append(el("span", "setup-dot", SETUP_MARK[c.status] || "·"));
          const body = el("div");
          body.append(el("div", "setup-name", c.name), el("div", "setup-detail muted", c.detail));
          if (c.hint) {
            const hint = el("div", "setup-hint");
            hint.append(el("code", null, c.hint));
            if (/\s/.test(c.hint) && !c.hint.includes("add ")) {
              const btn = el("button", "btn-ghost", "Copy");
              btn.type = "button";
              btn.addEventListener("click", () => copy(c.hint, btn));
              hint.append(btn);
            }
            body.append(hint);
          }
          row.append(body);
          checks.append(row);
        }
      }
      const worst = doctor.worst;
      $("setup-summary").textContent =
        worst === "error" ? "something needs fixing" : worst === "warn" ? "works; some features limited" : "all good";
      const list = addons.addons || [];
      const have = list.filter((a) => a.available).length;
      const byCat = {};
      for (const a of list) (byCat[a.category] ??= []).push(a);
      addonsBox.replaceChildren();
      for (const [cat, items] of Object.entries(byCat)) {
        addonsBox.append(el("div", "setup-group", `${cat} (${items.filter((a) => a.available).length}/${items.length})`));
        for (const a of items) addonsBox.append(installRow(a));
      }
      addonsBox.append(el("div", "muted", `${have} of ${list.length} optional tools installed.`));
      // "Copy all" assembles one paste-ready block (the HUD never runs installs itself —
      // several need sudo, and a web page must not execute system commands).
      const missing = list.filter((a) => !a.available);
      setupInstallScript = installAllScript(missing);
      const copyAll = $("setup-copy-all");
      copyAll.hidden = missing.length === 0;
      copyAll.textContent = missing.length
        ? `Copy all ${missing.length} install command${missing.length > 1 ? "s" : ""}`
        : "Copy all install commands";
    } catch (err) {
      checks.replaceChildren(el("div", "muted", `Could not load setup: ${err.message}`));
    }
  }

  async function loadAddons() {
    try {
      const data = await api("/api/addons");
      // The Decrypt panel only lists add-ons relevant to it (others surface elsewhere).
      const cats = new Set(["decrypt", "hashes"]);
      const missing = (data.addons || []).filter((a) => !a.available && cats.has(a.category));
      const strip = $("addons-strip");
      strip.hidden = missing.length === 0;
      strip.replaceChildren(...missing.map((a) => {
        const row = el("div", "addon");
        const left = el("div");
        left.append(el("strong", null, a.name), el("span", "muted", ` — ${a.unlocks}`));
        const install = a.note ? `${a.install.join("  ")}  (${a.note})` : a.install.join("  ");
        const cmd = el("code", null, install);
        cmd.title = "Run this, then reopen the app";
        row.append(left, cmd);
        return row;
      }));
    } catch { /* add-ons are optional */ }
  }

  async function crackFile(file) {
    $("crack-file").value = "";
    if (!file || busy) return;
    hideError();
    setBusy(true, `Unlocking ${file.name}…`);
    const box = $("crack-file-result");
    box.hidden = false; box.className = "crack-result"; box.textContent = "Working…";
    try {
      const data = await file.arrayBuffer();
      const params = new URLSearchParams({ filename: file.name.slice(0, 255) });
      const hints = $("crack-context").value.trim();
      if (hints) params.set("context", hints.slice(0, 2000));
      const r = await api(`/api/crack?${params}`, { method: "POST", raw: data });
      renderCrackFile(file.name, r);
    } catch (err) {
      box.className = "crack-result bad"; box.textContent = err.message;
    } finally {
      setBusy(false);
    }
  }

  function renderCrackFile(name, r) {
    const box = $("crack-file-result");
    box.hidden = false;
    box.replaceChildren();
    if (r.kind === "error") {
      box.className = "crack-result bad";
      box.textContent = `${name}: could not inspect — ${r.note || "unknown error"}`;
      return;
    }
    if (!r.encrypted) {
      box.className = "crack-result";
      box.textContent = `${name}: not password-protected (${r.kind}).`;
    } else if (r.cracked) {
      box.className = "crack-result ok";
      box.append(el("span", null, `${name} — password: `), el("span", "crack-pw", r.password));
      box.append(el("div", "muted", `${r.kind} · ${r.tried} tried in ${r.seconds}s`));
      announce(`Unlocked ${name}. Password ${r.password}`);
    } else {
      box.className = "crack-result bad";
      const why = r.timed_out ? "timed out" : "wordlist exhausted";
      box.textContent = `${name}: not cracked (${why}, ${r.tried} tried).`;
    }
    if (r.note) box.append(el("div", "muted", r.note));
  }

  async function runHashCrack() {
    if (busy) return;
    const hashes = $("hash-text").value.trim();
    if (!hashes) { $("hash-text").focus(); return; }
    hideError();
    setBusy(true, "Cracking hashes…");
    $("hash-results").replaceChildren();
    $("hash-summary").textContent = "";
    try {
      const r = await api("/api/crack-hash", {
        method: "POST",
        body: { hashes, context: $("hash-context").value.trim() || null },
      });
      renderHashes(r);
    } catch (err) {
      showError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function renderHashes(r) {
    const cracked = (r.entries || []).filter((e) => e.cracked).length;
    $("hash-summary").textContent = `${cracked}/${r.entries.length} cracked · ${r.backend}`;
    announce($("hash-summary").textContent);
    $("hash-results").replaceChildren(...(r.entries || []).map((e) => {
      const li = el("li");
      const row = el("div", "hash-row");
      row.append(el("span", "algo", e.algorithm), el("span", "mono", (e.user ? `${e.user}: ` : "") + e.raw.slice(0, 40)));
      row.append(e.cracked ? el("span", "pw", e.password) : el("span", "miss", e.note || "not found"));
      li.append(row);
      return li;
    }));
  }

  // --- decode ----------------------------------------------------------------
  function toggleDecode() {
    const panel = $("decode-panel");
    panel.hidden = !panel.hidden;
    $("decode-toggle").setAttribute("aria-expanded", String(!panel.hidden));
    if (!panel.hidden) $("decode-text").focus();
  }

  async function runDecode() {
    if (busy) return;
    const text = $("decode-text").value;
    if (!text.trim()) { $("decode-text").focus(); return; }
    hideError();
    setBusy(true, "Decoding…");
    $("decode-output").hidden = true;
    $("decode-iocs").hidden = true;
    $("decode-recipe").textContent = "";
    try {
      const r = await api("/api/decode", { method: "POST", body: { text } });
      renderDecode(r);
    } catch (err) {
      showError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function renderDecode(r) {
    if (!r.decoded) {
      $("decode-recipe").textContent = r.note || "No decoding applied.";
      return;
    }
    const steps = (r.recipe || []).map((s) => s.label).join(" → ");
    $("decode-recipe").textContent = `Recipe: ${steps}`;
    const out = $("decode-output");
    out.hidden = false;
    out.textContent = r.binary
      ? `[binary output: ${r.output_bytes} bytes, ${r.detected_type || "unknown type"}]`
      : r.output || "(empty)";
    const iocs = r.indicators || [];
    const box = $("decode-iocs");
    box.hidden = iocs.length === 0;
    box.replaceChildren(...iocs.map((ind) => {
      const row = el("div", "decode-ioc");
      row.append(el("span", "chip", ind.type), el("span", "mono", ind.value));
      const scan = el("button", "scan-link", "Scan →");
      scan.type = "button";
      scan.title = "Scan this indicator";
      scan.addEventListener("click", () => {
        $("indicator").value = ind.value;  // defanged input is accepted by the scanner
        $("scan-form").requestSubmit();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
      row.append(scan);
      return row;
    }));
    announce(`Decoded: ${steps}. ${iocs.length} indicator(s).`);
  }

  // --- alert triage ----------------------------------------------------------
  function toggleAlert() {
    const panel = $("alert-panel");
    panel.hidden = !panel.hidden;
    $("alert-toggle").setAttribute("aria-expanded", String(!panel.hidden));
    if (!panel.hidden) $("alert-text").focus();
  }

  async function runAlert() {
    if (busy) return;
    const text = $("alert-text").value;
    if (!text.trim()) { $("alert-text").focus(); return; }
    hideError();
    setBusy(true, "Parsing the alert and triaging its indicators…");
    $("alert-verdict").hidden = true;
    $("alert-results").replaceChildren();
    $("alert-actions").hidden = true;
    $("alert-meta").textContent = "";
    try {
      const data = await api("/api/alert", {
        method: "POST",
        body: { text, use_cache: !$("fresh").checked },
      });
      renderAlert(data);
      await loadHistory();
    } catch (err) {
      showError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function renderAlert(data) {
    const a = data.alert || {};
    const bits = [a.format ? a.format.toUpperCase() : null, a.name, a.severity ? `severity ${a.severity}` : null,
      a.vendor, a.product].filter(Boolean);
    $("alert-meta").textContent = bits.join(" · ");
    if (data.verdict) {
      const v = $("alert-verdict");
      v.hidden = false;
      v.className = `alert-verdict ${VERDICT_CLASS[data.verdict] || "v-unk"}`;
      v.textContent = `Overall: ${data.verdict}`;
      announce(`Alert triaged. Overall ${data.verdict}.`);
    }
    const fieldEntries = Object.entries(a.fields || {});
    const items = data.indicators || [];
    const box = $("alert-results");
    box.replaceChildren();
    if (fieldEntries.length) {
      const fields = el("div", "alert-fields");
      for (const [k, val] of fieldEntries) fields.append(el("span", "alert-field", `${k}: ${val}`));
      box.append(fields);
    }
    const rank = (v) => ["Malicious", "Suspicious", "Unknown", "Clean", "Error"].indexOf(v || "Error");
    for (const it of [...items].sort((x, y) => rank(x.verdict) - rank(y.verdict))) {
      const li = el("li");
      const btn = el("button", "child-row");
      btn.type = "button";
      btn.append(
        el("span", `dot ${VERDICT_CLASS[it.verdict] || ""}`),
        el("span", "alert-role", it.role || it.type),
        el("span", "child-ioc", it.value),
        el("span", `child-verdict ${VERDICT_CLASS[it.verdict] || ""}`,
          it.verdict ? `${it.verdict}${it.score != null ? " · " + formatNumber(it.score) : ""}` : "not scanned"),
      );
      if (it.history_id) {
        btn.title = it.summary || "Open the full report";
        btn.addEventListener("click", () => openHistory(it.history_id));
      } else {
        btn.disabled = true;
        if (it.summary) btn.title = it.summary;
      }
      li.append(btn);
      box.append(li);
    }
    const actions = data.actions || [];
    const list = $("alert-actions");
    list.hidden = actions.length === 0;
    list.replaceChildren(...actions.map((a2) => el("li", null, a2)));
  }

  // --- typosquat finder ------------------------------------------------------
  function toggleTwist() {
    const panel = $("twist-panel");
    panel.hidden = !panel.hidden;
    $("twist-toggle").setAttribute("aria-expanded", String(!panel.hidden));
    if (!panel.hidden) $("twist-domain").focus();
  }

  async function runTwist() {
    if (busy) return;
    const domain = $("twist-domain").value.trim();
    if (!domain) { $("twist-domain").focus(); return; }
    const check = $("twist-check").checked;
    hideError();
    setBusy(true, check ? "Generating and scanning look-alikes…" : "Generating look-alikes…");
    $("twist-results").replaceChildren();
    $("twist-meta").textContent = "";
    try {
      const data = await api("/api/permutations", { method: "POST", body: { domain, check, limit: 50 } });
      renderTwist(data);
      if (check) await loadHistory();
    } catch (err) {
      showError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function renderTwist(data) {
    const items = data.permutations || [];
    $("twist-meta").textContent = `${data.count} look-alike(s)` + (data.checked ? `, ${items.filter(i=>i.verdict).length} scanned` : "");
    announce($("twist-meta").textContent);
    const rank = (v) => ["Malicious","Suspicious","Unknown","Clean","Error"].indexOf(v || "zzz");
    const sorted = data.checked ? [...items].sort((a,b)=>rank(a.verdict)-rank(b.verdict)) : items;
    const box = $("twist-results");
    box.replaceChildren(...sorted.slice(0, 500).map((it) => {
      const li = el("li");
      const row = el("div", "twist-row");
      row.append(el("span", "fz", it.fuzzer), el("span", "dom", it.domain));
      if (it.verdict) {
        const v = el("span", `child-verdict ${VERDICT_CLASS[it.verdict] || ""}`,
          `${it.verdict}${it.score != null ? " · " + formatNumber(it.score) : ""}`);
        row.append(v);
        if (it.history_id) { v.style.cursor = "pointer"; v.addEventListener("click", () => openHistory(it.history_id)); }
      } else {
        const b = el("button", "scan-link", "Scan →"); b.type = "button";
        b.addEventListener("click", () => { $("indicator").value = it.domain; $("scan-form").requestSubmit(); window.scrollTo({top:0,behavior:"smooth"}); });
        row.append(b);
      }
      li.append(row);
      return li;
    }));
  }

  function bindDrop() {
    const overlay = $("drop-overlay");
    let depth = 0;
    const hasFiles = (e) => e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files");
    document.addEventListener("dragenter", (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth += 1;
      overlay.hidden = false;
    });
    document.addEventListener("dragover", (e) => { if (hasFiles(e)) e.preventDefault(); });
    document.addEventListener("dragleave", () => {
      depth = Math.max(0, depth - 1);
      if (depth === 0) overlay.hidden = true;
    });
    document.addEventListener("drop", (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth = 0;
      overlay.hidden = true;
      scanEmlFile(e.dataTransfer.files[0]);
    });
  }

  function setBusy(on, message) {
    busy = on;
    for (const id of ["scan-btn", "eml-btn", "bulk-btn", "hash-btn", "crack-file-btn", "decode-btn", "alert-btn", "active-submit-btn", "twist-btn"]) $(id).disabled = on;
    $("scan-btn").textContent = on ? "Scanning…" : "Scan";
    $("loading").hidden = !on;
    document.querySelector(".console").setAttribute("aria-busy", String(on));
    if (on) {
      $("empty").hidden = true;
      $("result").hidden = true;
      const ready = sources.filter((s) => s.configured && s.external).map((s) => s.display_name);
      $("loading-text").textContent = message || (ready.length ? `Querying ${ready.join(", ")}…` : "Running checks…");
    } else if (currentReport) {
      $("result").hidden = false;
    }
  }

  function announce(message) {
    // Screen readers: say what happened without moving focus.
    const box = $("sr-status");
    box.textContent = "";
    setTimeout(() => { box.textContent = message; }, 50);
  }

  function showError(message) {
    const box = $("error");
    box.textContent = message;
    box.hidden = false;
  }

  function hideError() { $("error").hidden = true; }

  // --- report rendering ------------------------------------------------------
  function showReport(r) {
    navStack = [];
    renderReport(r);
    announce(`${r.verdict}, score ${formatNumber(r.score)}. ${r.summary || ""}`);
  }

  function renderReport(r) {
    currentReport = r;
    // A new report starts with every collapsible section closed again.
    for (const d of document.querySelectorAll("#result details")) d.open = false;
    $("child-nav").hidden = navStack.length === 0;
    if (navStack.length) {
      $("child-context").textContent = `Found in: ${navStack.map((p) => p.indicator.value).join(" › ")}`;
    }
    const vClass = VERDICT_CLASS[r.verdict] || "v-unk";
    const card = document.querySelector(".verdict-card");
    card.className = `verdict-card ${vClass}`;

    $("verdict").textContent = r.verdict;
    $("score").textContent = formatNumber(r.score);
    const gauge = $("gauge-value");
    gauge.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
    gauge.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE * (1 - clamp(r.score, 0, 100) / 100));

    $("confidence").textContent = `${r.confidence} confidence`;
    const ind = r.indicator || {};
    const typeLabel = { eml: "email file", file: "file" };
    $("ind-type").textContent = typeLabel[ind.type] || (ind.hash_type ? `${ind.type} · ${ind.hash_type}` : ind.type);
    $("ioc").textContent = ind.value;
    $("summary").textContent = r.summary;
    renderSightings(r.sightings);
    $("generated").textContent = `Generated ${formatTime(r.generated_at)} · v${r.tool_version}`;

    renderAttack(r.signals || []);
    renderExports(r);
    renderActive(r);
    renderSignals(r.signals || []);
    renderChecks(r.checks || []);
    renderEmail(r);
    renderFile(r);
    renderChildren(r);

    const notes = $("notes");
    notes.replaceChildren(...(r.notes || []).map((n) => el("li", null, n)));

    $("raw-json").textContent = JSON.stringify(r, null, 2);
    $("empty").hidden = true;
    $("result").hidden = false;
  }

  function renderAttack(signals) {
    const ids = [...new Set(signals.flatMap((s) => s.attack || []))].sort();
    const row = $("attack-row");
    row.hidden = ids.length === 0;
    row.replaceChildren(...ids.map((t) => {
      const chip = el("span", "attack-chip", t);
      chip.title = `MITRE ATT&CK technique ${t}`;
      return chip;
    }));
  }

  function renderActive(r) {
    // Opt-in, non-passive: only for URL/domain reports, only when enabled server-side.
    const ind = r.indicator || {};
    const show = activeSubmit && (ind.type === "url" || ind.type === "domain") && !navStack.length;
    $("active-row").hidden = !show;
    $("active-result").hidden = true;
  }

  async function runActiveSubmit() {
    if (busy || !currentReport) return;
    const ind = currentReport.indicator || {};
    const target = ind.raw_value || ind.value;
    const ok = window.confirm(
      "ACTIVE lookup — not passive.\n\nThis sends the URL to urlscan.io, whose browser WILL VISIT " +
      "the target. The operator may see that their page was scanned (not by whom).\n\nProceed?");
    if (!ok) return;
    const box = $("active-result");
    box.hidden = false; box.className = "crack-result"; box.textContent = "Submitting to urlscan…";
    setBusy(true, "Active scan via urlscan…");
    try {
      const r = await api("/api/submit", { method: "POST", body: { url: target, visibility: "unlisted" } });
      renderActiveResult(r);
      await loadHistory();
    } catch (err) {
      box.className = "crack-result bad"; box.textContent = err.message;
    } finally {
      setBusy(false);
    }
  }

  function renderActiveResult(r) {
    const box = $("active-result");
    box.hidden = false;
    box.className = "crack-result" + (r.malicious ? " bad" : "");
    box.replaceChildren();
    const head = el("div");
    head.append(el("a", "link-url", `urlscan result ↗`));
    head.firstChild.href = r.result_url; head.firstChild.target = "_blank"; head.firstChild.rel = "noopener";
    box.append(head);
    if (r.ready) {
      box.append(el("div", null, r.malicious ? `urlscan verdict: malicious (score ${r.score})` : "urlscan: no malicious verdict"));
      if (r.page_title) box.append(el("div", "muted", `page: ${r.page_title}`));
      if (r.screenshot_url) {
        const a = el("a", "link-url", "screenshot ↗"); a.href = r.screenshot_url; a.target = "_blank"; a.rel = "noopener";
        box.append(a);
      }
      const contacted = [...(r.contacted_domains || []), ...(r.contacted_ips || [])];
      if (contacted.length) {
        box.append(el("div", "muted", `target contacted ${contacted.length} host(s) — click to scan:`));
        const wrap = el("div", "flags");
        for (const host of contacted.slice(0, 20)) {
          const b = el("button", "flag"); b.type = "button"; b.textContent = host; b.style.cursor = "pointer";
          b.addEventListener("click", () => { $("indicator").value = host; $("scan-form").requestSubmit(); window.scrollTo({top:0,behavior:"smooth"}); });
          wrap.append(b);
        }
        box.append(wrap);
      }
    } else {
      box.append(el("div", "muted", r.note || "Scan still running; open the result link shortly."));
    }
  }

  function renderSightings(seen) {
    // Earlier local scans of the same IOC (MISP-style correlation, from history).
    const box = $("sightings");
    box.hidden = !(seen && seen.count);
    if (box.hidden) return;
    const day = (ts) => new Date(ts * 1000).toISOString().slice(0, 10);
    let text = `Seen ${seen.count}× before · first ${day(seen.first_seen)} · last ${day(seen.last_seen)}: ` +
      `${seen.last_verdict} ${formatNumber(seen.last_score)}`;
    const kinds = Object.entries(seen.verdicts || {});
    if (kinds.length > 1) text += ` · ${kinds.map(([k, v]) => `${k} ${v}`).join(", ")}`;
    box.replaceChildren();
    const btn = el("button", "linkish", text);
    btn.type = "button";
    btn.title = "Open the most recent earlier scan";
    btn.addEventListener("click", () => openHistory(seen.last_id));
    box.append(btn);
  }

  const EXPORT_FORMATS = ["md", "csv", "stix", "blocklist", "suricata", "attack", "sigma", "yara"];

  function renderExports(r) {
    // Exports are built server-side from the saved (history) copy of the report.
    const id = r && r.history_id;
    $("export-row").hidden = !id;
    if (!id) return;
    const tlp = $("export-tlp").value;
    for (const fmt of EXPORT_FORMATS) {
      $(`export-${fmt}`).href =
        `/api/history/${encodeURIComponent(id)}/export?format=${fmt}&tlp=${encodeURIComponent(tlp)}`;
    }
  }

  function renderSignals(signals) {
    const box = $("signals");
    box.replaceChildren();
    $("signal-count").textContent = signals.length ? `(${signals.length})` : "";
    $("no-signals").hidden = signals.length > 0;
    const maxAbs = Math.max(1, ...signals.map((s) => Math.abs(s.contribution)));
    for (const s of signals) {
      const level = s.contribution < 0 ? "benign" : s.contribution >= 30 ? "high" : s.contribution > 0 ? "mid" : "";
      const row = el("div", `signal ${level}`);
      row.append(el("div", "contrib", (s.contribution > 0 ? "+" : "") + formatNumber(s.contribution)));
      const body = el("div");
      const meta = el("div", "signal-id", `${s.id} · weight ${formatNumber(s.weight)} × strength ${formatNumber(s.strength)}`);
      if (s.attack && s.attack.length) {
        const tags = el("span", "signal-attack");
        for (const t of s.attack) tags.append(el("span", "attack-chip", t));
        meta.append(tags);
      }
      body.append(el("div", "signal-detail", s.detail), meta);
      row.append(body, el("div", "signal-source", s.source));
      const bar = el("div", "bar");
      const fill = el("i");
      fill.style.width = `${Math.round((Math.abs(s.contribution) / maxAbs) * 100)}%`;
      bar.append(fill);
      row.append(bar);
      box.append(row);
    }
  }

  function renderChecks(checks) {
    const box = $("checks");
    box.replaceChildren();
    for (const c of checks) {
      const card = el("div", "check");
      const head = el("div", "check-head");
      head.append(el("span", "check-name", c.source), el("span", `status st-${c.status}`, STATUS_LABEL[c.status] || c.status));
      card.append(head);
      if (c.message) card.append(el("p", "check-msg", c.message));
      const facts = Object.entries(c.facts || {});
      if (facts.length) {
        const dl = el("dl", "facts");
        for (const [k, v] of facts) dl.append(el("dt", null, k.replace(/_/g, " ")), el("dd", null, v));
        card.append(dl);
      }
      const timing = c.cached ? "from cache" : `${c.duration_ms} ms`;
      card.append(el("div", "check-time", c.external ? timing : `${timing} · local`));
      box.append(card);
    }
  }

  // --- email sections --------------------------------------------------------
  function renderEmail(r) {
    const e = r.email;
    for (const id of ["email-panel", "attachments-panel", "links-panel", "hops-panel", "body-panel"]) {
      $(id).hidden = !e;
    }
    if (!e) return;

    const auth = e.auth || {};
    const row = $("auth-row");
    row.replaceChildren();
    for (const method of ["spf", "dkim", "dmarc"]) {
      const value = auth[method] || "none";
      row.append(el("span", `auth-badge ${AUTH_CLASS[value] || ""}`, `${method.toUpperCase()} ${value}`));
    }
    const origin = auth.source === "none" ? "no auth headers" : auth.verified ? "verified" : "unverified header";
    const originPill = el("span", "pill", origin);
    originPill.title = auth.verified
      ? `Added by your trusted server ${auth.authserv_id || ""}`
      : "Taken from the top-most Authentication-Results header. Set CHECKER_TRUSTED_AUTHSERV_IDS to verify.";
    row.append(originPill);

    const sender = e.from_name ? `${e.from_name} <${e.from_address || "?"}>` : e.from_address;
    const fields = [
      ["file", e.filename], ["subject", e.subject], ["from", sender], ["reply-to", e.reply_to],
      ["return-path", e.return_path], ["date", e.date],
      ["recipients", `${e.to_count} to · ${e.cc_count} cc`], ["sending IP", e.sender_ip],
      ["origin IP", e.origin_ip ? `${e.origin_ip} (claimed)` : null],
      ["x-originating-ip", e.x_originating_ip], ["mailer", e.mailer], ["message-id", e.message_id],
    ];
    const dl = $("email-headers");
    dl.replaceChildren();
    for (const [k, v] of fields) if (v) dl.append(el("dt", null, k), el("dd", null, v));

    renderAttachments(e.attachments || []);
    renderLinks(e.links || [], e);

    const hops = e.hops || [];
    $("hops-count").textContent = `(${hops.length})`;
    $("hops").replaceChildren(...hops.map((h) => {
      const li = el("li");
      li.append(el("span", "mono", `${h.from_host || "?"} → ${h.by_host || "?"}`));
      if (h.ip) li.append(el("span", "muted", `  [${h.ip}]`));
      if (h.timestamp) li.append(el("div", "hop-time", formatTime(h.timestamp)));
      return li;
    }));
    $("body-preview").textContent = e.body_preview || "(no text body)";
  }

  function renderChildren(r) {
    const kids = r.children || [];
    $("children-panel").hidden = kids.length === 0;
    $("children-title").textContent = r.email ? "Indicators found in this email" : "Indicators found inside";
    $("children-count").textContent = kids.length ? `(${kids.length})` : "";
    const box = $("children");
    box.replaceChildren();
    for (const child of kids) {
      const btn = el("button", "child-row");
      btn.type = "button";
      btn.title = "Open the full report for this indicator";
      btn.append(
        el("span", `dot ${VERDICT_CLASS[child.verdict] || ""}`),
        el("span", "chip", child.indicator.type),
        el("span", "child-ioc", child.indicator.value),
        el("span", `child-verdict ${VERDICT_CLASS[child.verdict] || ""}`, `${child.verdict} · ${formatNumber(child.score)}`),
      );
      btn.addEventListener("click", () => {
        navStack.push(r);
        renderReport(child);
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
      box.append(btn);
    }
  }

  function renderAttachments(atts) {
    $("attachments-panel").hidden = atts.length === 0;
    const box = $("attachments");
    box.replaceChildren();
    for (const a of atts) {
      const card = el("div", "attachment" + (a.flags && a.flags.length ? " flagged" : ""));
      const head = el("div", "check-head");
      head.append(el("span", "check-name", a.filename || "(unnamed)"), el("span", "muted mono", formatBytes(a.size)));
      card.append(head);
      const type = a.detected_type ? `${a.content_type} · content: ${a.detected_type}` : a.content_type;
      card.append(el("div", "muted mono small", a.inline ? `${type} · inline` : type));
      if (a.flags && a.flags.length) {
        const flags = el("div", "flags");
        for (const f of a.flags) flags.append(el("span", "flag", f.replace(/_/g, " ")));
        card.append(flags);
      }
      const hash = el("code", "hash", a.sha256);
      hash.title = `MD5 ${a.md5}\nSHA1 ${a.sha1}`;
      card.append(hash);
      box.append(card);
    }
  }

  function renderLinks(links, e) {
    $("links-panel").hidden = links.length === 0 && !e.remote_images;
    $("links-count").textContent = `(${links.length}${e.remote_images ? ` · ${e.remote_images} remote image(s) not loaded` : ""})`;
    const list = $("links");
    list.replaceChildren();
    for (const link of links) {
      const li = el("li", link.mismatch ? "mismatch" : null);
      li.append(el("code", "link-url", link.url));
      if (link.mismatch) li.append(el("div", "link-note bad", `Text shows ${link.text_domain} but the link goes elsewhere`));
      else if (link.unwrapped_from) li.append(el("div", "link-note", `Unwrapped from ${link.unwrapped_from}`));
      else if (link.text && link.text !== link.url) li.append(el("div", "link-note", `Text: ${link.text}`));
      list.append(li);
    }
  }

  // --- file sections ---------------------------------------------------------
  function renderFile(r) {
    const f = r.file;
    for (const id of ["file-panel", "yara-panel", "members-panel", "code-panel"]) $(id).hidden = !f;
    if (!f) return;

    const facts = [
      ["name", f.filename], ["size", formatBytes(f.size)], ["type", f.detected_type],
      ["sha256", f.sha256], ["sha1", f.sha1], ["md5", f.md5],
      ["sandbox", f.sandbox_note || f.sandbox],
      ...Object.entries(f.facts || {}).map(([k, v]) => [k.replace(/_/g, " "), v]),
    ];
    const dl = $("file-facts");
    dl.replaceChildren();
    for (const [k, v] of facts) if (v !== null && v !== undefined && v !== "") dl.append(el("dt", null, k), el("dd", null, v));

    const yara = f.yara || [];
    $("yara-panel").hidden = yara.length === 0;
    $("yara-count").textContent = yara.length ? `(${yara.length})` : "";
    $("yara").replaceChildren(...yara.map((m) => {
      const li = el("li");
      li.append(el("code", "link-url", m.rule));
      const bits = [m.score !== null && m.score !== undefined ? `score ${m.score}` : null, m.where ? `in ${m.where}` : null, m.description].filter(Boolean);
      if (bits.length) li.append(el("div", "link-note", bits.join(" · ")));
      return li;
    }));

    const members = f.members || [];
    $("members-panel").hidden = members.length === 0;
    $("members-count").textContent = members.length ? `(${members.length}, never executed)` : "";
    const box = $("members");
    box.replaceChildren();
    for (const m of members.slice(0, 200)) {
      const card = el("div", "attachment" + (m.flags && m.flags.length ? " flagged" : ""));
      const head = el("div", "check-head");
      head.append(el("span", "check-name", m.path), el("span", "muted mono", formatBytes(m.size)));
      card.append(head, el("div", "muted mono small", m.detected_type || (m.encrypted ? "encrypted" : "not opened")));
      if (m.flags && m.flags.length) {
        const flags = el("div", "flags");
        for (const flag of m.flags) flags.append(el("span", "flag", flag.replace(/_/g, " ")));
        card.append(flags);
      }
      if (m.sha256) card.append(el("code", "hash", m.sha256));
      box.append(card);
    }

    $("code-panel").hidden = !f.code_preview;
    $("code-preview").textContent = f.code_preview || "";
  }

  // --- history ---------------------------------------------------------------
  async function loadHistory() {
    const seq = ++historySeq;
    try {
      const params = new URLSearchParams({ limit: "100" });
      if (historyQuery) params.set("q", historyQuery);
      const data = await api(`/api/history?${params}`);
      if (seq !== historySeq) return; // a newer search was sent meanwhile
      renderHistory(data.items || []);
    } catch { /* history is optional */ }
  }

  function renderHistory(items) {
    const list = $("history-list");
    list.replaceChildren();
    $("history-empty").hidden = items.length > 0;
    $("history-empty").textContent = historyQuery ? "No matches." : "No scans yet.";
    for (const item of items) {
      const li = el("li");
      const btn = el("button", "history-item" + (item.id === activeHistoryId ? " active" : ""));
      btn.type = "button";
      btn.title = `${item.verdict} · score ${item.score}`;
      btn.append(el("span", `dot ${VERDICT_CLASS[item.verdict] || ""}`), el("span", "history-ioc", item.indicator));
      btn.append(el("span", "history-meta", `${item.type} · ${item.verdict} · ${formatTime(item.created_at * 1000)}`));
      btn.addEventListener("click", () => openHistory(item.id));
      li.append(btn);
      list.append(li);
    }
  }

  async function openHistory(id) {
    if (busy) return;
    hideError();
    try {
      const report = await api(`/api/history/${encodeURIComponent(id)}`);
      activeHistoryId = id;
      showReport(report);
      await loadHistory();
    } catch (err) {
      showError(err.message);
    }
  }

  async function clearHistory() {
    if (!window.confirm("Clear all scan history?")) return;
    try {
      await api("/api/history", { method: "DELETE" });
      await loadHistory();
    } catch (err) {
      showError(err.message);
    }
  }

  // --- helpers ---------------------------------------------------------------
  function clamp(n, lo, hi) { return Math.min(hi, Math.max(lo, Number(n) || 0)); }
  function formatNumber(n) { return Number.isInteger(n) ? String(n) : Number(n).toFixed(1).replace(/\.0$/, ""); }
  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  }
  function formatTime(value) {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? "" : d.toLocaleString();
  }

  async function copy(text, button) {
    try {
      await navigator.clipboard.writeText(text);
      const old = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = old; }, 1200);
    } catch {
      showError("Clipboard is not available.");
    }
  }

  function bindKeys() {
    document.addEventListener("keydown", (e) => {
      const input = $("indicator");
      const typing = e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement;
      if (e.key === "/" && document.activeElement !== input && !typing) {
        e.preventDefault();
        input.focus();
        input.select();
      } else if (e.key === "Escape" && document.activeElement === input) {
        input.value = "";
      }
    });
  }

  function init() {
    $("scan-form").addEventListener("submit", runScan);
    $("clear-history").addEventListener("click", clearHistory);
    $("copy-ioc").addEventListener("click", (e) => copy($("ioc").textContent, e.currentTarget));
    $("copy-json").addEventListener("click", (e) => copy($("raw-json").textContent, e.currentTarget));
    $("eml-btn").addEventListener("click", () => $("eml-file").click());
    $("eml-file").addEventListener("change", (e) => scanEmlFile(e.target.files[0]));
    $("bulk-toggle").addEventListener("click", toggleBulk);
    $("bulk-btn").addEventListener("click", runBulk);
    $("decrypt-toggle").addEventListener("click", toggleDecrypt);
    $("crack-file-btn").addEventListener("click", () => $("crack-file").click());
    $("crack-file").addEventListener("change", (e) => crackFile(e.target.files[0]));
    $("export-tlp").addEventListener("change", () => renderExports(currentReport));
    $("hash-btn").addEventListener("click", runHashCrack);
    $("hash-text").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runHashCrack(); }
    });
    $("decode-toggle").addEventListener("click", toggleDecode);
    $("decode-btn").addEventListener("click", runDecode);
    $("decode-text").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runDecode(); }
    });
    $("active-submit-btn").addEventListener("click", runActiveSubmit);
    $("alert-toggle").addEventListener("click", toggleAlert);
    $("alert-btn").addEventListener("click", runAlert);
    $("alert-text").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runAlert(); }
    });
    $("setup-toggle").addEventListener("click", toggleSetup);
    $("setup-refresh").addEventListener("click", loadSetup);
    $("setup-copy-all").addEventListener("click", (e) => {
      if (setupInstallScript) copy(setupInstallScript, e.currentTarget);
    });
    $("twist-toggle").addEventListener("click", toggleTwist);
    $("twist-btn").addEventListener("click", runTwist);
    $("twist-domain").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); runTwist(); } });
    $("bulk-text").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runBulk(); }
    });
    $("history-search").addEventListener("input", (e) => {
      clearTimeout(historyTimer);
      historyTimer = setTimeout(() => { historyQuery = e.target.value.trim(); loadHistory(); }, 200);
    });
    $("back-to-email").addEventListener("click", () => {
      const parent = navStack.pop();
      if (parent) renderReport(parent);
    });
    bindKeys();
    bindDrop();
    loadStatus();
    loadHistory();
    $("indicator").focus();
    // Keeps the local server alive while the HUD is open (see idle shutdown).
    // The header proves it's the HUD (other sites can't send it without a preflight).
    setInterval(() => {
      fetch("/api/heartbeat", { cache: "no-store", headers: { "X-Requested-With": "checker-hud" } }).catch(() => {});
    }, HEARTBEAT_MS);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
