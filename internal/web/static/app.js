// Консоль РУСАЛ-веб-аудит. Чистый JS, без библиотек, CDN и внешних шрифтов.
// Все данные отчётов недоверенные: DOM строится только через createElement/createElementNS/textContent (без присвоения HTML-разметки).
"use strict";
(function () {
  var SEVS = ["critical", "high", "medium", "low", "info"];
  var SEV_RU = { critical: "Критических", high: "Высоких", medium: "Средних", low: "Низких", info: "Инфо" };
  var SEV_ONE = { critical: "Критическая", high: "Высокая", medium: "Средняя", low: "Низкая", info: "Инфо" };
  var STATUS_RU = { queued: "В очереди", running: "Выполняется", done: "Завершён", partial: "Частично", canceled: "Отменён", failed: "Ошибка", interrupted: "Прерван",
    ok: "ок", partial: "частично", pending: "ожидает", skipped: "пропущен" };
  var MODULES = {
    http_baseline: "Доступность цели, раскрытие версий в Server / X-Powered-By, базовые защитные заголовки (nosniff, X-Frame-Options, HSTS).",
    tcp_banner: "TCP connect строго по разрешённым портам, пассивные баннеры SSH/FTP/SMTP/БД, определение служб и версий.",
    tls_audit: "Сертификат (срок, имя, цепочка, ключ), TLS 1.0/1.1, слабые шифры, редирект HTTP → HTTPS.",
    http_security: "CSP, Referrer-Policy, Permissions-Policy, HSTS, флаги cookies, CORS, методы OPTIONS/TRACE.",
    auth_audit: "Пассивный разбор WWW-Authenticate (Basic/NTLM/Negotiate) и форм пароля по HTTP — без подбора и NTLM-handshake.",
    template_audit: "Пассивный движок шаблонов в стиле Nuclei: 13 путей (Actuator, OpenAPI, /version, Prometheus, wp-json, server-status, package.json…), только GET/HEAD, защита от SPA-fallback, версии → CVE.",
    exposure_audit: "12 служебных путей внутри префикса цели (.env, .git, swagger, metrics…), защита от soft-404; значения секретов не читаются."
  };
  var BASIC = ["http_baseline", "tls_audit", "http_security"];
  var CVE_RE = /^CVE-\d{4}-\d{4,}$/;
  var RUN_ID_RE = /^[a-zA-Z0-9_-]+$/;
  var MAX_FILE = 2 * 1024 * 1024;
  var SVGNS = "http://www.w3.org/2000/svg";
  var state = { retryOf: null, config: null, tab: "new", runs: [], active: "", runId: null, run: null, timer: null, report: null, slug: null,
    file: null, diff: null, dfilter: "all", runsKey: "" };

  function $(id) { return document.getElementById(id); }
  function qsa(sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function add(parent) { for (var i = 1; i < arguments.length; i++) { if (arguments[i]) parent.appendChild(arguments[i]); } return parent; }
  function svg(tag, attrs, text) {
    var e = document.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, String(attrs[k])); });
    if (text !== undefined) e.textContent = String(text);
    return e;
  }
  function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); }
  function api(url, opts) {
    opts = opts || {};
    opts.headers = opts.headers || {};
    opts.credentials = "same-origin";
    if (opts.method === "POST") opts.headers["X-Audit-UI"] = "1";
    return fetch(url, opts).then(function (r) {
      return r.text().then(function (t) {
        var body = null;
        try { body = t ? JSON.parse(t) : null; } catch (e) { body = { error: t }; }
        if (!r.ok) { var err = new Error((body && body.error) || ("HTTP " + r.status)); err.status = r.status; throw err; }
        return body;
      });
    });
  }
  function fileURL(id, name, dl) {
    return "/api/runs/" + encodeURIComponent(id) + "/files/" + encodeURIComponent(name) + (dl ? "?download=1" : "");
  }
  function statusPill(status, label) {
    var s = String(status || "pending").replace(/[^a-z]/g, "");
    return el("span", "pill st-" + s, label || STATUS_RU[status] || status || "ожидает");
  }
  function fmtMs(ms) { if (!ms) return "—"; return ms < 1000 ? ms + " мс" : (ms / 1000).toFixed(1) + " с"; }
  function validDate(s) { if (!s || String(s).indexOf("0001-") === 0) return null; var d = new Date(s); return isNaN(d.getTime()) ? null : d; }
  function fmtTime(s) { var d = validDate(s); return d ? d.toLocaleString() : "—"; }
  function fmtShort(s) { var d = validDate(s); return d ? d.toLocaleDateString() + " " + d.toLocaleTimeString().slice(0, 5) : "—"; }
  function fmtSize(n) { return n < 1024 ? n + " Б" : n < 1048576 ? (n / 1024).toFixed(1) + " КиБ" : (n / 1048576).toFixed(2) + " МиБ"; }
  function msg(id, text, ok) { var m = $(id); m.textContent = text || ""; m.className = "msg " + (ok ? "ok" : "err"); }
  function sevClass(s) { return String(s || "info").replace(/[^a-z]/g, ""); }

  // ---------- тема ----------
  function setTheme(t) {
    if (t !== "light") t = "dark";
    document.documentElement.setAttribute("data-theme", t);
    $("themeDark").setAttribute("aria-pressed", t === "dark" ? "true" : "false");
    $("themeLight").setAttribute("aria-pressed", t === "light" ? "true" : "false");
    try { localStorage.setItem("rwa-theme", t); } catch (e) { /* localStorage недоступен */ }
  }
  (function initTheme() {
    var t = "dark";
    try { t = localStorage.getItem("rwa-theme") || "dark"; } catch (e) { t = "dark"; }
    setTheme(t);
    $("themeDark").addEventListener("click", function () { setTheme("dark"); });
    $("themeLight").addEventListener("click", function () { setTheme("light"); });
  })();

  // ---------- вкладки ----------
  function showTab(name) {
    state.tab = name;
    qsa(".tab").forEach(function (s) { if (s.id === "tab-" + name) s.classList.remove("hidden"); else s.classList.add("hidden"); });
    qsa(".navbtn").forEach(function (b) { if (b.getAttribute("data-tab") === name) b.classList.add("active"); else b.classList.remove("active"); });
    if (name === "overview") ensureRun();
    if (name === "diff") fillDiffSelectors(true);
  }
  qsa(".navbtn").forEach(function (b) { b.addEventListener("click", function () { showTab(b.getAttribute("data-tab")); }); });
  $("newRunBtn").addEventListener("click", function () { showTab("new"); $("urls").focus(); });
  $("goFirst").addEventListener("click", function () { showTab("new"); $("urls").focus(); });

  // ---------- конфигурация ----------
  function setRPS(v) {
    var c = state.config || { min_rps: 0.25, max_rps: 2 };
    v = Math.max(c.min_rps, Math.min(c.max_rps, Number(v) || c.max_rps));
    $("rps").value = String(v);
    $("rpsOut").textContent = v.toFixed(2);
  }
  function renderModules(c) {
    var grid = $("modGrid"); clear(grid);
    (c.checks || []).forEach(function (name) {
      var l = el("label", "mod");
      var cb = el("input"); cb.type = "checkbox"; cb.value = name; cb.className = "checkcb";
      cb.checked = (c.default_checks || []).indexOf(name) >= 0;
      var sync = function () { if (cb.checked) l.classList.add("on"); else l.classList.remove("on"); };
      cb.addEventListener("change", sync); sync();
      add(l, cb, el("span", "mn", name), el("span", "md", MODULES[name] || "Модуль проверки"));
      grid.appendChild(l);
    });
  }
  function setModules(names) {
    qsa(".checkcb").forEach(function (cb) {
      cb.checked = names === null || names.indexOf(cb.value) >= 0;
      cb.dispatchEvent(new Event("change"));
    });
  }
  function loadConfig() {
    return api("/api/config").then(function (c) {
      state.config = c;
      var r = $("rps"); r.min = c.min_rps; r.max = c.max_rps;
      setRPS(c.default_rps);
      $("moduleTimeout").value = c.module_timeout_sec;
      $("moduleTimeout").max = c.max_module_timeout_sec;
      var ca = c.ca_file || "";
      $("caFile").textContent = ca || "не задан (системные корни)";
      $("hdrCA").textContent = "CA: " + (ca || "системные");
      $("hdrRPS").textContent = "≤ " + c.max_rps + " req/s";
      renderModules(c);
      resetFormDefaults();
    });
  }
  $("rps").addEventListener("input", function () { setRPS(this.value); });
  // Поле «Порты» по умолчанию пустое: пусто = порты из CSV (http_port/https_port/extra_port) или порт из URL.
  function syncPortsWarn() { if ($("ports").value.trim()) $("portsWarn").classList.remove("hidden"); else $("portsWarn").classList.add("hidden"); }
  $("ports").addEventListener("input", syncPortsWarn);
  function resetFormDefaults() {
    // браузер может восстановить старые значения полей при перезагрузке — всегда начинаем с чистых значений по умолчанию
    $("ports").value = ""; syncPortsWarn();
    $("cve").checked = true; $("cveOnline").checked = false;
  }
  qsa(".preset").forEach(function (b) { b.addEventListener("click", function () { setRPS(b.getAttribute("data-rps")); }); });
  $("modAll").addEventListener("click", function () { setModules(null); });
  $("modBasic").addEventListener("click", function () { setModules(BASIC); });
  $("cveOnline").addEventListener("change", function () { if (this.checked) $("cve").checked = true; });
  $("cve").addEventListener("change", function () { if (!this.checked) $("cveOnline").checked = false; });

  // ---------- файл целей (drag-and-drop) ----------
  function setFile(f) {
    if (f) {
      var ext = (f.name.lastIndexOf(".") >= 0 ? f.name.slice(f.name.lastIndexOf(".")) : "").toLowerCase();
      if (ext !== ".txt" && ext !== ".csv") { msg("formMsg", "Файл целей должен быть .txt или .csv"); return; }
      if (f.size > MAX_FILE) { msg("formMsg", "Файл больше 2 МиБ"); return; }
      if (ext === ".csv") $("format").value = "csv";
    }
    if (f) state.retryOf = null; // загружен новый файл — сохранённые входные данные прошлого запуска не используются
    state.file = f || null;
    var chip = $("fileChip");
    if (state.file) {
      $("fileName").textContent = state.file.name; $("fileSize").textContent = fmtSize(state.file.size);
      chip.classList.remove("hidden"); msg("formMsg", "", true);
    } else {
      chip.classList.add("hidden"); $("fileInput").value = "";
    }
  }
  (function initDrop() {
    var dz = $("dropzone");
    dz.addEventListener("click", function () { $("fileInput").click(); });
    dz.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("fileInput").click(); } });
    ["dragenter", "dragover"].forEach(function (n) { dz.addEventListener(n, function (e) { e.preventDefault(); dz.classList.add("over"); }); });
    ["dragleave", "drop"].forEach(function (n) { dz.addEventListener(n, function (e) { e.preventDefault(); dz.classList.remove("over"); }); });
    dz.addEventListener("drop", function (e) {
      var fl = e.dataTransfer && e.dataTransfer.files;
      if (fl && fl.length) setFile(fl[0]);
    });
    $("fileInput").addEventListener("change", function () { setFile(this.files && this.files[0]); });
    $("fileClear").addEventListener("click", function () { setFile(null); });
  })();

  $("urls").addEventListener("input", function () { state.retryOf = null; }); // пользователь правит цели вручную — берём их, а не копию прошлого запуска
  // ---------- запуск ----------
  $("runForm").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var urls = $("urls").value;
    if (state.retryOf) urls = ""; // повтор: цели и CSV берутся на сервере из сохранённых входных данных запуска
    if (!urls.trim() && !state.file && !state.retryOf) { msg("formMsg", "Введите URL или выберите файл .txt/.csv"); return; }
    var fd = new FormData();
    if (urls.trim()) { fd.append("urls", urls); fd.append("format", $("format").value); }
    if (state.file) fd.append("file", state.file, state.file.name);
    if (state.retryOf) fd.append("retry_of", state.retryOf);
    fd.append("rps", $("rps").value);
    fd.append("ports", $("ports").value.trim());
    fd.append("module_timeout_sec", $("moduleTimeout").value);
    var checks = qsa(".checkcb").filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
    if (!checks.length) { msg("formMsg", "Выберите хотя бы один модуль"); return; }
    fd.append("checks", checks.join(","));
    fd.append("cve", $("cve").checked ? "true" : "false");
    fd.append("cve_online", $("cveOnline").checked ? "true" : "false");
    $("startBtn").disabled = true;
    msg("formMsg", "Запуск…", true);
    api("/api/runs", { method: "POST", body: fd }).then(function (run) {
      msg("formMsg", "Запуск " + run.id + " создан", true);
      state.retryOf = null;
      state.runId = null;
      return loadRuns().then(function () { selectRun(run.id); });
    }).catch(function (e) {
      msg("formMsg", e.status === 409 ? "Уже выполняется другой запуск — дождитесь завершения или отмените его" : e.message);
      $("startBtn").disabled = false;
    });
  });
  function cancelRun(id) {
    if (!id) return;
    api("/api/runs/" + encodeURIComponent(id) + "/cancel", { method: "POST" })
      .then(function () { msg("formMsg", "Отмена запрошена", true); poll(); loadRuns(); })
      .catch(function (e) { msg("formMsg", e.message); });
  }
  $("cancelBtn").addEventListener("click", function () { cancelRun(state.active); });
  $("cancelRunBtn").addEventListener("click", function () { cancelRun(state.runId); });

  $("retryBtn").addEventListener("click", function () {
    var run = state.run; if (!run) return;
    var p = run.params || {};
    $("urls").value = (run.targets || []).map(function (t) { return t.url; }).join("\n");
    $("format").value = "txt";
    setFile(null);
    state.retryOf = p.has_input ? run.id : null; // setFile(null) сбрасывать не должен — ставим после
    setRPS(p.rps);
    $("ports").value = p.ports || ""; syncPortsWarn();
    if (p.module_timeout_sec) $("moduleTimeout").value = p.module_timeout_sec;
    setModules(p.checks && p.checks.length ? p.checks : null);
    $("cve").checked = p.cve !== false; $("cveOnline").checked = !!p.cve_online && p.cve !== false;
    showTab("new");
    msg("formMsg", state.retryOf
      ? "Настройки запуска " + run.id + " подставлены. Входные данные (в т.ч. CSV с персональными портами) будут взяты из сохранённой копии запуска — нажмите «Запустить аудит». Если измените список URL или загрузите файл, будет использован он."
      : "Настройки запуска " + run.id + " подставлены, но входные данные этого запуска не сохранены (он создан до обновления): персональные порты CSV не восстановятся — загрузите исходный файл.", true);
  });

  // ---------- история и шапка ----------
  function updateHeader() {
    var st = $("hdrStatus");
    var act = state.runs.filter(function (r) { return r.id === state.active; })[0];
    if (act) { st.textContent = "Идёт скан " + act.done + "/" + act.total; st.className = "pill st-busy"; }
    else { st.textContent = "Готов"; st.className = "pill st-ready"; }
    $("startBtn").disabled = !!state.active;
    $("cancelBtn").disabled = !state.active;
    $("activeHint") && ($("activeHint").textContent = "");
  }
  function miniCount(cls, n) { return el("span", "mini " + cls + (n ? "" : " zero"), (cls === "c" ? "C " : cls === "h" ? "H " : "M ") + n); }
  function renderHistory() {
    var ul = $("runList"); clear(ul);
    $("historyCount").textContent = state.runs.length ? "(" + state.runs.length + ")" : "";
    state.runs.forEach(function (r) {
      var li = el("li", r.id === state.runId ? "sel" : "");
      var top = el("div", "rl-top");
      add(top, el("span", "rl-date", fmtShort(r.created_at)), statusPill(r.status, r.active ? "Идёт " + r.done + "/" + r.total : null));
      var c = r.counts || {};
      var meta = el("div", "rl-meta");
      add(meta, el("span", "", "целей " + r.total), miniCount("c", c.critical || 0), miniCount("h", c.high || 0), miniCount("m", c.medium || 0));
      add(li, top, el("div", "rl-id mono", r.id), meta);
      li.addEventListener("click", function () { selectRun(r.id); });
      ul.appendChild(li);
    });
    if (!state.runs.length) add(ul, el("li", "none", "запусков пока нет"));
  }
  function loadRuns() {
    return api("/api/runs").then(function (d) {
      state.runs = d.runs || []; state.active = d.active || "";
      renderHistory(); updateHeader();
      var key = state.runs.map(function (r) { return r.id + ":" + r.status; }).join(",");
      if (key !== state.runsKey) { state.runsKey = key; if (state.tab === "diff") fillDiffSelectors(false); }
      if (state.tab === "overview" && !state.runId) ensureRun();
      if (state.active && !state.runId) selectRun(state.active);
    }).catch(function (e) { msg("formMsg", e.message); });
  }
  $("refreshRuns").addEventListener("click", loadRuns);

  function ensureRun() {
    if (!state.runs.length) { $("ovEmpty").classList.remove("hidden"); $("ovRun").classList.add("hidden"); return; }
    $("ovEmpty").classList.add("hidden");
    if (!state.runId) { selectRun(state.active || state.runs[0].id, true); return; }
    $("ovRun").classList.remove("hidden");
  }
  function selectRun(id, stay) {
    if (!RUN_ID_RE.test(id)) return;
    state.runId = id; state.run = null; state.report = null; state.slug = null;
    $("fvCard").classList.add("hidden");
    $("ovEmpty").classList.add("hidden"); $("ovRun").classList.remove("hidden");
    renderHistory();
    poll();
    if (!stay || state.tab !== "overview") showTab("overview");
  }

  function poll() {
    if (state.timer) { clearTimeout(state.timer); state.timer = null; }
    var id = state.runId; if (!id) return;
    api("/api/runs/" + encodeURIComponent(id)).then(function (run) {
      if (id !== state.runId) return;
      var wasActive = state.run && state.run.active;
      state.run = run;
      renderRun(run);
      if (run.active) state.timer = setTimeout(poll, 1000);
      else if (wasActive || !state.report) { loadRuns(); autoOpen(run); }
    }).catch(function (e) { msg("formMsg", e.message); });
  }
  function autoOpen(run) {
    if (run.active || state.report || !(run.targets || []).length) return;
    var t = run.targets[0];
    openTarget(run.id, t.slug, t.url, true);
  }

  // ---------- обзор запуска ----------
  function kpi(cls, n, label) {
    var k = el("div", "kpi " + cls);
    add(k, el("div", "n", n), el("div", "l", label));
    return k;
  }
  function exportLink(run, name, label, dl) {
    var a = el("a", "", label); a.href = fileURL(run.id, name, dl);
    if (!dl) { a.target = "_blank"; a.rel = "noopener noreferrer"; } else a.setAttribute("download", name);
    return a;
  }
  function renderRun(run) {
    $("runId").textContent = run.id;
    var st = $("runStatus"); st.className = "pill st-" + sevClass(run.status);
    st.textContent = (STATUS_RU[run.status] || run.status) + (run.cancel_requested && run.active ? " (отмена…)" : "");
    var p = run.params || {};
    $("runMeta").textContent = "Создан " + fmtTime(run.created_at) + " · начат " + fmtTime(run.started_at) + " · завершён " + fmtTime(run.finished_at) +
      " · RPS " + p.rps + " · модули: " + (p.checks || []).join(", ") + " · CVE: " + (p.cve ? (p.cve_online ? "офлайн + онлайн" : "офлайн") : "выкл") +
      (p.ca_file ? " · CA: " + p.ca_file : "") + (run.error ? " · ошибка: " + run.error : "");
    var pct = run.total ? Math.round(100 * run.done / run.total) : 0;
    $("bar").style.width = pct + "%";
    $("progressText").textContent = "Готово " + run.done + " из " + run.total + " целей (" + pct + "%)";
    if (run.active) $("cancelRunBtn").classList.remove("hidden"); else $("cancelRunBtn").classList.add("hidden");
    $("cancelRunBtn").disabled = !!run.cancel_requested;

    var ex = $("exportBox"); clear(ex);
    if (run.summary) {
      add(ex, exportLink(run, "summary.html", "HTML", true), exportLink(run, "summary.md", "Markdown", true), exportLink(run, "summary.json", "JSON", true),
        exportLink(run, "summary.html", "↗ Открыть в новой вкладке", false));
    } else add(ex, el("span", "hint", run.active ? "появится после завершения запуска" : "сводный отчёт отсутствует"));

    var counts = (run.summary && run.summary.total_findings_by_severity) || run.counts || {};
    var kp = $("kpis"); clear(kp);
    add(kp, kpi("k-total", run.total, "Всего целей"));
    SEVS.forEach(function (s) { add(kp, kpi("k-" + s, run.active ? "…" : (counts[s] || 0), SEV_RU[s])); });
    renderChart(counts, run.active);
    renderTargets(run);

    var le = $("loadErrs");
    if ((run.load_errors || []).length) {
      le.classList.remove("hidden"); var ul = le.querySelector("ul"); clear(ul);
      run.load_errors.forEach(function (x) { ul.appendChild(el("li", "", x)); });
    } else le.classList.add("hidden");
    var ev = $("events");
    var atBottom = ev.scrollTop + ev.clientHeight >= ev.scrollHeight - 4;
    ev.textContent = (run.events_dropped ? "… пропущено ранних событий: " + run.events_dropped + "\n" : "") +
      (run.events || []).map(function (e) { var d = validDate(e.at); return (d ? d.toLocaleTimeString() : "") + "  " + e.text; }).join("\n");
    if (atBottom) ev.scrollTop = ev.scrollHeight;
  }

  function renderChart(counts, active) {
    var box = $("chartBox"); clear(box);
    var total = 0; SEVS.forEach(function (s) { total += counts[s] || 0; });
    if (active) { add(box, el("p", "hint", "диаграмма появится после завершения запуска")); return; }
    if (!total) { add(box, el("p", "hint", "находок нет")); return; }
    // donut
    var R = 46, C = 2 * Math.PI * R, off = 0;
    var d = svg("svg", { width: 150, height: 150, viewBox: "0 0 150 150", role: "img", "aria-label": "Распределение находок по критичности" });
    d.appendChild(svg("circle", { "class": "donut-bg", cx: 75, cy: 75, r: R }));
    SEVS.forEach(function (s) {
      var n = counts[s] || 0; if (!n) return;
      var len = C * n / total;
      d.appendChild(svg("circle", { "class": "donut-seg sev-fill-" + s, cx: 75, cy: 75, r: R, "stroke-dasharray": len.toFixed(2) + " " + (C - len).toFixed(2),
        "stroke-dashoffset": (-off).toFixed(2), transform: "rotate(-90 75 75)" }));
      off += len;
    });
    d.appendChild(svg("text", { "class": "svg-big", x: 75, y: 79, "text-anchor": "middle" }, total));
    d.appendChild(svg("text", { "class": "svg-muted", x: 75, y: 96, "text-anchor": "middle" }, "находок"));
    box.appendChild(d);
    // bars
    var W = 420, rowH = 28, max = 0; SEVS.forEach(function (s) { max = Math.max(max, counts[s] || 0); });
    var b = svg("svg", { width: W, height: rowH * SEVS.length + 4, viewBox: "0 0 " + W + " " + (rowH * SEVS.length + 4), role: "img", "aria-label": "Находки по критичности" });
    SEVS.forEach(function (s, i) {
      var n = counts[s] || 0, y = i * rowH + 4, w = max ? Math.max(n ? 3 : 0, Math.round(250 * n / max)) : 0;
      b.appendChild(svg("text", { "class": "svg-text", x: 0, y: y + 15 }, SEV_ONE[s]));
      b.appendChild(svg("rect", { "class": "bar-rect sev-fill-" + s, x: 90, y: y, width: w, height: 18, rx: 4 }));
      b.appendChild(svg("text", { "class": "svg-text", x: 96 + w, y: y + 14 }, n));
    });
    box.appendChild(b);
  }

  function renderTargets(run) {
    var tb = document.querySelector("#targetsTable tbody"); clear(tb);
    (run.targets || []).forEach(function (t) {
      var tr = el("tr", run.active ? "" : "clickable" + (t.slug === state.slug ? " sel" : ""));
      add(tr, el("td", "", t.url));
      var tds = el("td"); tds.appendChild(statusPill(t.status)); tr.appendChild(tds);
      var tdm = el("td");
      Object.keys(t.modules || {}).sort().forEach(function (m) {
        var s = t.modules[m]; tdm.appendChild(el("span", "mpill st-" + sevClass(s), m + ": " + (STATUS_RU[s] || s)));
      });
      tr.appendChild(tdm);
      add(tr, el("td", "", t.findings), el("td", "", t.services), el("td", "", fmtMs(t.duration_ms)));
      var tdl = el("td", "tlinks");
      if (!run.active) {
        [["html", true], ["json", true], ["md", true]].forEach(function (x) {
          var a = el("a", "", x[0]); a.href = fileURL(run.id, t.slug + "." + x[0], true); a.setAttribute("download", t.slug + "." + x[0]);
          a.addEventListener("click", function (e) { e.stopPropagation(); });
          tdl.appendChild(a);
        });
        var o = el("a", "", "↗"); o.href = fileURL(run.id, t.slug + ".html", false); o.target = "_blank"; o.rel = "noopener noreferrer"; o.title = "Открыть HTML-отчёт в новой вкладке";
        o.addEventListener("click", function (e) { e.stopPropagation(); });
        tdl.appendChild(o);
      }
      tr.appendChild(tdl);
      tr.addEventListener("click", function () { if (!run.active) openTarget(run.id, t.slug, t.url, false); });
      tb.appendChild(tr);
    });
  }

  // ---------- находки цели ----------
  function openTarget(id, slug, url, quiet) {
    api(fileURL(id, slug + ".json")).then(function (rep) {
      state.report = rep; state.slug = slug;
      var sel = $("fvSelect"); clear(sel);
      ((state.run && state.run.targets) || []).forEach(function (t) {
        var o = el("option", "", t.url + " (" + t.findings + ")"); o.value = t.slug; if (t.slug === slug) o.selected = true; sel.appendChild(o);
      });
      sel.value = slug;
      var mods = {};
      (rep.findings || []).forEach(function (f) { String(f.module || "").split(",").forEach(function (m) { m = m.trim(); if (m) mods[m] = 1; }); });
      var fm = $("fModule"); clear(fm);
      var all = el("option", "", "Модуль: все"); all.value = ""; fm.appendChild(all);
      Object.keys(mods).sort().forEach(function (m) { var o = el("option", "", m); o.value = m; fm.appendChild(o); });
      var tl = $("targetLimits"); clear(tl);
      (rep.limitations || []).forEach(function (l) { tl.appendChild(el("li", "", l)); });
      if (!(rep.limitations || []).length) tl.appendChild(el("li", "", "ограничений не зафиксировано"));
      $("fvCard").classList.remove("hidden");
      if (state.run) renderTargets(state.run);
      renderFindings();
      if (!quiet) $("fvCard").scrollIntoView({ behavior: "smooth" });
    }).catch(function (e) { msg("formMsg", e.message); });
  }
  $("fvSelect").addEventListener("change", function () {
    var slug = this.value, t = ((state.run && state.run.targets) || []).filter(function (x) { return x.slug === slug; })[0];
    if (t && state.run) openTarget(state.run.id, t.slug, t.url, true);
  });
  (function initFilters() {
    var fs = $("fSev");
    SEVS.forEach(function (s) { var o = el("option", "", SEV_ONE[s]); o.value = s; fs.appendChild(o); });
    ["fSev", "fStatus", "fModule"].forEach(function (id) { $(id).addEventListener("change", renderFindings); });
    $("fSearch").addEventListener("input", renderFindings);
  })();

  function copyText(text, btn) {
    var done = function () { var old = btn.textContent; btn.textContent = "Скопировано ✓"; setTimeout(function () { btn.textContent = old; }, 1500); };
    var fallback = function () {
      var ta = el("textarea"); ta.value = text; ta.className = "visually-hidden"; document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); done(); } catch (e) { btn.textContent = "Не удалось"; }
      document.body.removeChild(ta);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, fallback); else fallback();
  }
  function section(parent, label, text, copy) {
    if (!text) return;
    var lb = el("div", "lb", label);
    if (copy) {
      var b = el("button", "ghost small", "Копировать"); b.type = "button";
      b.addEventListener("click", function (e) { e.preventDefault(); copyText(text, b); });
      lb.appendChild(b);
    }
    add(parent, lb, el("pre", "", text));
  }
  function cveLinks(list) {
    var box = el("span", "cvelinks");
    (list || []).forEach(function (id) {
      if (CVE_RE.test(id)) {
        var a = el("a", "tag", id); a.href = "https://nvd.nist.gov/vuln/detail/" + id; a.target = "_blank"; a.rel = "noopener noreferrer"; box.appendChild(a);
      } else box.appendChild(el("span", "tag", id));
      box.appendChild(document.createTextNode(" "));
    });
    return box;
  }
  function findingCard(f) {
    var sev = sevClass(f.severity);
    var d = el("details", "finding f-" + sev);
    if (sev === "critical" || sev === "high") d.setAttribute("open", "");
    var sm = el("summary");
    var title = el("div", "ftitle", f.title);
    var bd = el("div", "fbadges");
    add(bd, el("span", "sevb " + sev, SEV_ONE[sev] || sev), el("span", "tag " + sevClass(f.status), f.status), el("span", "tag", f.module));
    if (f.port) bd.appendChild(el("span", "tag", "порт " + f.port));
    if (f.component) bd.appendChild(el("span", "tag", f.component + (f.version ? " " + f.version : "")));
    if (typeof f.cvss_v31 === "number") bd.appendChild(el("span", "tag cvss", "CVSS v3.1 " + f.cvss_v31.toFixed(1)));
    if (f.cve && f.cve.length) bd.appendChild(cveLinks(f.cve));
    add(sm, title, bd);
    var body = el("div", "fbody");
    if (typeof f.cvss_v31 === "number") {
      var v = el("div", "vec", "CVSS v3.1: " + f.cvss_v31.toFixed(1) + (f.cvss_vector ? " · " + f.cvss_vector : "") + (f.cvss_source ? " · источник: " + f.cvss_source : ""));
      body.appendChild(v);
    }
    section(body, "Описание", f.description);
    section(body, "Обоснование критичности", f.severity_rationale);
    section(body, "Evidence", f.evidence, true);
    section(body, "Рекомендация", f.recommendation);
    add(d, sm, body);
    return d;
  }
  function renderFindings() {
    var rep = state.report; if (!rep) return;
    var sev = $("fSev").value, st = $("fStatus").value, mod = $("fModule").value, q = $("fSearch").value.trim().toLowerCase();
    var list = (rep.findings || []).filter(function (f) {
      if (sev && f.severity !== sev) return false;
      if (st && f.status !== st) return false;
      if (mod && String(f.module || "").split(",").map(function (x) { return x.trim(); }).indexOf(mod) < 0) return false;
      if (q) {
        var hay = [f.title, (f.cve || []).join(" "), f.evidence, f.recommendation, f.description, f.component].join("\n").toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
    $("fCount").textContent = "показано " + list.length + " из " + (rep.findings || []).length;
    var box = $("findings"); clear(box);
    list.forEach(function (f) { box.appendChild(findingCard(f)); });
    if (!list.length) box.appendChild(el("p", "hint", (rep.findings || []).length ? "нет находок по выбранным фильтрам" : "находок нет — проверки не выявили замечаний (см. ограничения цели)"));
  }

  // ---------- Diff ----------
  function finished(r) { return r.status !== "queued" && r.status !== "running" && !r.active; }
  function runLabel(r) { return fmtShort(r.created_at) + " · " + r.id + " · " + (STATUS_RU[r.status] || r.status); }
  function fillDiffSelectors(force) {
    var fin = state.runs.filter(finished);
    var b = $("dBase"), h = $("dHead");
    var prevB = b.value, prevH = h.value;
    if (!force && b.children.length === fin.length && prevB) return;
    clear(b); clear(h);
    fin.forEach(function (r) {
      var o1 = el("option", "", runLabel(r)); o1.value = r.id; b.appendChild(o1);
      var o2 = el("option", "", runLabel(r)); o2.value = r.id; h.appendChild(o2);
    });
    var ids = fin.map(function (r) { return r.id; });
    if (fin.length >= 2) {
      b.value = ids.indexOf(prevB) >= 0 ? prevB : ids[1];
      h.value = ids.indexOf(prevH) >= 0 ? prevH : ids[0];
    } else if (fin.length === 1) { b.value = ids[0]; h.value = ids[0]; }
    if (fin.length < 2) msg("dMsg", "Для сравнения нужны минимум два завершённых запуска", false); else $("dMsg").textContent = "";
  }
  function runDiff(base, head) {
    if (!base || !head) { msg("dMsg", "Выберите оба запуска"); return; }
    msg("dMsg", "Сравнение…", true);
    api("/api/diff?base=" + encodeURIComponent(base) + "&head=" + encodeURIComponent(head)).then(function (d) {
      state.diff = d; $("dMsg").textContent = "";
      $("dResult").classList.remove("hidden");
      renderDiff();
    }).catch(function (e) { $("dResult").classList.add("hidden"); msg("dMsg", e.message); });
  }
  $("dRun").addEventListener("click", function () { runDiff($("dBase").value, $("dHead").value); });
  $("dLast").addEventListener("click", function () {
    var fin = state.runs.filter(finished);
    if (fin.length < 2) { msg("dMsg", "Для сравнения нужны минимум два завершённых запуска"); return; }
    $("dHead").value = fin[0].id; $("dBase").value = fin[1].id;
    runDiff(fin[1].id, fin[0].id);
  });
  qsa(".dfilt").forEach(function (b) {
    b.addEventListener("click", function () {
      state.dfilter = b.getAttribute("data-f");
      qsa(".dfilt").forEach(function (x) { if (x === b) x.classList.add("active"); else x.classList.remove("active"); });
      renderDiff();
    });
  });
  function diffItem(f, kind) {
    var sev = sevClass(f.severity);
    var d = el("details", "ditem d-" + kind);
    var sm = el("summary");
    add(sm, el("span", "dmark", kind === "new" ? "+" : kind === "resolved" ? "−" : kind === "unverified" ? "?" : kind === "changed" ? "~" : "="),
      el("span", "sevb " + sev, SEV_ONE[sev] || sev), el("span", "ftitle", f.title), el("span", "tag", f.module));
    if (f.port) sm.appendChild(el("span", "tag", "порт " + f.port));
    if (f.base_severity) sm.appendChild(el("span", "tag", "было: " + (SEV_ONE[sevClass(f.base_severity)] || f.base_severity)));
    if (f.base_version) sm.appendChild(el("span", "tag", "версия была: " + f.base_version));
    if (f.base_title) sm.appendChild(el("span", "tag", "заголовок был: " + f.base_title));
    if (f.reason) sm.appendChild(el("span", "tag warn", "не перепроверено: " + f.reason));
    if (typeof f.cvss_v31 === "number") sm.appendChild(el("span", "tag cvss", "CVSS " + f.cvss_v31.toFixed(1)));
    if (f.cve && f.cve.length) sm.appendChild(cveLinks(f.cve));
    var body = el("div", "fbody");
    section(body, "Evidence", f.evidence, true);
    section(body, "Рекомендация", f.recommendation);
    add(d, sm, body);
    return d;
  }
  function renderDiff() {
    var d = state.diff; if (!d) return;
    var k = $("dKpis"); clear(k);
    add(k, kpi("k-new", "+" + d.new_total, "Новых"), kpi("k-res", "−" + d.resolved_total, "Исправленных (доказано)"),
      kpi("k-unv", "?" + (d.unverified_total || 0), "Не перепроверено"), kpi("k-chg", "~" + (d.changed_total || 0), "Изменились"), kpi("k-same", d.unchanged_total, "Без изменений"),
      kpi("k-total", (d.added_targets || []).length + " / " + (d.removed_targets || []).length, "Целей добавлено / убрано"),
      kpi("k-total", (d.common_targets || []).length, "Общих целей"));
    var dl = $("dDelta"); clear(dl);
    SEVS.forEach(function (s) {
      var v = (d.delta_by_severity || {})[s] || 0;
      var box = el("div", "delta " + (v > 0 ? "up" : v < 0 ? "down" : "zero"));
      add(box, el("div", "dv", (v > 0 ? "+" : v < 0 ? "−" : "") + Math.abs(v)), el("div", "dl", SEV_ONE[s]),
        el("div", "dd", "было " + ((d.base_by_severity || {})[s] || 0) + " → стало " + ((d.head_by_severity || {})[s] || 0)));
      dl.appendChild(box);
    });
    var w = $("dWarn"); clear(w);
    (d.warnings || []).forEach(function (x) { w.appendChild(el("li", "", x)); });
    var list = $("dList"); clear(list);
    var f = state.dfilter, shown = 0;
    (d.targets || []).forEach(function (t) {
      var items = [];
      if (f === "all" || f === "new") (t.new || []).forEach(function (x) { items.push([x, "new"]); });
      if (f === "all" || f === "resolved") (t.resolved || []).forEach(function (x) { items.push([x, "resolved"]); });
      if (f === "all" || f === "unverified") (t.unverified || []).forEach(function (x) { items.push([x, "unverified"]); });
      if (f === "all" || f === "changed") (t.changed || []).forEach(function (x) { items.push([x, "changed"]); });
      if (f === "all" || f === "unchanged") (t.unchanged || []).forEach(function (x) { items.push([x, "unchanged"]); });
      var targetChanged = t.state !== "common";
      if (!items.length && !(f === "all" && targetChanged)) return;
      shown++;
      var box = el("div", "dtarget");
      var hd = el("div", "dthead");
      add(hd, el("span", "u", t.url),
        el("span", "pill " + (t.state === "added" ? "st-running" : t.state === "removed" ? "st-skipped" : "st-ok"), t.state === "added" ? "цель добавлена" : t.state === "removed" ? "цель убрана" : "общая цель"),
        el("span", "dcount n", "+" + (t.new || []).length), el("span", "dcount r", "−" + (t.resolved || []).length), el("span", "dcount v", "?" + (t.unverified || []).length), el("span", "dcount c", "~" + (t.changed || []).length), el("span", "dcount u", "=" + (t.unchanged || []).length));
      box.appendChild(hd);
      items.forEach(function (x) { box.appendChild(diffItem(x[0], x[1])); });
      list.appendChild(box);
    });
    if (!shown) list.appendChild(el("p", "hint", "нет изменений по выбранному фильтру"));
  }

  // ---------- старт ----------
  loadConfig().then(loadRuns).then(function () { if (state.runs.length && !state.active) { /* остаёмся на «Новый запуск» */ } }).catch(function (e) { msg("formMsg", e.message); });
  setInterval(function () { if (!document.hidden) loadRuns(); }, 3000);
})();
