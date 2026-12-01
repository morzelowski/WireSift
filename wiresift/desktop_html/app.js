(() => {
  "use strict";

  const $ = id => document.getElementById(id);
  const supportedThemes = new Set(["dark", "light", "graphite"]);
  const modes = new Set(["pretty", "raw", "hex"]);
  const sideNames = ["request", "response"];
  const rowLimit = 200;
  const headerLimit = 100;
  const idPattern = /^[1-9]\d{0,18}$/;
  const errorCodes = new Set([
    "invalid_request", "project_read_failed", "project_busy", "project_changed", "unsupported_project",
    "encrypted_project", "not_found", "no_project", "busy", "bridgeUnavailable",
  ]);
  const state = {
    locale: "en", project: "", query: "", pages: [null], nextBefore: null, rows: [], selected: null, message: null,
    opening: false, readingHistory: false, readingMessage: false, pendingQuery: false, error: "",
    display: { request: "pretty", response: "pretty" },
  };
  const rowButtons = new Map();
  const bridgeQueue = new Map();
  let nativeReading = false;
  let historyVersion = 0;
  let messageVersion = 0;
  let queryTimer;

  function preference(key, value) {
    try {
      const name = `wiresift-desktop-${key}`;
      if (value !== undefined) localStorage.setItem(name, value);
      return localStorage.getItem(name);
    } catch {
      return null;
    }
  }

  function supportedLocale(value) {
    const tag = typeof value === "string" ? value.toLowerCase().split(/[-_]/)[0] : "";
    if (tag === "pt") return "pt-BR";
    return Object.hasOwn(window.wiresiftLocales, tag) ? tag : null;
  }

  function tr(key, tokens = {}) {
    const text = window.wiresiftLocales[state.locale][key] ?? window.wiresiftLocales.en[key];
    return (text ?? "").replace(/\{(\w+)\}/g, (_, name) => String(tokens[name] ?? ""));
  }

  function humanNumber(value, decimals = 0) {
    return Number.isFinite(value)
      ? new Intl.NumberFormat(state.locale, { maximumFractionDigits: decimals }).format(value) : "—";
  }

  function bodySize(bytes) {
    return Number.isSafeInteger(bytes) && bytes >= 0 ? tr("bodySize", { bytes: humanNumber(bytes) }) : "—";
  }

  function literal(value) {
    return typeof value === "string" ? value : "";
  }

  function node(tag, value = "", className = "") {
    const element = document.createElement(tag);
    if (className) element.className = className;
    element.textContent = value;
    return element;
  }

  function cell(parent, value, className = "") {
    const element = node("td", value, className);
    if (value) element.title = value;
    parent.append(element);
    return element;
  }

  function timestamp(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.valueOf()) ? value : new Intl.DateTimeFormat(state.locale, {
      hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
    }).format(date);
  }

  function renderRows() {
    const container = $("history-rows");
    const restoreFocus = container.contains(document.activeElement);
    const list = document.createDocumentFragment();
    rowButtons.clear();
    for (const row of state.rows) {
      const trNode = node("tr");
      trNode.dataset.rowId = row.id;
      const button = node("button", row.id, "row-button");
      button.type = "button";
      button.title = button.textContent;
      button.setAttribute("aria-label", tr("viewExchange", { id: row.id }));
      cell(trNode, "").append(button);
      rowButtons.set(row.id, button);
      cell(trNode, literal(row.host) || "—");
      cell(trNode, literal(row.method) || "—");
      cell(trNode, literal(row.path) || "—");
      const status = Number.isInteger(row.status) ? row.status : null;
      const statusClass = status >= 500 ? "status-error" : status >= 400 ? "status-warn" : status >= 200 && status < 300 ? "status-good" : "";
      cell(trNode, status === null ? "—" : String(status), statusClass);
      cell(trNode, bodySize(row.bodyBytes));
      cell(trNode, Number.isFinite(row.durationMs) ? `${humanNumber(row.durationMs, 1)} ms` : "—");
      cell(trNode, timestamp(literal(row.startedAt)));
      const marker = cell(trNode, row.bookmarked === true ? "★" : "", "marker");
      if (row.bookmarked === true) marker.setAttribute("aria-label", tr("bookmarked"));
      list.append(trNode);
    }
    container.replaceChildren(list);
    highlightRow();
    if (restoreFocus) rowButtons.get(state.selected)?.focus();
    const empty = $("history-empty");
    empty.hidden = state.rows.length > 0;
    empty.textContent = tr(state.project ? "noExchanges" : "openPrompt");
    $("page-count").textContent = state.project ? tr("onPage", { count: humanNumber(state.rows.length) }) : "";
  }

  function highlightRow() {
    for (const [id, button] of rowButtons) {
      const selected = id === state.selected;
      button.closest("tr").dataset.selected = String(selected);
      button.setAttribute("aria-current", String(selected));
      button.tabIndex = selected || (state.selected === null && id === state.rows[0]?.id) ? 0 : -1;
    }
  }

  function renderMessage(sideName) {
    const selected = state.message?.[sideName];
    const active = state.display[sideName];
    const pre = $(`${sideName}-message`);
    const text = selected ? literal(selected[active]) : "";
    pre.classList.toggle("is-empty", !text);
    const emptyState = selected ? "emptyMessage" : state.readingMessage ? "messageInProgress" : "chooseExchange";
    pre.textContent = text || tr(emptyState);
    $(`${sideName}-size`).textContent = selected ? bodySize(selected.bodyBytes) : "";
    const notice = $(`${sideName}-notice`);
    const notices = [];
    if (selected?.previewTruncated === true) {
      notices.push(tr("previewTruncated"));
      if (Number.isSafeInteger(selected.bodyPreviewBytes) && selected.bodyPreviewBytes >= 0
          && Number.isSafeInteger(selected.bodyBytes) && selected.bodyPreviewBytes < selected.bodyBytes) {
        notices.push(tr("previewBody", { shown: humanNumber(selected.bodyPreviewBytes), total: humanNumber(selected.bodyBytes) }));
      }
    }
    if (selected?.headersOmitted === true) notices.push(tr("headersOmitted"));
    notice.hidden = notices.length === 0;
    notice.textContent = notices.join(" · ");
    for (const button of pre.parentNode.querySelectorAll("[data-mode]")) {
      button.disabled = !selected;
      button.setAttribute("aria-pressed", String(button.dataset.mode === active));
    }
  }

  function valuesList(rows) {
    const list = node("dl");
    for (const [name, value] of rows) list.append(node("dt", name), node("dd", value));
    return list;
  }

  function detailGroup(title, rows, { opened = false, bound = false, empty = "noHeaders" } = {}) {
    const group = node("details");
    group.open = opened;
    group.append(node("summary", title));
    group.append(rows.length ? valuesList(rows) : node("p", tr(empty), "empty"));
    if (bound) group.append(node("p", tr("headersBound", { count: headerLimit }), "empty"));
    return group;
  }

  function renderDetails() {
    const panel = $("details-content");
    const message = state.message;
    if (!message) {
      panel.replaceChildren(node("p", tr(state.readingMessage ? "messageInProgress" : "chooseExchange"), "empty"));
      return;
    }
    const groups = [detailGroup(tr("readOnly"), [
      [tr("method"), literal(message.method) || "—"], [tr("url"), literal(message.url) || "—"],
      [tr("status"), Number.isInteger(message.status) ? String(message.status) : "—"],
    ], { opened: true })];
    for (const side of sideNames) {
      const headers = Array.isArray(message[side].headers) ? message[side].headers : [];
      const items = headers.slice(0, headerLimit).map(entry => [literal(entry?.name), literal(entry?.value)]);
      groups.push(detailGroup(tr(`${side}Headers`), items, {
        bound: headers.length > headerLimit,
        empty: message[side].headersOmitted === true ? "headersOmitted" : "noHeaders",
      }));
    }
    panel.replaceChildren(...groups);
  }

  function renderMessages() {
    for (const side of sideNames) renderMessage(side);
    renderDetails();
  }

  function syncControls() {
    const pagingBlocked = state.opening || state.readingHistory || state.pendingQuery;
    $("open-project").disabled = state.opening;
    $("search").disabled = !state.project || state.opening;
    $("newer").disabled = pagingBlocked || state.pages.length < 2;
    $("older").disabled = pagingBlocked || state.nextBefore === null;
    $("project-name").textContent = state.project || tr("noProject");
    $("project-name").title = state.project;
    let status;
    if (state.error) status = tr(state.error);
    else if (state.opening) status = tr("openInProgress");
    else if (state.readingHistory) status = tr("historyInProgress");
    else if (state.readingMessage) status = tr("messageInProgress");
    else status = state.project ? tr("selectedProject", { project: state.project }) : tr("noProject");
    $("status-indicator").dataset.state = state.error ? "error" : state.project ? "open" : "idle";
    $("status-text").textContent = status;
  }

  function setLocale(locale, persist = false) {
    state.locale = supportedLocale(locale) ?? "en";
    document.documentElement.lang = state.locale;
    $("locale").value = state.locale;
    if (persist) preference("locale", state.locale);
    for (const item of document.querySelectorAll("[data-i18n]")) item.textContent = tr(item.dataset.i18n);
    for (const item of document.querySelectorAll("[data-placeholder]")) item.placeholder = tr(item.dataset.placeholder);
    for (const item of document.querySelectorAll("[data-aria]")) item.setAttribute("aria-label", tr(item.dataset.aria));
    renderRows();
    renderMessages();
    syncControls();
  }

  function setTheme(theme) {
    const current = supportedThemes.has(theme) ? theme : "dark";
    document.body.dataset.theme = current;
    $("theme").value = current;
    preference("theme", current);
  }

  async function callNative(data) {
    const bridge = window.webkit?.messageHandlers?.wiresift;
    if (!bridge || typeof bridge.postMessage !== "function") return { ok: false, error: "bridgeUnavailable" };
    try {
      const response = await bridge.postMessage(data);
      return response && typeof response === "object" ? response : { ok: false, error: "invalid_request" };
    } catch {
      return { ok: false, error: "project_read_failed" };
    }
  }

  async function readNext() {
    if (nativeReading || bridgeQueue.size === 0) return;
    const job = bridgeQueue.values().next().value;
    bridgeQueue.delete(job.data.action);
    nativeReading = true;
    // Keep at most one waiting request of each kind; the native bridge admits one active read.
    const result = job.isCurrent() ? await callNative(job.data) : { ok: false, error: "busy" };
    if (job.data.action !== "open" && result.error === "project_changed") dropChangedProject();
    job.resolve(result);
    nativeReading = false;
    queueMicrotask(readNext);
  }

  function send(data, isCurrent = () => true) {
    return new Promise(resolve => {
      bridgeQueue.get(data.action)?.resolve({ ok: false, error: "busy" });
      bridgeQueue.set(data.action, { data, isCurrent, resolve });
      void readNext();
    });
  }

  function reportedError(response, fallback = "project_read_failed") {
    return errorCodes.has(response.error) ? response.error : fallback;
  }

  function usablePage(response) {
    return response.ok === true && typeof response.project === "string" && response.project !== ""
      && Array.isArray(response.rows);
  }

  function setPage(response) {
    state.project = response.project;
    const seen = new Set();
    state.rows = response.rows.slice(0, rowLimit).filter(row => {
      if (!row || typeof row.id !== "string" || !idPattern.test(row.id) || seen.has(row.id)) return false;
      seen.add(row.id);
      return true;
    });
    state.nextBefore = typeof response.nextBefore === "string" && idPattern.test(response.nextBefore) ? response.nextBefore : null;
  }

  async function selectExchange(id) {
    if (state.opening || !rowButtons.has(id) || (id === state.selected && (state.message || state.readingMessage))) return;
    const version = ++messageVersion;
    state.selected = id;
    state.message = null;
    state.error = "";
    state.readingMessage = true;
    highlightRow();
    renderMessages();
    syncControls();
    const result = await send({ action: "message", id }, () => version === messageVersion);
    if (version !== messageVersion) return;
    state.readingMessage = false;
    if (result.ok === true && result.id === id && result.request && typeof result.request === "object"
        && result.response && typeof result.response === "object") {
      state.message = result;
    } else {
      state.error = reportedError(result, "not_found");
    }
    renderMessages();
    syncControls();
  }

  function showPage(result, preserveSelection) {
    const previous = state.selected;
    setPage(result);
    if (!preserveSelection || !state.rows.some(row => row.id === previous)) {
      ++messageVersion;
      state.selected = null;
      state.message = null;
      state.readingMessage = false;
    }
    renderRows();
    if (!state.selected && state.rows.length) void selectExchange(state.rows[0].id);
    else renderMessages();
    syncControls();
  }

  function dropChangedProject() {
    clearTimeout(queryTimer);
    ++historyVersion;
    state.pendingQuery = state.readingHistory = false;
    state.query = $("search").value = "";
    state.pages = [null];
    state.error = "project_changed";
    showPage({ project: "", rows: [] }, false);
    if (document.activeElement === document.body) $("open-project").focus();
  }

  async function openProject() {
    if (state.opening) return;
    clearTimeout(queryTimer);
    state.pendingQuery = false;
    state.opening = true;
    state.error = "";
    state.readingHistory = state.readingMessage = false;
    ++historyVersion;
    ++messageVersion;
    syncControls();
    renderMessages();
    const result = await send({ action: "open" });
    state.opening = false;
    if (result.ok === true && result.cancelled === true) {
      $("search").value = state.query;
      syncControls();
      if (state.selected && !state.message) void selectExchange(state.selected);
      return;
    }
    if (!usablePage(result)) {
      $("search").value = state.query;
      state.error = reportedError(result);
      syncControls();
      $("open-project").focus();
      return;
    }
    state.query = $("search").value = "";
    state.pages = [null];
    state.error = "";
    $("history-scroll").scrollTop = 0;
    showPage(result, false);
    (rowButtons.get(state.selected) ?? $("search")).focus();
  }

  async function readHistory(query, pages, control) {
    if (!state.project || state.opening) return;
    const restoreFocus = document.activeElement === control;
    const version = ++historyVersion;
    state.readingHistory = true;
    state.error = "";
    syncControls();
    const result = await send({ action: "history", query, before: pages[pages.length - 1] }, () => version === historyVersion);
    if (version !== historyVersion) return;
    state.readingHistory = false;
    if (!usablePage(result)) {
      $("search").value = state.query;
      state.error = reportedError(result);
      syncControls();
      if (restoreFocus && document.activeElement === document.body) control.focus();
      return;
    }
    state.query = query;
    state.pages = pages;
    showPage(result, result.project === state.project);
    $("history-scroll").scrollTop = 0;
    if (restoreFocus && document.activeElement === document.body) {
      (control.disabled ? rowButtons.get(state.selected) ?? $("search") : control).focus();
    }
  }

  function scheduleSearch(immediate = false) {
    clearTimeout(queryTimer);
    if (!state.project || state.opening) return;
    ++historyVersion;
    state.pendingQuery = true;
    syncControls();
    const submit = () => {
      state.pendingQuery = false;
      void readHistory($("search").value.trim(), [null]);
    };
    if (immediate) submit();
    else queryTimer = setTimeout(submit, 160);
  }

  function revealDetails(visible, useToolbarFocus = false) {
    $("details").hidden = !visible;
    $("message-area").classList.toggle("details-hidden", !visible);
    $("details-toggle").setAttribute("aria-pressed", String(visible));
    if (useToolbarFocus) $("details-toggle").focus();
  }

  function bindSplitter(panel, value, minimum, maximum) {
    const handle = Array.from(panel.children).find(child => child.classList.contains("splitter"));
    const vertical = handle.getAttribute("aria-orientation") === "horizontal";
    let pointer = null;
    const set = next => {
      value = Math.max(minimum, Math.min(maximum, next));
      panel.style.setProperty("--split", `${value}%`);
      handle.setAttribute("aria-valuenow", String(Math.round(value)));
    };
    handle.setAttribute("aria-valuemin", String(minimum));
    handle.setAttribute("aria-valuemax", String(maximum));
    set(value);
    handle.addEventListener("pointerdown", event => {
      if (event.button !== 0) return;
      pointer = event.pointerId;
      handle.setPointerCapture(pointer);
    });
    handle.addEventListener("pointermove", event => {
      if (event.pointerId !== pointer) return;
      const box = panel.getBoundingClientRect();
      const extent = vertical ? box.height : box.width;
      if (extent > 0) set((vertical ? event.clientY - box.top : event.clientX - box.left) * 100 / extent);
    });
    const release = event => {
      if (event.pointerId === pointer) pointer = null;
    };
    handle.addEventListener("pointerup", release);
    handle.addEventListener("pointercancel", release);
    handle.addEventListener("lostpointercapture", release);
    handle.addEventListener("keydown", event => {
      const previous = vertical ? "ArrowUp" : "ArrowLeft";
      const next = vertical ? "ArrowDown" : "ArrowRight";
      const requested = { [previous]: value - 3, [next]: value + 3, Home: minimum, End: maximum }[event.key];
      if (typeof requested === "number") {
        event.preventDefault();
        set(requested);
      }
    });
  }

  $("open-project").addEventListener("click", () => void openProject());
  $("search").maxLength = 200;
  $("search").addEventListener("input", () => scheduleSearch());
  $("search").addEventListener("keydown", event => {
    if (!event.isComposing && event.key === "Enter") scheduleSearch(true);
  });
  $("newer").addEventListener("click", event => void readHistory(state.query, state.pages.slice(0, -1), event.currentTarget));
  $("older").addEventListener("click", event => void readHistory(state.query, [...state.pages, state.nextBefore], event.currentTarget));
  $("history-rows").addEventListener("click", event => {
    const id = event.target.closest("[data-row-id]")?.dataset.rowId;
    if (id) void selectExchange(id);
  });
  $("history-scroll").addEventListener("keydown", event => {
    if (state.opening || !state.rows.length || !["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const current = state.rows.findIndex(row => row.id === state.selected);
    const advance = event.key === "ArrowUp" ? current - 1 : current + 1;
    const index = event.key === "Home" ? 0 : event.key === "End" ? state.rows.length - 1 : Math.max(0, Math.min(advance, state.rows.length - 1));
    const id = state.rows[index].id;
    void selectExchange(id);
    rowButtons.get(id)?.focus();
  });
  for (const toolbar of document.querySelectorAll(".message-modes")) {
    toolbar.addEventListener("click", event => {
      const button = event.target.closest("button[data-mode]");
      if (!state.message || !button || !modes.has(button.dataset.mode)) return;
      const side = toolbar.dataset.side;
      state.display[side] = button.dataset.mode;
      renderMessage(side);
    });
  }
  $("details-toggle").addEventListener("click", () => revealDetails($("details").hidden));
  $("close-details").addEventListener("click", () => revealDetails(false, true));
  $("theme").addEventListener("change", event => setTheme(event.target.value));
  $("locale").addEventListener("change", event => setLocale(event.target.value, true));
  document.addEventListener("keydown", event => {
    if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) return;
    if (event.key.toLowerCase() === "o") {
      event.preventDefault();
      void openProject();
    } else if (event.key.toLowerCase() === "f" && !$("search").disabled) {
      event.preventDefault();
      $("search").focus();
      $("search").select();
    }
  });

  bindSplitter($("work-area"), 43, 20, 72);
  bindSplitter($("message-pair"), 50, 25, 75);
  bindSplitter($("message-area"), 76, 51, 82);
  setTheme(preference("theme") ?? window.wiresiftTheme);
  setLocale(preference("locale") ?? window.wiresiftLocale ?? navigator.language);
})();
