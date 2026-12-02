(() => {
  "use strict";

  const $ = id => document.getElementById(id);
  const supportedThemes = new Set(["dark", "light", "graphite"]);
  const modes = new Set(["pretty", "raw", "hex"]);
  const sideNames = ["request", "response"];
  const rowLimit = 200;
  const headerLimit = 100;
  const annotationLimit = 4096;
  const idPattern = /^[1-9]\d{0,18}$/;
  const captureAvailable = window.wiresiftCapabilities?.capture === true;
  const captureActions = new Set(["captureStart", "captureStatus", "captureStop"]);
  const captureHosts = new Set(["127.0.0.1", "::1"]);
  const captureAddress = /^(127\.0\.0\.1|\[::1\]):([1-9]\d{0,4})$/;
  const captureLabels = {
    idle: "captureIdle", starting: "captureStarting", running: "captureRunning",
    stopping: "captureStopping", stopped: "captureStopped", error: "captureStatusError",
  };
  const errorCodes = new Set([
    "invalid_request", "project_read_failed", "project_create_failed", "project_created_unavailable",
    "project_exists", "project_busy", "project_changed", "unsupported_project",
    "unlock_failed", "encryption_unavailable", "not_found", "no_project", "busy", "bridgeUnavailable",
    "annotation_save_failed", "annotation_save_unconfirmed",
    "capture_unavailable", "capture_start_failed", "capture_stop_failed", "capture_unconfirmed",
  ]);
  function workspaceState(display = { request: "pretty", response: "pretty" }) {
    return {
      query: "", pages: [null], nextBefore: null, rows: [], selected: null, message: null,
      version: 0, loaded: false, readingPage: false, readingMessage: false, error: "",
      display, focus: null, scrollTop: 0, failedAnnotation: null,
    };
  }

  function resourceState() {
    return { roots: new Map(), items: new Map(), selected: null, focus: null, expanded: new Set(), omittedCount: 0, visible: [] };
  }

  const state = { locale: "en", project: "", view: "proxy", projectAction: null, pendingQuery: false, error: "" };
  const settings = { source: null, category: "appearance", editorOpen: true };
  let proxy = workspaceState();
  let target = workspaceState();
  let resources = resourceState();
  const current = () => state.view === "proxy" ? proxy : target;
  const shownRows = () => state.view === "proxy" ? proxy.rows : resources.items.get(resources.selected)?.rows ?? [];
  const rowButtons = new Map();
  let comparisonBaseline = null;
  let comparison = null;
  const annotationDrafts = new Map();
  let visibleDraft = null;
  let reopenDraft = null;
  let pendingAnnotation = null;
  const capture = { pending: "", snapshot: null, error: "", uncertain: false, shownSaved: 0, heldHistory: false, searchDeferred: false };
  const captureActive = () => capture.uncertain || capture.snapshot?.state === "running";
  const captureLocked = () => Boolean(capture.pending) || captureActive();
  const workspaceLocked = () => state.projectAction !== null || pendingAnnotation !== null || captureLocked();
  const readLocked = space => state.projectAction !== null || pendingAnnotation !== null
    || Boolean(capture.pending) || capture.uncertain || (space !== proxy && captureActive());
  const bridgeQueue = new Map();
  let nativeReading = false;
  let messageVersion = 0;
  let queryTimer;
  let captureTimer;
  let captureVersion = 0;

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

  function buildResources() {
    const previous = resources;
    resources = resourceState();
    resources.omittedCount = previous.omittedCount;
    const query = target.query.trim().toLowerCase();
    function add(items, parent, kind, origin, path, title, row) {
      const key = JSON.stringify([kind, origin, path]);
      let item = items.get(key);
      if (!item) {
        item = { key, kind, parent, title, origin, fullLabel: path || origin, children: new Map(), rows: [] };
        items.set(key, item);
        resources.items.set(key, item);
      }
      item.rows.push(row);
      return item;
    }

    for (const row of target.rows) {
      if (query && !`${row.origin} ${row.path}`.toLowerCase().includes(query)) continue;
      let item = add(resources.roots, null, "origin", row.origin, "", row.origin, row);
      let start = 1;
      // Collapse any deeper suffix into the exact path leaf to bound the number of tree items.
      for (let depth = 0; depth < 8; depth++) {
        const slash = row.path.indexOf("/", start);
        if (slash < 0) break;
        const exactPrefix = row.path.slice(0, slash + 1);
        item = add(item.children, item, "directory", row.origin, exactPrefix, row.path.slice(start, slash + 1), row);
        start = slash + 1;
      }
      add(item.children, item, "path", row.origin, row.path, row.path.slice(start) || "/", row);
    }

    resources.expanded = new Set([...previous.expanded].filter(key => resources.items.has(key)));
    const selected = resources.items.get(previous.selected) ?? resources.roots.values().next().value;
    resources.selected = selected?.key ?? null;
    resources.focus = resources.items.has(previous.focus) ? previous.focus : resources.selected;
    for (let item = selected; item; item = item.parent) {
      if (item.children.size) resources.expanded.add(item.key);
    }
    if (query) {
      for (const item of resources.items.values()) if (item.children.size) resources.expanded.add(item.key);
    }
  }

  function renderTree(takeFocus = false) {
    const tree = $("resource-tree");
    const restoreFocus = takeFocus || tree.contains(document.activeElement);
    const list = document.createDocumentFragment();
    resources.visible = [];
    function append(items, depth) {
      let position = 0;
      for (const item of items.values()) {
        const button = node("button", "", "tree-item");
        button.type = "button";
        button.dataset.resourceKey = item.key;
        button.dataset.resourceKind = item.kind;
        button.dataset.resourceLabel = item.fullLabel;
        button.title = item.fullLabel;
        button.style.setProperty("--depth", String(depth));
        button.setAttribute("role", "treeitem");
        button.setAttribute("aria-level", String(depth + 1));
        button.setAttribute("aria-posinset", String(++position));
        button.setAttribute("aria-setsize", String(items.size));
        button.setAttribute("aria-selected", String(resources.selected === item.key));
        const expanded = resources.expanded.has(item.key);
        const arrow = node("span", "", "tree-expander");
        arrow.setAttribute("aria-hidden", "true");
        if (item.children.size) {
          button.setAttribute("aria-expanded", String(expanded));
          arrow.textContent = expanded ? "▾" : "▸";
          arrow.dataset.expand = "true";
        }
        button.append(arrow, node("span", item.title, "tree-label"));
        resources.visible.push({ item, button });
        list.append(button);
        if (expanded) append(item.children, depth + 1);
      }
    }
    append(resources.roots, 0);
    tree.replaceChildren(list);
    tree.tabIndex = resources.visible.length ? -1 : 0;
    const focused = resources.visible.find(entry => entry.item.key === resources.focus) ?? resources.visible[0];
    focusResource(focused, restoreFocus);
    const empty = $("tree-empty");
    const loadError = !target.loaded && (target.error || state.error);
    const text = !state.project ? "openPrompt" : target.readingPage ? "resourceLoading"
      : loadError || (target.query ? "resourceNoMatches" : "resourceEmpty");
    empty.hidden = resources.visible.length > 0;
    empty.textContent = tr(text);
    $("retry-resources").hidden = !state.project || !loadError || target.readingPage || workspaceLocked();
    const omitted = $("resources-omitted");
    omitted.hidden = resources.omittedCount === 0;
    omitted.textContent = tr("resourceOmitted", { count: humanNumber(resources.omittedCount) });
  }

  function focusResource(entry, takeFocus = true) {
    resources.focus = entry?.item.key ?? null;
    for (const { button } of resources.visible) button.tabIndex = button === entry?.button ? 0 : -1;
    if (takeFocus) (entry?.button ?? $("resource-tree")).focus();
  }

  function toggleResource(item) {
    if (resources.expanded.has(item.key)) resources.expanded.delete(item.key);
    else resources.expanded.add(item.key);
    resources.focus = item.key;
    renderTree(true);
  }

  function renderRows() {
    const container = $("history-rows");
    const restoreFocus = container.contains(document.activeElement);
    const list = document.createDocumentFragment();
    rowButtons.clear();
    for (const row of shownRows()) {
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
      if (state.view === "proxy") {
        cell(trNode, bodySize(row.bodyBytes));
        cell(trNode, Number.isFinite(row.durationMs) ? `${humanNumber(row.durationMs, 1)} ms` : "—");
        cell(trNode, timestamp(literal(row.startedAt)));
        setBookmarkMarker(cell(trNode, "", "marker"), row.bookmarked === true);
      }
      list.append(trNode);
    }
    container.replaceChildren(list);
    highlightRow();
    if (restoreFocus) rowButtons.get(current().selected)?.focus();
    const empty = $("history-empty");
    empty.hidden = shownRows().length > 0;
    empty.textContent = tr(state.project ? "noExchanges" : "openPrompt");
    $("page-count").textContent = state.project ? tr("onPage", { count: humanNumber(shownRows().length) }) : "";
    if (state.view === "target") {
      const item = resources.items.get(resources.selected);
      const label = item ? item.kind === "origin" ? item.origin : item.origin + item.fullLabel : "";
      $("resource-selection").textContent = $("resource-selection").title = label;
    }
  }

  function highlightRow() {
    for (const [id, button] of rowButtons) {
      const selected = id === current().selected;
      button.closest("tr").dataset.selected = String(selected);
      button.setAttribute("aria-current", String(selected));
      button.tabIndex = selected || (current().selected === null && id === shownRows()[0]?.id) ? 0 : -1;
    }
  }

  function setBookmarkMarker(marker, bookmarked) {
    marker.textContent = bookmarked ? "★" : "";
    if (bookmarked) marker.setAttribute("aria-label", tr("bookmarked"));
    else marker.removeAttribute("aria-label");
  }

  function renderMessage(sideName) {
    const selected = current().message?.[sideName];
    const active = current().display[sideName];
    const emptyState = current().readingMessage ? "messageInProgress" : "chooseExchange";
    renderPreview(sideName, selected, active, emptyState);
    for (const button of $(`${sideName}-panel`).querySelectorAll("[data-mode]")) {
      button.disabled = !selected;
      button.setAttribute("aria-pressed", String(button.dataset.mode === active));
    }
  }

  function renderPreview(prefix, selected, mode, emptyState = "emptyMessage") {
    const pre = $(`${prefix}-message`);
    const text = literal(selected?.[mode]);
    pre.classList.toggle("is-empty", !text);
    pre.textContent = text || tr(selected ? "emptyMessage" : emptyState);
    $(`${prefix}-size`).textContent = selected ? bodySize(selected.bodyBytes) : "";
    const notice = $(`${prefix}-notice`);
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
  }

  function syncComparisonActions() {
    const available = Boolean(state.project) && state.view === "proxy";
    const ready = available && !settings.source && !comparison && !workspaceLocked()
      && !annotationReadingPage() && Boolean(proxy.message);
    $("comparison-actions").hidden = !available;
    $("compare-set-baseline").disabled = !ready || comparisonBaseline === proxy.selected;
    $("compare-open").disabled = !ready || !comparisonBaseline || comparisonBaseline === proxy.selected;
    const baseline = $("compare-baseline");
    baseline.hidden = !comparisonBaseline;
    const label = comparisonBaseline ? tr("compareBaselineId", { id: comparisonBaseline }) : "";
    if (baseline.textContent !== label) baseline.textContent = label;
  }

  function renderComparison() {
    if (!comparison) return;
    const { exchanges, side, mode, error } = comparison;
    const ready = exchanges.length === 2;
    $("comparison-controls").hidden = $("comparison-pair").hidden = !ready;
    let status = error || "compareReading";
    if (ready) {
      for (const [prefix, exchange] of [["baseline", exchanges[0]], ["selected", exchanges[1]]]) {
        $(`${prefix}-title`).textContent = tr(prefix === "baseline" ? "compareBaselineId" : "compareSelectedId", { id: exchange.id });
        const target = $(`${prefix}-target`);
        target.textContent = target.title = `${literal(exchange.method)} ${literal(exchange.url)}`;
        renderPreview(prefix, exchange[side], mode);
      }
      const [left, right] = exchanges.map(exchange => exchange[side]);
      const incomplete = [left, right].some(message => message.previewTruncated === true || message.headersOmitted === true);
      status = left[mode] !== right[mode] ? "compareDifferentPreview"
        : incomplete ? "compareIncomplete" : "compareSamePreview";
      for (const button of $("comparison-controls").querySelectorAll("button")) {
        const selected = button.dataset.comparisonMode ?? button.dataset.comparisonSide;
        button.setAttribute("aria-pressed", String(selected === mode || selected === side));
      }
    }
    const label = tr(status);
    if ($("comparison-status").textContent !== label) $("comparison-status").textContent = label;
  }

  function closeComparison(takeFocus = true) {
    if (!comparison) return;
    comparison = null;
    $("comparison-status").textContent = "";
    for (const prefix of ["baseline", "selected"]) {
      $(`${prefix}-title`).textContent = "";
      const target = $(`${prefix}-target`);
      target.textContent = target.title = "";
      renderPreview(prefix, null, "raw");
    }
    syncControls();
    $("history-scroll").scrollTop = proxy.scrollTop;
    if (takeFocus) (rowButtons.get(proxy.selected) ?? $("search")).focus({ preventScroll: true });
  }

  async function openComparison() {
    if ($("compare-open").disabled || comparison) return;
    const session = { exchanges: [], side: "request", mode: "raw", error: "" };
    const ids = [comparisonBaseline, proxy.selected];
    const isCurrent = () => comparison === session;
    proxy.scrollTop = $("history-scroll").scrollTop;
    comparison = session;
    syncControls();
    renderComparison();
    $("compare-back").focus();
    for (const id of ids) {
      const result = await send({ action: "message", id }, isCurrent);
      if (!isCurrent()) return;
      if (!usableMessage(result, id)) {
        session.error = reportedError(result);
        break;
      }
      session.exchanges.push(result);
    }
    renderComparison();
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

  function noteProblem(note) {
    let count = 0;
    for (const character of note) {
      const codePoint = character.codePointAt(0);
      if (codePoint === 0 || (codePoint >= 0xd800 && codePoint <= 0xdfff)) return "annotationInvalid";
      if (++count > annotationLimit) return "annotationTooLong";
    }
    return "";
  }

  function usableAnnotation(value) {
    return typeof value?.note === "string" && typeof value.bookmarked === "boolean" && !noteProblem(value.note);
  }

  function draftChanged(draft) {
    return draft.note !== draft.saved.note || draft.bookmarked !== draft.saved.bookmarked;
  }

  function annotationReadingPage() {
    return current().readingPage || (current() === proxy && state.pendingQuery);
  }

  function syncAnnotationControls() {
    const note = $("annotation-note");
    const status = $("annotation-status");
    const locked = !visibleDraft || Boolean(reopenDraft) || workspaceLocked();
    const problem = visibleDraft ? noteProblem(visibleDraft.note) : "";
    const code = reopenDraft ? "annotationDraftKept" : problem || (pendingAnnotation ? "annotationSaving" : visibleDraft?.status);
    note.readOnly = locked;
    note.setAttribute("aria-invalid", String(Boolean(problem)));
    $("annotation-bookmarked").disabled = locked;
    $("annotation-save").disabled = locked || annotationReadingPage() || Boolean(problem) || !draftChanged(visibleDraft);
    $("annotation-form").setAttribute("aria-busy", String(Boolean(pendingAnnotation)));
    status.dataset.error = String(Boolean(problem) || Boolean(visibleDraft?.status && visibleDraft.status !== "annotationSaved"));
    const text = code ? tr(code, { count: humanNumber(annotationLimit), id: visibleDraft?.id }) : "";
    if (status.textContent !== text) status.textContent = text;
  }

  function renderAnnotation() {
    // Keep drafts while their rows are in either loaded page, plus the latest failed save per workspace.
    const retained = new Set([proxy.selected, target.selected, proxy.failedAnnotation, target.failedAnnotation]);
    for (const space of [proxy, target]) for (const row of space.rows) retained.add(row.id);
    for (const id of annotationDrafts.keys()) {
      if (!retained.has(id)) annotationDrafts.delete(id);
    }
    const { message, selected } = current();
    let draft = reopenDraft;
    if (state.project && message?.id === selected && usableAnnotation(message.annotation)) {
      draft = annotationDrafts.get(selected);
      if (!draft) {
        const saved = message.annotation;
        draft = { id: selected, saved, note: saved.note, bookmarked: saved.bookmarked, status: "" };
        annotationDrafts.set(selected, draft);
      }
    }
    const editor = $("annotation-editor");
    editor.hidden = !draft;
    $("annotation-unavailable").hidden = message?.annotation !== null || Boolean(draft);
    if (draft !== visibleDraft) {
      $("annotation-note").value = draft?.note ?? "";
      $("annotation-bookmarked").checked = draft?.bookmarked === true;
      visibleDraft = draft;
    }
    if (reopenDraft) editor.open = true;
    syncAnnotationControls();
  }

  function renderDetails() {
    renderAnnotation();
    const panel = $("details-fields");
    const message = current().message;
    if (!message) {
      panel.replaceChildren(node("p", tr(current().readingMessage ? "messageInProgress" : "chooseExchange"), "empty"));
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

  function syncSubview() {
    const open = settings.source !== null;
    const fromProxy = settings.source === "proxy";
    const comparing = Boolean(comparison);
    const workspace = document.querySelector(".workspace");
    workspace.dataset.settingsOpen = String(open);
    workspace.dataset.comparing = String(comparing);
    $("proxy-settings-panel").hidden = !open;
    $("comparison-panel").hidden = $("compare-back").hidden = !comparing;
    $("history-controls").hidden = $("workspace-body").hidden = open || comparing;
    const activeWorkspace = open ? "settings" : state.view;
    for (const name of ["proxy", "target", "settings"]) {
      const button = $(`workspace-${name}`);
      if (activeWorkspace === name) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }

    const blocked = state.projectAction !== null || pendingAnnotation !== null;
    $("workspace-settings").disabled = blocked;
    const toggle = $("proxy-settings-toggle");
    toggle.hidden = !captureAvailable || state.view !== "proxy" || comparing || (open && !fromProxy);
    toggle.disabled = blocked;
    toggle.setAttribute("aria-expanded", String(fromProxy));
    const toggleKey = fromProxy ? "history" : "proxySettings";
    if (toggle.dataset.i18n !== toggleKey) {
      toggle.dataset.i18n = toggleKey;
      toggle.textContent = tr(toggleKey);
    }

    const back = $("settings-back");
    back.hidden = settings.source !== "global";
    const backKey = state.view === "target" ? "settingsBackTarget" : "settingsBackHistory";
    if (back.dataset.i18n !== backKey) {
      back.dataset.i18n = backKey;
      back.textContent = tr(backKey);
    }

    const title = $("workspace-title");
    const key = comparing ? "compareTitle" : open ? (fromProxy ? "proxySettings" : "settings")
      : state.view === "target" ? "siteMap" : "history";
    if (title.dataset.i18n !== key) {
      title.dataset.i18n = key;
      title.textContent = tr(key);
    }
  }

  function listenerConfig() {
    const input = $("capture-port");
    const port = input.value === "" ? 0 : input.valueAsNumber;
    const bindHost = $("capture-host").value;
    return input.validity.valid && Number.isInteger(port) && port >= 0 && port <= 65535 && captureHosts.has(bindHost)
      ? { bindHost, port } : null;
  }

  function syncListenerSettings(locked, phase, snapshot) {
    const config = listenerConfig();
    $("listener-host").textContent = $("capture-host").value;
    $("listener-port").textContent = !config ? "—" : config.port === 0 ? tr("listenerAutomatic") : String(config.port);
    $("listener-endpoint").textContent = !capture.uncertain && snapshot?.state === "running" ? snapshot.address : "—";
    const badge = $("listener-state");
    const label = capture.pending || capture.uncertain || phase === "running" ? phase : "stopped";
    badge.dataset.state = label;
    badge.textContent = tr(label === "stopped" ? "listenerStopped" : captureLabels[label]);
    $("capture-editor").hidden = !settings.editorOpen;
    const edit = $("capture-edit");
    edit.disabled = locked;
    edit.setAttribute("aria-expanded", String(settings.editorOpen));
    const key = settings.editorOpen ? "listenerDone" : "listenerEdit";
    if (edit.dataset.i18n !== key) {
      edit.dataset.i18n = key;
      edit.textContent = tr(key);
    }
  }

  function syncCaptureControls() {
    if (!captureAvailable) return;
    const active = captureActive();
    const locked = workspaceLocked();
    const inProxy = state.view === "proxy";
    const inSettings = settings.source !== null;
    const comparing = Boolean(comparison);
    $("capture-controls").hidden = !inProxy || inSettings || comparing;
    $("capture-host").disabled = $("capture-port").disabled = locked;
    $("capture-start").disabled = !state.project || locked || inSettings || comparing || annotationReadingPage();
    $("capture-stop").disabled = !active || Boolean(capture.pending);
    const { snapshot, error } = capture;
    const invalidPort = error === "captureInvalidPort";
    $("capture-port").setAttribute("aria-invalid", String(invalidPort));
    $("capture-port-error").hidden = !invalidPort;
    $("capture-settings-locked").hidden = !captureLocked();
    let phase = snapshot?.state ?? (error ? "error" : "idle");
    if (capture.pending) phase = capture.pending === "captureStart" ? "starting" : "stopping";
    else if (capture.uncertain) phase = "error";
    $("capture-status").dataset.state = phase;
    const label = tr(captureLabels[phase]);
    if ($("capture-state-label").textContent !== label) $("capture-state-label").textContent = label;
    $("capture-address").hidden = !snapshot?.address;
    $("capture-address").textContent = snapshot?.address ?? "";
    $("capture-counts").hidden = !snapshot;
    $("capture-counts").textContent = !snapshot ? "" : tr("captureCounts", {
      saved: humanNumber(snapshot.saved), skipped: humanNumber(snapshot.skipped), failed: humanNumber(snapshot.failed),
    });
    const warning = (invalidPort ? "" : error) || (snapshot?.writerFailed ? "captureWriterFailed" : "");
    $("capture-feedback").hidden = !inProxy || !(capture.pending || capture.uncertain || snapshot || warning);
    const alert = $("capture-error");
    alert.hidden = !warning;
    const message = warning ? tr(warning) : "";
    if (alert.textContent !== message) alert.textContent = message;
    syncListenerSettings(locked, phase, snapshot);
  }

  function syncControls() {
    const active = current();
    const error = state.error || active.error || (active === proxy && capture.searchDeferred ? "captureSearchBusy" : "");
    const changingProject = state.projectAction !== null;
    const locked = workspaceLocked();
    const rowsLocked = readLocked(active);
    const pagingBlocked = rowsLocked || annotationReadingPage() || (active === proxy && capture.searchDeferred);
    const newest = $("show-latest-history");
    newest.hidden = active !== proxy || !capture.heldHistory;
    newest.disabled = pagingBlocked;
    $("new-project").disabled = $("open-project").disabled = locked;
    $("search").disabled = !state.project || readLocked(proxy);
    $("resource-search").disabled = !target.loaded || locked;
    $("workspace-proxy").disabled = $("workspace-target").disabled = locked;
    $("details-toggle").disabled = $("close-details").disabled = Boolean(pendingAnnotation);
    for (const button of rowButtons.values()) button.disabled = rowsLocked;
    for (const entry of resources.visible) entry.button.disabled = Boolean(pendingAnnotation);
    $("newer").disabled = pagingBlocked || active.pages.length < 2;
    $("older").disabled = pagingBlocked || active.nextBefore === null;
    $("project-name").textContent = state.project || tr("noProject");
    $("project-name").title = state.project;
    let status;
    if (changingProject) status = tr(state.projectAction === "create" ? "createInProgress" : "openInProgress");
    else if (error) status = tr(error);
    else if (active.readingPage) status = tr(active === proxy ? "historyInProgress" : "resourceLoading");
    else if (active.readingMessage) status = tr("messageInProgress");
    else status = state.project ? tr("selectedProject", { project: state.project }) : tr("noProject");
    $("status-indicator").dataset.state = !changingProject && error ? "error" : state.project ? "open" : "idle";
    $("status-text").textContent = status;
    syncAnnotationControls();
    syncComparisonActions();
    syncSubview();
    syncCaptureControls();
  }

  function setLocale(locale, persist = false) {
    state.locale = supportedLocale(locale) ?? "en";
    document.documentElement.lang = state.locale;
    $("locale").value = state.locale;
    if (persist) preference("locale", state.locale);
    for (const item of document.querySelectorAll("[data-i18n]")) item.textContent = tr(item.dataset.i18n);
    for (const item of document.querySelectorAll("[data-placeholder]")) item.placeholder = tr(item.dataset.placeholder);
    for (const item of document.querySelectorAll("[data-aria]")) item.setAttribute("aria-label", tr(item.dataset.aria));
    if (state.view === "target") renderTree();
    renderRows();
    renderMessages();
    renderComparison();
    syncControls();
  }

  function setTheme(theme) {
    const current = supportedThemes.has(theme) ? theme : "dark";
    document.body.dataset.theme = current;
    $("theme").value = $("settings-theme").value = current;
    preference("theme", current);
  }

  async function callNative(data) {
    const bridge = window.webkit?.messageHandlers?.wiresift;
    if (!bridge || typeof bridge.postMessage !== "function") return { ok: false, error: "bridgeUnavailable" };
    const annotation = data.action === "annotate";
    const transportFailure = captureActions.has(data.action) ? { ok: false, transport: true } : null;
    try {
      const response = await bridge.postMessage(data);
      return response && typeof response === "object" ? response
        : transportFailure ?? { ok: false, error: annotation ? "annotation_save_unconfirmed" : "invalid_request" };
    } catch {
      const fallback = annotation ? "annotation_save_unconfirmed"
        : data.action === "create" ? "project_create_failed" : "project_read_failed";
      return transportFailure ?? { ok: false, error: fallback };
    }
  }

  async function readNext() {
    if (nativeReading || bridgeQueue.size === 0) return;
    const job = bridgeQueue.values().next().value;
    bridgeQueue.delete(job.data.action);
    nativeReading = true;
    // Keep at most one waiting request of each kind; the native bridge admits one active operation.
    const result = job.isCurrent() ? await callNative(job.data) : { ok: false, error: "busy" };
    const liveReadLost = captureActive() && ["history", "message"].includes(job.data.action)
      && ["capture_unconfirmed", "no_project"].includes(result.error);
    if (!captureActions.has(job.data.action) && job.data.action !== "open" && job.data.action !== "create"
        && (result.error === "project_changed" || liveReadLost)) dropChangedProject(result.error);
    else if (job.data.action === "annotate" && result.error === "annotation_save_unconfirmed") dropChangedProject(result.error);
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

  function usableCapture(snapshot) {
    if (!snapshot || !["running", "stopped"].includes(snapshot.state) || typeof snapshot.address !== "string"
        || typeof snapshot.writerFailed !== "boolean") return false;
    if (snapshot.state === "running" || snapshot.address) {
      const address = captureAddress.exec(snapshot.address);
      if (!address || Number(address[2]) > 65535) return false;
    }
    return [snapshot.saved, snapshot.skipped, snapshot.failed].every(value => Number.isSafeInteger(value) && value >= 0);
  }

  function acceptCaptureReply(result, action) {
    if (result.ok === true && usableCapture(result.capture)) {
      const stopped = result.capture.state === "stopped";
      const refresh = stopped && (captureActive() || action === "captureStop");
      if (capture.uncertain || action !== "captureStatus" || stopped) capture.error = "";
      capture.snapshot = result.capture;
      capture.uncertain = false;
      return refresh;
    }
    // Transport failure is different from a native reply that explicitly released the project.
    if (result.transport || typeof result.ok !== "boolean" || result.ok || result.error === "bridgeUnavailable") {
      capture.uncertain = true;
      capture.error = "captureConnectionLost";
      return false;
    }
    const error = reportedError(result, "captureStatusError");
    if (["capture_unconfirmed", "project_changed", "no_project"].includes(error)) {
      dropChangedProject(error);
      return false;
    }
    capture.error = error;
    return false;
  }

  async function updateCapture(result, action, control, restoreFocus) {
    const refresh = acceptCaptureReply(result, action);
    syncControls();
    const query = $("search").value.trim();
    if (refresh) {
      target.loaded = false;
      const sameFilter = query === proxy.query;
      await readPage(proxy, sameFilter ? proxy.pages : [null], query, { preserveSelection: sameFilter });
    } else if (action === "captureStop" && query !== proxy.query && !readLocked(proxy)) {
      await readPage(proxy, [null], query);
    } else {
      await refreshLiveHistory();
    }
    if (restoreFocus && (document.activeElement === document.body || document.activeElement === control)) {
      const next = captureActive() ? $("capture-stop") : $("capture-start");
      if (!next.disabled) next.focus({ preventScroll: true });
      else focusWorkspace();
    }
    scheduleCaptureStatus();
  }

  async function refreshLiveHistory() {
    if (capture.snapshot?.state !== "running" || readLocked(proxy) || state.view !== "proxy" || settings.source
        || proxy.readingPage || proxy.readingMessage || state.pendingQuery || capture.searchDeferred
        || capture.snapshot.saved <= capture.shownSaved) return;
    if (proxy.pages.length > 1 || $("history-scroll").scrollTop > 0) {
      capture.heldHistory = true;
      syncControls();
      return;
    }
    await readPage(proxy, proxy.pages, proxy.query, { incoming: true });
  }

  function scheduleCaptureStatus() {
    clearTimeout(captureTimer);
    if (captureActive() && !capture.pending) captureTimer = setTimeout(pollCapture, 1000);
  }

  async function pollCapture() {
    const version = captureVersion;
    const isCurrent = () => version === captureVersion && captureActive() && !capture.pending;
    if (!isCurrent()) return;
    const result = await send({ action: "captureStatus" }, isCurrent);
    if (!isCurrent()) return;
    const stop = $("capture-stop");
    // Preserve focus if polling observes an externally terminated capture.
    await updateCapture(result, "captureStatus", stop, document.activeElement === stop);
  }

  async function changeCapture(action, control) {
    if (!captureAvailable || control.disabled || !state.project) return;
    const restoreFocus = document.activeElement === control;
    const data = { action };
    if (action === "captureStart") {
      const config = listenerConfig();
      if (!config) {
        capture.error = "captureInvalidPort";
        openSettings("proxy", false);
        $("capture-port").focus();
        return;
      }
      Object.assign(data, config);
      Object.assign(capture, { snapshot: null, shownSaved: 0, heldHistory: false, searchDeferred: false });
    } else {
      clearTimeout(queryTimer);
      state.pendingQuery = false;
      proxy.readingPage = false;
      ++proxy.version;
    }
    clearTimeout(captureTimer);
    ++captureVersion;
    capture.error = "";
    capture.pending = action;
    syncControls();
    const result = await send(data);
    capture.pending = "";
    await updateCapture(result, action, control, restoreFocus);
  }

  function usablePage(response) {
    return response.ok === true && typeof response.project === "string" && response.project !== ""
      && Array.isArray(response.rows);
  }

  function setPage(space, response) {
    const seen = new Set();
    space.rows = response.rows.slice(0, rowLimit).filter(row => {
      if (!row || typeof row.id !== "string" || !idPattern.test(row.id) || seen.has(row.id)) return false;
      if (space === target && (typeof row.origin !== "string" || !row.origin || typeof row.path !== "string" || !row.path.startsWith("/"))) {
        return false;
      }
      seen.add(row.id);
      return true;
    });
    space.nextBefore = typeof response.nextBefore === "string" && idPattern.test(response.nextBefore) ? response.nextBefore : null;
    space.loaded = true;
    if (space === target) {
      resources.omittedCount = Number.isSafeInteger(response.omittedCount) && response.omittedCount > 0 ? response.omittedCount : 0;
      buildResources();
    }
  }

  function usableMessage(result, id) {
    return result.ok === true && result.id === id && result.request && typeof result.request === "object"
      && result.response && typeof result.response === "object";
  }

  async function selectExchange(id) {
    const space = current();
    if (readLocked(space) || !rowButtons.has(id) || (id === space.selected && (space.message || space.readingMessage))) return;
    const version = ++messageVersion;
    space.selected = id;
    space.message = null;
    state.error = space.error = "";
    space.readingMessage = true;
    highlightRow();
    renderMessages();
    syncControls();
    const result = await send({ action: "message", id }, () => version === messageVersion);
    if (version !== messageVersion) return;
    space.readingMessage = false;
    if (usableMessage(result, id)) {
      space.message = result;
    } else {
      space.error = reportedError(result, "not_found");
    }
    renderMessages();
    syncControls();
  }

  async function saveAnnotation(event) {
    event.preventDefault();
    if ($("annotation-save").disabled || !visibleDraft || current().selected !== visibleDraft.id) return;
    const draft = visibleDraft;
    const { id, note, bookmarked } = draft;
    const restoreFocus = $("annotation-form").contains(document.activeElement);
    pendingAnnotation = draft;
    draft.status = "";
    syncControls();
    const result = await send({ action: "annotate", id, note, bookmarked }, () => pendingAnnotation === draft);
    if (pendingAnnotation !== draft) return;
    if (result.ok === true && (result.id !== id || !usableAnnotation(result.annotation))) {
      dropChangedProject("annotation_save_unconfirmed");
      return;
    }
    pendingAnnotation = null;
    if (result.ok === true) {
      const saved = result.annotation;
      draft.saved = saved;
      if (draft.note !== saved.note) $("annotation-note").value = saved.note;
      draft.note = saved.note;
      draft.bookmarked = $("annotation-bookmarked").checked = saved.bookmarked;
      draft.status = "annotationSaved";
      for (const space of [proxy, target]) {
        if (space.failedAnnotation === id) space.failedAnnotation = null;
        if (space.message?.id === id) space.message.annotation = saved;
        const row = space.rows.find(entry => entry.id === id);
        if (row) row.bookmarked = saved.bookmarked;
      }
      const marker = rowButtons.get(id)?.closest("tr")?.querySelector(".marker");
      if (marker) setBookmarkMarker(marker, saved.bookmarked);
    } else {
      current().failedAnnotation = id;
      draft.status = result.error === "project_busy" ? "annotationBusy" : reportedError(result, "annotation_save_failed");
    }
    syncControls();
    if (restoreFocus && document.activeElement === document.body && $("annotation-editor").open) {
      ($("annotation-save").disabled ? $("annotation-note") : $("annotation-save")).focus({ preventScroll: true });
    }
  }

  function showPage(retryMessage = false) {
    const space = current();
    if (!shownRows().some(row => row.id === space.selected)) {
      ++messageVersion;
      space.selected = null;
      space.message = null;
      space.readingMessage = false;
    }
    if (space === target) renderTree();
    renderRows();
    if (!space.selected && shownRows().length) void selectExchange(shownRows()[0].id);
    else if (retryMessage && space.selected && !space.message && !space.readingMessage) void selectExchange(space.selected);
    else renderMessages();
    syncControls();
  }

  function resetWorkspaces() {
    closeComparison(false);
    comparisonBaseline = null;
    clearTimeout(queryTimer);
    clearTimeout(captureTimer);
    ++captureVersion;
    Object.assign(capture, {
      pending: "", snapshot: null, error: "", uncertain: false, shownSaved: 0, heldHistory: false, searchDeferred: false,
    });
    ++messageVersion;
    state.pendingQuery = false;
    $("search").value = $("resource-search").value = "";
    proxy = workspaceState(proxy.display);
    target = workspaceState(target.display);
    resources = resourceState();
    annotationDrafts.clear();
    reopenDraft = pendingAnnotation = null;
    $("history-scroll").scrollTop = 0;
  }

  function dropChangedProject(error = "project_changed") {
    const draft = reopenDraft ?? (visibleDraft && draftChanged(visibleDraft) ? visibleDraft : null);
    resetWorkspaces();
    reopenDraft = draft;
    state.project = "";
    state.error = error;
    showPage();
    if (document.activeElement === document.body) {
      (draft && !$("details").hidden ? $("annotation-note") : $("project-menu-toggle")).focus({ preventScroll: true });
    }
  }

  async function selectProject(action) {
    if (workspaceLocked()) return;
    closeComparison(false);
    const control = $("project-menu-toggle");
    $("project-menu").open = false;
    const previousError = state.error;
    clearTimeout(queryTimer);
    state.pendingQuery = false;
    state.projectAction = action;
    state.error = "";
    for (const space of [proxy, target]) {
      space.readingPage = false;
      ++space.version;
    }
    syncControls();
    const result = await send({ action, locale: state.locale });
    state.projectAction = null;
    if (result.ok === true && result.cancelled === true) {
      $("search").value = proxy.query;
      if (reopenDraft && !state.error) state.error = previousError;
      syncControls();
      if (document.activeElement === document.body) control.focus();
      if (current().selected && !current().message) void selectExchange(current().selected);
      if (state.project && current() === target && !target.loaded) void readPage(target, [null]);
      return;
    }
    if (!usablePage(result)) {
      $("search").value = proxy.query;
      state.error = reportedError(result, action === "create" ? "project_create_failed" : "project_read_failed");
      if (current() === target) renderTree();
      syncControls();
      control.focus();
      return;
    }
    resetWorkspaces();
    state.project = result.project;
    state.error = "";
    setPage(proxy, result);
    showPage();
    if (current() === target) void readPage(target, [null]);
    focusWorkspace();
  }

  async function readPage(space, pages, query = space.query, { control, incoming = false, preserveSelection = false } = {}) {
    if (!state.project || readLocked(space)) return;
    const restoreFocus = document.activeElement === control;
    const version = ++space.version;
    const captureAtRead = captureVersion;
    const isCurrent = () => (space === proxy || space === target) && space.version === version
      && (!incoming || captureAtRead === captureVersion);
    const history = space === proxy;
    const before = pages[pages.length - 1];
    const saved = history && capture.snapshot?.state === "running" ? capture.snapshot.saved : null;
    if (!incoming) {
      space.readingPage = true;
      state.error = space.error = "";
      if (!history && space === current()) renderTree();
      syncControls();
    }
    const result = await send(history ? { action: "history", query, before } : { action: "resources", before }, isCurrent);
    if (!isCurrent()) return;
    if (!incoming) space.readingPage = false;
    if (!usablePage(result)) {
      if (incoming) return;
      const deferredSearch = saved !== null && query !== proxy.query && result.error === "busy";
      if (history) {
        capture.searchDeferred = deferredSearch;
        if (!deferredSearch) $("search").value = proxy.query;
      }
      space.error = deferredSearch ? "" : reportedError(result);
      if (space === current()) {
        if (!history) renderTree();
        syncControls();
        if (restoreFocus && document.activeElement === document.body) control.focus();
      }
      return;
    }
    const updated = incoming && (result.nextBefore !== space.nextBefore || result.rows.length !== space.rows.length
      || result.rows.some((row, index) => row?.id !== space.rows[index]?.id));
    const losesSelection = space.selected && !result.rows.some(row => row?.id === space.selected);
    if ((updated && $("history-scroll").scrollTop > 0) || ((updated || preserveSelection) && losesSelection)) {
      capture.heldHistory = true;
      syncControls();
      return;
    }
    if (history && before === null) {
      if (saved !== null) capture.shownSaved = saved;
      capture.heldHistory = false;
    }
    if (incoming) {
      if (updated) {
        setPage(space, result);
        if (space.selected) renderRows();
        else showPage();
      }
      syncControls();
      return;
    }
    if (history) {
      proxy.query = query;
      capture.searchDeferred = false;
    }
    space.pages = pages;
    space.scrollTop = 0;
    setPage(space, result);
    if (space !== current()) return;
    showPage();
    $("history-scroll").scrollTop = 0;
    if (restoreFocus && (document.activeElement === document.body || (control.hidden && document.activeElement === control))) {
      if (control.disabled || control.hidden) focusWorkspace();
      else control.focus();
    }
  }

  function scheduleSearch(immediate = false) {
    clearTimeout(queryTimer);
    if (!state.project || readLocked(proxy)) return;
    ++proxy.version;
    capture.searchDeferred = false;
    state.pendingQuery = true;
    syncControls();
    const submit = () => {
      state.pendingQuery = false;
      void readPage(proxy, [null], $("search").value.trim());
    };
    if (immediate) submit();
    else queryTimer = setTimeout(submit, 160);
  }

  function focusSettings() {
    const control = settings.category === "appearance" ? $("settings-theme")
      : $("capture-host").disabled || !settings.editorOpen ? $("settings-listeners-nav") : $("capture-host");
    control.focus({ preventScroll: true });
  }

  function showSettingsCategory(category) {
    settings.category = captureAvailable ? category : "appearance";
    for (const name of ["listeners", "appearance"]) {
      const current = name === settings.category;
      $(`settings-${name}`).hidden = !current;
      const button = $(`settings-${name}-nav`);
      button.hidden = name === "listeners" && !captureAvailable;
      if (current) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
  }

  function openSettings(source, takeFocus = true) {
    if (settings.source || (source === "proxy" && (!captureAvailable || state.view !== "proxy"))) return;
    closeComparison(false);
    current().scrollTop = $("history-scroll").scrollTop;
    settings.source = source;
    if (source === "proxy") settings.editorOpen = true;
    showSettingsCategory(source === "proxy" ? "listeners" : settings.category);
    syncControls();
    if (takeFocus) focusSettings();
  }

  function closeSettings(takeFocus = true) {
    const source = settings.source;
    if (!source) return;
    settings.source = null;
    syncControls();
    $("history-scroll").scrollTop = current().scrollTop;
    if (!takeFocus) return;
    if (source === "proxy") $("proxy-settings-toggle").focus({ preventScroll: true });
    else focusWorkspace({ preventScroll: true });
  }

  function focusWorkspace(options) {
    if (settings.source) {
      focusSettings();
      return;
    }
    const space = current();
    let control = space.focus;
    if (control === "row") control = rowButtons.get(space.selected);
    if (control === "tree") control = resources.visible.find(entry => entry.item.key === resources.focus)?.button;
    if (!control?.isConnected || control.disabled || control.closest("[hidden]")) {
      control = space === target ? resources.visible.find(entry => entry.button.tabIndex === 0)?.button ?? $("resource-tree")
        : rowButtons.get(space.selected) ?? (state.project ? $("search") : $("project-menu-toggle"));
    }
    if (control.disabled) {
      const stop = $("capture-stop");
      control = !stop.disabled && !stop.closest("[hidden]") ? stop : $("workspace-settings");
    }
    control.focus(options);
  }

  function switchWorkspace(view) {
    if (workspaceLocked()) return;
    closeComparison(view === state.view);
    if (view === state.view) {
      if (settings.source) closeSettings();
      return;
    }
    const leaving = current();
    if (!settings.source) leaving.scrollTop = $("history-scroll").scrollTop;
    settings.source = null;
    leaving.readingMessage = false;
    ++messageVersion;
    state.view = view;
    const isTarget = view === "target";
    document.querySelector(".workspace").dataset.view = view;
    for (const id of ["history-panel", "history-scroll"]) {
      const area = $(id);
      area.dataset.aria = isTarget ? "resourceMatches" : "history";
      area.setAttribute("aria-label", tr(area.dataset.aria));
    }
    $("search").closest("label").hidden = isTarget;
    for (const id of ["resource-search-label", "resources-panel", "resource-divider", "resource-exchanges"]) $(id).hidden = !isTarget;
    showPage(true);
    $("history-scroll").scrollTop = current().scrollTop;
    if (isTarget && state.project && !target.loaded && !target.readingPage) void readPage(target, [null]);
    focusWorkspace({ preventScroll: true });
  }

  function chooseResource(item) {
    resources.selected = resources.focus = item.key;
    state.error = target.error = "";
    $("history-scroll").scrollTop = 0;
    showPage();
    focusResource(resources.visible.find(entry => entry.item === item));
  }

  function filterResources() {
    if (!target.loaded || workspaceLocked()) return;
    target.query = $("resource-search").value;
    state.error = target.error = "";
    buildResources();
    showPage();
    $("history-scroll").scrollTop = 0;
  }

  function revealDetails(visible, restoreFocus = false) {
    $("details").hidden = !visible;
    $("message-area").classList.toggle("details-hidden", !visible);
    $("details-toggle").setAttribute("aria-pressed", String(visible));
    if (restoreFocus) $("details-toggle").focus();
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

  $("new-project").addEventListener("click", () => void selectProject("create"));
  $("open-project").addEventListener("click", () => void selectProject("open"));
  $("workspace-settings").addEventListener("click", () => {
    if (settings.source) closeSettings();
    else openSettings("global");
  });
  $("settings-back").addEventListener("click", () => closeSettings());
  for (const category of ["listeners", "appearance"]) {
    $(`settings-${category}-nav`).addEventListener("click", () => showSettingsCategory(category));
  }
  if (captureAvailable) {
    $("proxy-settings-toggle").addEventListener("click", () => {
      if (settings.source) closeSettings();
      else openSettings("proxy");
    });
    $("capture-edit").addEventListener("click", () => {
      if (settings.editorOpen && !listenerConfig()) {
        capture.error = "captureInvalidPort";
        syncCaptureControls();
        $("capture-port").focus();
        return;
      }
      settings.editorOpen = !settings.editorOpen;
      syncCaptureControls();
      if (settings.editorOpen) focusSettings();
    });
    $("capture-host").addEventListener("change", syncCaptureControls);
    $("capture-port").addEventListener("input", () => {
      if (capture.error === "captureInvalidPort" && $("capture-port").validity.valid) {
        capture.error = "";
      }
      syncCaptureControls();
    });
    for (const [id, action] of [["capture-start", "captureStart"], ["capture-stop", "captureStop"]]) {
      $(id).addEventListener("click", event => void changeCapture(action, event.currentTarget));
    }
  }
  $("search").maxLength = 200;
  $("search").addEventListener("input", () => scheduleSearch());
  $("search").addEventListener("keydown", event => {
    if (!event.isComposing && event.key === "Enter") scheduleSearch(true);
  });
  $("workspace-proxy").addEventListener("click", () => switchWorkspace("proxy"));
  $("workspace-target").addEventListener("click", () => switchWorkspace("target"));
  $("compare-set-baseline").addEventListener("click", () => {
    if ($("compare-set-baseline").disabled) return;
    comparisonBaseline = proxy.selected;
    syncComparisonActions();
    rowButtons.get(proxy.selected)?.focus({ preventScroll: true });
  });
  $("compare-open").addEventListener("click", () => void openComparison());
  $("compare-back").addEventListener("click", () => closeComparison());
  $("comparison-controls").addEventListener("click", event => {
    const choice = event.target.closest("button");
    if (!choice || !comparison) return;
    const { comparisonSide, comparisonMode } = choice.dataset;
    if (comparisonSide) comparison.side = comparisonSide;
    if (comparisonMode) comparison.mode = comparisonMode;
    renderComparison();
  });
  $("resource-search").addEventListener("input", filterResources);
  $("retry-resources").addEventListener("click", event => void readPage(target, [null], target.query, { control: event.currentTarget }));
  $("show-latest-history").addEventListener("click", event => {
    void readPage(proxy, [null], proxy.query, { control: event.currentTarget });
  });
  $("newer").addEventListener("click", event => {
    const space = current();
    void readPage(space, space.pages.slice(0, -1), space.query, { control: event.currentTarget });
  });
  $("older").addEventListener("click", event => {
    const space = current();
    void readPage(space, [...space.pages, space.nextBefore], space.query, { control: event.currentTarget });
  });
  $("resource-tree").addEventListener("click", event => {
    const button = event.target.closest("[data-resource-key]");
    const item = resources.items.get(button?.dataset.resourceKey);
    if (!item || workspaceLocked()) return;
    if (event.target.closest("[data-expand]")) toggleResource(item);
    else chooseResource(item);
  });
  $("resource-tree").addEventListener("keydown", event => {
    const entries = resources.visible;
    const index = entries.findIndex(entry => entry.button === event.target);
    if (index < 0 || workspaceLocked()) return;
    const item = entries[index].item;
    const expanded = resources.expanded.has(item.key);
    const adjacent = { ArrowUp: index - 1, ArrowDown: index + 1, Home: 0, End: entries.length - 1 }[event.key];
    if (typeof adjacent === "number") {
      event.preventDefault();
      focusResource(entries[Math.max(0, Math.min(adjacent, entries.length - 1))]);
    } else if (event.key === "ArrowRight" && item.children.size) {
      event.preventDefault();
      if (expanded) focusResource(entries[index + 1]);
      else toggleResource(item);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      if (expanded) toggleResource(item);
      else if (item.parent) focusResource(entries.find(entry => entry.item === item.parent));
    }
  });
  document.querySelector(".workspace").addEventListener("focusin", event => {
    const control = event.target;
    if (control.closest("#proxy-settings-panel, #proxy-settings-toggle, #settings-back, #comparison-panel, #compare-back")) return;
    if (control.closest("[data-row-id]")) current().focus = "row";
    else if (control.closest("#resource-tree")) current().focus = "tree";
    else current().focus = control;
  });
  $("history-rows").addEventListener("click", event => {
    const id = event.target.closest("[data-row-id]")?.dataset.rowId;
    if (id) void selectExchange(id);
  });
  $("history-scroll").addEventListener("keydown", event => {
    if (readLocked(current()) || !shownRows().length || !["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const rowIndex = shownRows().findIndex(row => row.id === current().selected);
    const advance = event.key === "ArrowUp" ? rowIndex - 1 : rowIndex + 1;
    const index = event.key === "Home" ? 0 : event.key === "End" ? shownRows().length - 1 : Math.max(0, Math.min(advance, shownRows().length - 1));
    const id = shownRows()[index].id;
    void selectExchange(id);
    rowButtons.get(id)?.focus();
  });
  for (const toolbar of document.querySelectorAll(".message-modes")) {
    toolbar.addEventListener("click", event => {
      const button = event.target.closest("button[data-mode]");
      if (!current().message || !button || !modes.has(button.dataset.mode)) return;
      const side = toolbar.dataset.side;
      current().display[side] = button.dataset.mode;
      renderMessage(side);
    });
  }
  $("details-toggle").addEventListener("click", () => revealDetails($("details").hidden));
  $("close-details").addEventListener("click", () => revealDetails(false, true));
  $("annotation-note").addEventListener("input", event => {
    if (!visibleDraft || reopenDraft || workspaceLocked()) return;
    const text = event.target.value;
    if (text.length > 2 * (annotationLimit + 1)) {
      event.target.value = visibleDraft.note;
      visibleDraft.status = "annotationTooLong";
    } else {
      visibleDraft.note = text;
      visibleDraft.status = "";
    }
    syncAnnotationControls();
  });
  $("annotation-bookmarked").addEventListener("change", event => {
    if (!visibleDraft || reopenDraft || workspaceLocked()) return;
    visibleDraft.bookmarked = event.target.checked;
    visibleDraft.status = "";
    syncAnnotationControls();
  });
  $("annotation-form").addEventListener("submit", event => void saveAnnotation(event));
  $("theme").addEventListener("change", event => setTheme(event.target.value));
  $("settings-theme").addEventListener("change", event => setTheme(event.target.value));
  $("locale").addEventListener("change", event => setLocale(event.target.value, true));
  document.addEventListener("pointerdown", event => {
    const menu = $("project-menu");
    if (menu.open && !menu.contains(event.target)) menu.open = false;
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && $("project-menu").open) {
      event.preventDefault();
      $("project-menu").open = false;
      $("project-menu-toggle").focus();
      return;
    }
    if (event.key === "Escape" && settings.source && !event.defaultPrevented) {
      event.preventDefault();
      closeSettings();
      return;
    }
    if (event.key === "Escape" && comparison && !event.defaultPrevented) {
      event.preventDefault();
      closeComparison();
      return;
    }
    if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) return;
    if (event.key.toLowerCase() === "o") {
      event.preventDefault();
      void selectProject("open");
    } else if (event.key.toLowerCase() === "f") {
      const search = $(state.view === "proxy" ? "search" : "resource-search");
      if (search.disabled) return;
      event.preventDefault();
      if (settings.source) closeSettings(false);
      closeComparison(false);
      search.focus();
      search.select();
    }
  });

  bindSplitter($("work-area"), 43, 20, 72);
  bindSplitter($("workspace-body"), 23, 16, 40);
  bindSplitter($("message-pair"), 50, 25, 75);
  bindSplitter($("message-area"), 76, 51, 82);
  bindSplitter($("comparison-pair"), 50, 25, 75);
  setTheme(preference("theme") ?? window.wiresiftTheme);
  setLocale(preference("locale") ?? window.wiresiftLocale ?? navigator.language);
})();
