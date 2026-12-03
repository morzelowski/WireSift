(() => {
  "use strict";

  const $ = id => document.getElementById(id);
  const supportedThemes = new Set(["dark", "light", "graphite"]);
  const editorTextSizes = new Set(["small", "default", "large"]);
  const tableDensities = new Set(["compact", "comfortable"]);
  const modes = new Set(["pretty", "raw", "hex"]);
  const sideNames = ["request", "response"];
  const rowLimit = 200;
  const messageChunkBytes = 32 * 1024;
  const messageWindowChunks = 8;
  const headerLimit = 100;
  const annotationLimit = 4096;
  const decoderLimit = 64 * 1024;
  const decoderStepLimit = 20;
  const comparisonTextLimit = 32 * 1024;
  const mapSnapshotPages = 10;
  const mapResultsPageSize = 100;
  const projectSearchQueryBytes = 256;
  const projectSearchPageReads = 5;
  const projectSearchFieldLabels = new Map([
    ["requestHeaders", "requestHeaders"], ["requestBody", "projectSearchRequestBody"],
    ["responseHeaders", "responseHeaders"], ["responseBody", "projectSearchResponseBody"], ["notes", "annotationNote"],
  ]);
  const mapCompareLabels = new Map([
    ["added", "mapCompareAdded"], ["removed", "mapCompareRemoved"], ["changed", "mapCompareChanged"],
    ["unchanged", "mapCompareUnchanged"], ["unconfirmed", "mapCompareUnconfirmed"],
  ]);
  const replayBodyLimit = 4096;
  const replayDraftLimit = 12;
  const replayHistoryLimit = 20;
  const workbenchVariantPrefix = "variant-";
  const workbenchSnapshotLimit = 4 * 1024 * 1024;
  const scopeRuleLimit = 64;
  const scopePrefixLimit = 1024;
  const scopeSnapshotLimit = 96 * 1024;
  const organizerCollectionLimit = 16;
  const organizerItemLimit = 64;
  const organizerNameLimit = 80;
  const organizerDocumentLimit = 4 * 1024 * 1024;
  const evidenceDocumentLimit = 16 * 1024;
  const evidenceDigest = /^[a-f0-9]{64}$/;
  const evidenceFormats = new Set(["har", "json"]);
  const harEntryLimit = 200;
  const historyQueryLimit = 1024;
  const historyPresetNameLimit = 80;
  const historyPresetLimit = 100;
  const apiResultLimit = 400;
  const apiCoverageLabels = new Map([
    ["matched", "apiMatched"], ["declared", "apiDeclared"], ["observed", "apiObserved"], ["ambiguous", "apiAmbiguous"],
  ]);
  const apiInvalidatingActions = new Set([
    "annotate", "workbenchSave", "scopeSave", "organizerSave", "harImport", "captureStart", "captureStop",
    "historyFilterSave", "historyFilterDelete",
  ]);
  const organizerStatusLabels = new Map([
    ["new", "organizerNewStatus"], ["review", "organizerReviewStatus"], ["done", "organizerDoneStatus"],
  ]);
  const replayEditorLimits = { origin: 1024, requestText: 65536 };
  const replayMethod = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;
  const replayFields = {
    origin: "workbench-origin", requestText: "workbench-request-message",
  };
  const utf8Encoder = new TextEncoder();
  const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const idPattern = /^[1-9]\d{0,18}$/;
  const captureAvailable = window.wiresiftCapabilities?.capture === true;
  const browserAvailable = window.wiresiftBrowserAvailable === true;
  const browserErrors = new Set([
    "browser_unavailable", "browser_requires_capture", "browser_listener_in_use", "browser_launch_failed",
    "browser_ca_unavailable", "browser_ca_invalid",
  ]);
  const captureActions = new Set(["captureStart", "captureStatus", "captureStop"]);
  const captureHostPresets = new Set(["127.0.0.1", "::1", "0.0.0.0"]);
  const captureListenerLimit = 8;
  const dnsOverrideLimit = 16;
  const upstreamRuleLimit = 16;
  const listenerDocumentLimit = 16384;
  const defaultListener = Object.freeze({ bindHost: "127.0.0.1", port: 8080 });
  const defaultNetwork = Object.freeze({ dnsPreference: "system", upstream: null, upstreamRules: [], tlsInspection: false, dnsOverrides: [] });
  const networkDnsLabels = new Map([["system", "networkDnsSystem"], ["ipv4", "networkDnsIPv4"], ["ipv6", "networkDnsIPv6"]]);
  const listenerFieldErrors = new Set(["captureInvalidHost", "captureInvalidPort", "captureDuplicatePort"]);
  const captureAddress = /^(\[[0-9a-f:]+\]|[0-9.]+):([1-9]\d{0,4})$/;
  const captureLabels = {
    idle: "captureIdle", starting: "captureStarting", running: "captureRunning",
    stopping: "captureStopping", stopped: "captureStopped", error: "captureStatusError",
  };
  const activitySeverities = { info: "activityInfo", warning: "activityWarning", error: "activityError" };
  const activityModules = { capture: "activityModuleCapture", proxy: "proxy", relay: "activityModuleRelay",
    storage: "activityModuleStorage" };
  const activityEvents = new Map([
    ["proxy_started", "proxy/info"], ["proxy_bind_failed", "proxy/error"], ["proxy_config_invalid", "proxy/warning"],
    ["proxy_network_failed", "proxy/warning"], ["tls_verification_failed", "tls/warning"], ["writer_failed", "storage/error"],
    ["relay_started", "relay/info"], ["relay_bind_failed", "relay/error"], ["relay_config_invalid", "relay/warning"],
    ["relay_network_failed", "relay/warning"], ["listener_dropped", "capture/warning"], ["queue_dropped", "capture/warning"],
    ["diagnostic_details_dropped", "capture/warning"],
    ["capture_stopped", "capture/info"],
  ]);
  const reviewRules = new Map([
    ["cookie_secure_missing", "reviewCookieSecure"], ["cookie_samesite_none_insecure", "reviewSameSite"],
    ["hsts_missing", "reviewHsts"], ["nosniff_missing", "reviewNosniff"],
  ]);
  const reviewSampleLimit = 200;
  const errorCodes = new Set([
    "invalid_request", "project_read_failed", "project_create_failed", "project_created_unavailable",
    "project_exists", "project_busy", "project_changed", "unsupported_project",
    "unlock_failed", "encryption_unavailable", "not_found", "no_project", "busy", "bridgeUnavailable",
    "annotation_save_failed", "annotation_save_unconfirmed",
    "capture_unavailable", "capture_start_failed", "capture_stop_failed", "capture_unconfirmed",
    "replay_invalid_destination", "replay_failed", "replay_timeout", "replay_cancelled",
    "replay_tls_untrusted", "replay_tls_failed", "replay_upstream_failed",
    "workbench_load_failed", "workbench_save_failed", "workbench_save_unconfirmed",
    "invalid_scope", "scope_load_failed", "scope_save_failed", "scope_save_unconfirmed",
    "invalid_organizer", "organizer_load_failed", "organizer_save_failed", "organizer_save_unconfirmed",
    "evidence_preview_failed", "evidence_save_failed", "evidence_save_unconfirmed", "evidence_exists", "evidence_changed",
    "har_invalid", "har_limit", "har_source_changed", "har_import_failed", "har_import_unconfirmed",
    "api_invalid", "api_limit", "api_source_changed", "api_compare_failed", "api_origin_invalid",
    "history_filters_failed", "history_filter_name_conflict", "history_filter_limit",
    "history_filter_save_failed", "history_filter_save_unconfirmed",
    "diagnostics_unavailable",
    "passive_review_failed", "review_report_failed",
    "project_copy_failed", "project_copy_durability", "project_copy_unconfirmed", "temporary_project_failed",
    "invalid_listener_settings", "listener_settings_load_failed", "listener_settings_save_failed", "listener_settings_save_unconfirmed",
    "message_search_failed", "resource_summary_failed", "resource_report_failed",
    "ca_unavailable", "ca_invalid", "ca_missing", "ca_export_failed", "ca_exists", "ca_export_unconfirmed",
    "browser_ca_unavailable", "browser_ca_invalid",
  ]);
  const historyWindowLimit = 4;
  const historyPageSize = 50;
  const historyEdge = 160;
  function newHistoryWindow() {
    return { pages: [], anchor: null, newerEnd: true, olderEnd: true, loading: null, failed: null };
  }
  function workspaceState(display = { request: "pretty", response: "pretty" }) {
    return {
      query: "", pages: [null], nextBefore: null, rows: [], selected: null, message: null,
      fullMessage: { request: null, response: null },
      version: 0, loaded: false, readingPage: false, readingMessage: false, error: "",
      display, focus: null, scrollTop: 0, failedAnnotation: null,
      scopeOnly: false, scopePending: null, shownSaved: 0, heldLive: false,
      historyWindow: newHistoryWindow(), retainedSelection: false,
    };
  }

  function resourceState() {
    return { roots: new Map(), items: new Map(), selected: null, focus: null, expanded: new Set(), omittedCount: 0, visible: [] };
  }

  function scopeState() {
    return { open: false, phase: "idle", saving: false, saved: false, error: "", rules: [], baseline: "[]",
      dirty: false, editing: null, seed: "" };
  }

  const projectOpening = {
    open: { status: "openInProgress", error: "project_read_failed" },
    create: { status: "createInProgress", error: "project_create_failed" },
    createTemporary: { status: "temporaryProjectInProgress", error: "temporary_project_failed" },
  };
  const state = { locale: "en", project: "", projectTemporary: false, view: "proxy",
    projectAction: null, pendingQuery: false, error: "", copySaved: false };
  const settings = { source: null, category: "appearance", editorIndex: 0, listeners: [defaultListener] };
  let listenerSettings = listenerSettingsState();
  let caState = { loaded: false, pending: "", present: false, sha256: "", exported: false, error: "" };
  let proxy = workspaceState();
  let target = workspaceState();
  let resources = resourceState();
  let resourceBranches = resourceBranchState();
  let scope = scopeState();
  let organizer = organizerState();
  const current = () => state.view === "proxy" ? proxy : target;
  const shownRows = () => state.view === "proxy" ? proxy.rows : resources.items.get(resources.selected)?.rows ?? [];
  const rowButtons = new Map();
  let comparisonBaseline = null;
  let comparison = null;
  let evidence = null;
  let har = null;
  let api = apiState();
  let review = reviewState();
  let projectSearch = projectSearchState();
  const trafficStatistics = { open: false, attempt: null, sample: null, notice: "" };
  let resourceAnalysis = resourceAnalysisState();
  const mapCompare = {
    open: false, pending: false, baseline: null, current: null, rows: [], filter: "all", page: 0,
    selected: null, record: null, error: "",
  };
  let projectGeneration = 0;
  let recordContext = null;
  let historyDisplay = historyDisplayState();
  const decoder = { open: false, codec: "percent", source: null, result: null, error: "", originControl: null,
    steps: [], activeStep: null, nextStep: 1, historyOpen: false, pending: null };
  const workbench = {
    open: false, fromVariants: false, drafts: new Map(), active: null, pending: null, approving: false, originControl: null,
    notice: "", storage: newWorkbenchStorage(), inspectorVisible: true,
  };
  const activity = { open: false, tab: "recent", events: [], selected: null, loading: false,
    request: null, error: "", lastImport: null };
  let replayAttempt = 0;
  let visibleProxyTab = null;
  const annotationDrafts = new Map();
  const inspectorExpansion = new Map();
  const workbenchInspectorExpansion = new Map();
  const workbenchInspectorWindows = new Map();
  let renderedWorkbenchInspectorDraft = null;
  let detailView = "inspector";
  let renderedDetails;
  let visibleDraft = null;
  let reopenDraft = null;
  let pendingAnnotation = null;
  const capture = { pending: "", snapshot: null, requested: [], error: "", uncertain: false, searchDeferred: false };
  const browserLauncher = { version: -1, pending: false, outcome: "" };
  const captureActive = () => capture.uncertain || capture.snapshot?.state === "running";
  const captureLocked = () => Boolean(capture.pending) || captureActive();
  const harBusy = () => Boolean(har?.pending);
  const workspaceBusy = () => state.projectAction !== null || pendingAnnotation !== null
    || evidence?.saving === true || harBusy() || api.pending || review.pending || review.report?.saving === true
    || resourceAnalysis.report?.saving === true || mapCompare.pending || historyDisplay.saving || listenerSettings.saving;
  const workspaceLocked = () => workspaceBusy() || captureLocked();
  const replayEnvironmentLocked = () => workspaceBusy() || variants.running || Boolean(capture.pending) || capture.uncertain
    || workbench.storage.saving;
  const replayLocked = () => replayEnvironmentLocked() || Boolean(workbench.pending);
  const readLocked = () => workspaceBusy() || Boolean(capture.pending) || capture.uncertain;
  const bridgeQueue = new Map();
  let nativeReading = false;
  let messageVersion = 0;
  let queryTimer;
  let captureTimer;
  let captureVersion = 0;
  const nativePreferences = window.wiresiftPreferences ? new Map(Object.entries(window.wiresiftPreferences)) : null;
  const preferenceWrites = new Map();
  const unsavedPreferences = new Set();
  let writingPreferences = false;
  let confirmingPanelReset = false;

  function showPanelResetStatus(key) {
    const status = $("settings-layout-status");
    status.hidden = !key;
    if (key) {
      status.dataset.i18n = key;
      status.textContent = tr(key);
    }
  }

  async function writePreferences() {
    if (writingPreferences) return;
    writingPreferences = true;
    while (preferenceWrites.size) {
      const [key, value] = preferenceWrites.entries().next().value;
      preferenceWrites.delete(key);
      const result = await callNative({ action: "setPreference", key, value });
      if (preferenceWrites.has(key)) continue;
      if (result.ok === true) unsavedPreferences.delete(key);
      else unsavedPreferences.add(key);
      $("preference-save-error").hidden = !unsavedPreferences.size;
    }
    writingPreferences = false;
    if (confirmingPanelReset) {
      confirmingPanelReset = false;
      $("settings-layout-reset").removeAttribute("aria-busy");
      const failed = [...unsavedPreferences].some(key => key.startsWith("split-"));
      showPanelResetStatus(failed ? null : "appearanceLayoutRestored");
    }
  }

  function preference(key, value, force = false) {
    if (nativePreferences) {
      if (value !== undefined && (force || value !== nativePreferences.get(key) || unsavedPreferences.has(key))) {
        nativePreferences.set(key, value);
        preferenceWrites.set(key, value);
        void writePreferences();
      }
      return nativePreferences.get(key) ?? null;
    }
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

  const boundedScopePrefix = prefix => typeof prefix === "string" && Boolean(prefix) && prefix.length <= scopePrefixLimit
    && utf8Encoder.encode(prefix).length <= scopePrefixLimit;

  function usableScopePrefix(prefix) {
    if (!boundedScopePrefix(prefix) || /[\u0000-\u0020\u007f-\u009f#?*\\]/u.test(prefix)) return false;
    const schemed = /^[a-z][a-z0-9+.-]*:\/\//i.test(prefix);
    if (schemed && !/^https?:\/\//i.test(prefix)) return false;
    const address = schemed ? prefix : `http://${prefix}`;
    const authority = address.slice(address.indexOf("://") + 3).split("/", 1)[0];
    return Boolean(authority) && !authority.includes("@");
  }

  function parseScope(snapshot) {
    if (typeof snapshot !== "string" || snapshot.length > scopeSnapshotLimit
        || utf8Encoder.encode(snapshot).length > scopeSnapshotLimit) return null;
    if (snapshot === "") return [];
    try {
      const { version, rules } = JSON.parse(snapshot);
      if (version !== 1 || !Array.isArray(rules) || rules.length > scopeRuleLimit) return null;
      return rules.map(rule => {
        const { kind, prefix, subdomains, enabled } = rule;
        if (!["include", "exclude"].includes(kind) || !boundedScopePrefix(prefix)
            || typeof subdomains !== "boolean" || typeof enabled !== "boolean") throw new TypeError("Invalid scope rule");
        return { kind, prefix, subdomains, enabled };
      });
    } catch {
      return null;
    }
  }

  const scopeEditable = () => scope.phase === "ready" && !workspaceLocked() && !scope.saving
    && !workbench.storage.saving && scope.error !== "scope_save_unconfirmed";

  function renderScopeRules() {
    scope.dirty = JSON.stringify(scope.rules) !== scope.baseline;
    const list = document.createDocumentFragment();
    scope.rules.forEach((rule, index) => {
      const row = node("tr");
      row.dataset.scopeIndex = String(index);
      row.dataset.editing = String(scope.editing === index);
      cell(row, tr(rule.enabled ? "scopeEnabled" : "scopeDisabled"));
      cell(row, tr(rule.kind === "include" ? "scopeInclude" : "scopeExclude"));
      const prefix = cell(row, "");
      prefix.append(node("code", rule.prefix));
      cell(row, rule.subdomains ? "✓" : "—");
      const actions = node("div", "", "scope-row-actions");
      for (const [action, label, name] of [["edit", "listenerEdit", "scopeEditRule"], ["remove", "scopeRemove", "scopeRemoveRule"]]) {
        const button = node("button", tr(label));
        button.type = "button";
        button.dataset.scopeAction = action;
        button.setAttribute("aria-label", tr(name, { prefix: rule.prefix }));
        actions.append(button);
      }
      cell(row, "").append(actions);
      list.append(row);
    });
    $("scope-rules").replaceChildren(list);
    syncScopeControls();
  }

  function syncScopeControls() {
    const editable = scopeEditable();
    $("scope-fields").disabled = !editable;
    $("scope-apply").disabled = scope.editing === null && scope.rules.length >= scopeRuleLimit;
    $("scope-save").disabled = !editable || !scope.dirty;
    $("scope-retry").hidden = scope.phase !== "failed";
    $("scope-retry").disabled = workspaceLocked();
    $("scope-cancel").hidden = scope.editing === null && !$("scope-prefix").value;
    $("scope-empty").hidden = scope.phase !== "ready" || scope.rules.length > 0;
    for (const button of $("scope-rules").querySelectorAll("button")) button.disabled = !editable;
    const status = $("scope-status");
    const [phase, label] = !state.project ? ["idle", "openPrompt"] : scope.saving ? ["saving", "scopeSaving"]
      : scope.phase === "loading" ? ["loading", "scopeLoading"] : scope.error ? ["error", scope.error]
      : captureLocked() ? ["locked", "scopeCaptureLocked"] : scope.dirty ? ["dirty", "scopeDirty"]
      : scope.saved ? ["saved", "scopeSaved"] : ["ready", ""];
    status.dataset.state = phase;
    const message = tr(label, { count: humanNumber(scopeRuleLimit) });
    if (status.textContent !== message) status.textContent = message;
    const apply = $("scope-apply");
    const applyKey = scope.editing === null ? "scopeAdd" : "scopeUpdate";
    if (apply.dataset.i18n !== applyKey) {
      apply.dataset.i18n = applyKey;
      apply.textContent = tr(applyKey);
    }
    for (const [space, id] of [[proxy, "history-scope-only"], [target, "resource-scope-only"]]) {
      const input = $(id);
      input.checked = space.scopePending ?? space.scopeOnly;
      input.disabled = !state.project || readLocked() || space.readingPage || scope.saving
        || scope.error === "scope_save_unconfirmed" || (space === proxy && !desiredHistoryCriteria().enabled);
    }
    $("scope-include-resource").disabled = !state.project || workspaceLocked() || scope.saving
      || scope.error === "scope_save_unconfirmed" || !resources.items.has(resources.selected);
  }

  function resetScopeEditor() {
    scope.editing = null;
    $("scope-editor").reset();
  }

  function seedScopeRule() {
    if (!scope.seed || !scopeEditable()) return;
    const prefix = scope.seed;
    scope.seed = "";
    const rule = scope.rules.find(entry => entry.kind === "include" && !entry.subdomains && entry.prefix === prefix);
    if (!usableScopePrefix(prefix)) scope.error = "invalid_scope";
    else if (!rule && scope.rules.length >= scopeRuleLimit) scope.error = "scopeRuleLimit";
    else {
      if (rule) rule.enabled = true;
      else scope.rules.push({ kind: "include", prefix, subdomains: false, enabled: true });
      scope.error = "";
    }
    renderScopeRules();
    if (!$("scope-save").disabled) $("scope-save").focus();
  }

  async function loadScope() {
    if (!state.project || workspaceLocked() || !["idle", "failed"].includes(scope.phase)) return;
    const session = scope;
    session.phase = "loading";
    session.error = "";
    syncScopeControls();
    const result = await send({ action: "scopeLoad" }, () => scope === session);
    if (scope !== session) return;
    const rules = result.ok === true ? parseScope(result.scope) : null;
    if (rules === null) {
      session.phase = "failed";
      session.error = reportedError(result, "scope_load_failed");
      syncScopeControls();
      return;
    }
    session.phase = "ready";
    session.rules = rules;
    session.baseline = JSON.stringify(rules);
    renderScopeRules();
    seedScopeRule();
  }

  async function saveScope() {
    if (!scopeEditable()) return;
    if (scope.editing !== null || $("scope-prefix").value) {
      scope.error = "scopeSelectApply";
      syncScopeControls();
      $("scope-apply").focus();
      return;
    }
    if ($("scope-save").disabled) return;
    const session = scope;
    const snapshot = JSON.stringify({ version: 1, rules: session.rules });
    if (utf8Encoder.encode(snapshot).length > scopeSnapshotLimit) {
      scope.error = "scope_save_failed";
      syncScopeControls();
      return;
    }
    session.saving = true;
    session.error = "";
    syncControls();
    const result = await send({ action: "scopeSave", scope: snapshot }, () => scope === session);
    if (scope !== session) return;
    session.saving = false;
    const rules = result.ok === true ? parseScope(result.scope) : null;
    if (rules === null) {
      session.error = result.ok === true ? "scope_save_unconfirmed" : reportedError(result, "scope_save_failed");
    } else {
      session.saved = true;
      session.rules = rules;
      session.baseline = JSON.stringify(rules);
    }
    renderScopeRules();
    syncControls();
    if (rules !== null) {
      for (const space of [proxy, target]) {
        if (space.scopeOnly || space.scopePending) void readPage(space, [null]);
      }
    }
  }

  function switchTargetTab(showScope) {
    if (state.view !== "target" || state.projectAction !== null || api.pending || review.pending || mapCompare.pending
        || resourceAnalysis.report?.saving) return;
    clearResourceAnalysis();
    api.open = review.open = mapCompare.open = false;
    if (api.record && !api.record.message && !api.record.error) {
      api.record = null;
      renderAPIRecord();
    }
    scope.open = showScope;
    syncControls();
    if (showScope) {
      if (["idle", "failed"].includes(scope.phase)) void loadScope();
      else seedScopeRule();
    } else if (state.project) {
      if (!target.loaded && !target.readingPage) void readPage(target, [null]);
      else void refreshLiveWorkspace();
    }
  }

  function setScopeFilter(space, control) {
    if (control.disabled || !state.project || readLocked()) return;
    if (space === proxy) {
      clearTimeout(queryTimer);
      state.pendingQuery = false;
      capture.searchDeferred = false;
    }
    const query = space === proxy ? desiredHistoryQuery() : space.query;
    void readPage(space, [null], query, { control, scopeOnly: control.checked });
  }

  function historyDisplayState() {
    return {
      open: false, criteria: { enabled: true, statusClass: null, bookmarkedOnly: false, source: "" }, pendingCriteria: null,
      exactQuery: null, presets: null, selection: "", loading: false, saving: false, error: "", notice: "",
    };
  }

  const desiredHistoryCriteria = () => historyDisplay.pendingCriteria ?? historyDisplay.criteria;

  function desiredHistoryQuery() {
    return historyDisplay.exactQuery ?? $("search").value.trim();
  }

  function showHistoryQuery(query) {
    $("search").value = query;
    // Keep the exact legacy preset until the user edits the single-line field.
    historyDisplay.exactQuery = query;
  }

  function changeHistoryCriteria(control, updates = {}, query = desiredHistoryQuery(), scopeOnly = undefined) {
    if (!state.project || readLocked()) return;
    clearTimeout(queryTimer);
    state.pendingQuery = false;
    capture.searchDeferred = false;
    const criteria = { ...desiredHistoryCriteria(), ...updates };
    showHistoryQuery(query);
    void readPage(proxy, [null], query, { control, criteria, scopeOnly });
  }

  function usableHistoryPreset(preset) {
    return preset && validProjectId(preset.id) && typeof preset.name === "string" && preset.name
      && [...preset.name].length <= historyPresetNameLimit && typeof preset.query === "string"
      && [...preset.query].length <= historyQueryLimit
      && (preset.statusClass === null || (Number.isInteger(preset.statusClass) && preset.statusClass >= 1 && preset.statusClass <= 5))
      && typeof preset.bookmarkedOnly === "boolean";
  }

  function selectedHistoryPreset() {
    return historyDisplay.presets?.find(preset => preset.id === historyDisplay.selection);
  }

  function renderHistoryPresets() {
    const select = $("history-saved-filter");
    const options = [node("option", tr(historyDisplay.presets?.length ? "historySelectFilter" : "historyNoSavedFilters"))];
    options[0].value = "";
    for (const preset of historyDisplay.presets ?? []) {
      const option = node("option", preset.name);
      option.value = preset.id;
      options.push(option);
    }
    select.replaceChildren(...options);
    select.value = historyDisplay.selection;
  }

  function syncHistoryFilterControls() {
    const criteria = desiredHistoryCriteria();
    const panel = $("history-filter-panel");
    const toggle = $("history-filters-toggle");
    const enabled = $("history-filters-enabled");
    const open = state.view === "proxy" && historyDisplay.open;
    const unavailable = !state.project || readLocked();
    panel.hidden = !open;
    $("history-controls").dataset.filtersOpen = String(open);
    toggle.setAttribute("aria-expanded", String(open));
    toggle.disabled = unavailable;
    const count = Number(Boolean(desiredHistoryQuery())) + Number(criteria.statusClass !== null)
      + Number(criteria.bookmarkedOnly) + Number(Boolean(criteria.source)) + Number(proxy.scopePending ?? proxy.scopeOnly);
    toggle.textContent = count ? tr("historyFiltersCount", { count: humanNumber(count) }) : tr("historyFilters");
    enabled.disabled = unavailable;
    enabled.setAttribute("aria-pressed", String(criteria.enabled));
    enabled.textContent = tr(criteria.enabled ? "historyFiltersOn" : "historyFiltersOff");
    $("search").disabled = unavailable || !criteria.enabled;
    $("history-status-class").value = criteria.statusClass === null ? "" : String(criteria.statusClass);
    $("history-source").value = criteria.source;
    $("history-bookmarked-only").checked = criteria.bookmarkedOnly;
    for (const id of ["history-status-class", "history-source", "history-bookmarked-only"]) {
      $(id).disabled = unavailable || !criteria.enabled;
    }
    $("history-filter-reset").disabled = unavailable || (criteria.enabled && count === 0);

    const preset = selectedHistoryPreset();
    const writeLocked = workspaceLocked() || scope.saving || organizer.saving || workbench.storage.saving
      || Boolean(workbench.pending) || historyDisplay.loading;
    $("history-saved-filter").disabled = unavailable || !historyDisplay.presets?.length;
    $("history-filter-apply").disabled = unavailable || !preset;
    $("history-filter-delete").disabled = unavailable || writeLocked || !preset;
    const retry = $("history-filter-retry");
    retry.hidden = historyDisplay.presets !== null || !historyDisplay.error;
    retry.disabled = unavailable || writeLocked;
    $("history-filter-name").disabled = unavailable || writeLocked || historyDisplay.presets === null;
    const name = $("history-filter-name").value.trim();
    $("history-filter-save").disabled = $("history-filter-name").disabled || !name
      || [...name].length > historyPresetNameLimit || historyDisplay.presets?.length >= historyPresetLimit;
    const key = historyDisplay.loading ? "historyFilterLoading" : historyDisplay.saving ? "historyFilterWriting"
      : historyDisplay.error || (captureLocked() ? "historyFilterCaptureLocked" : historyDisplay.notice);
    const status = $("history-filter-status");
    status.dataset.error = String(Boolean(historyDisplay.error));
    const message = key ? tr(key) : "";
    if (status.textContent !== message) status.textContent = message;
  }

  async function loadHistoryPresets() {
    if (!state.project || workspaceLocked() || historyDisplay.loading || historyDisplay.presets !== null) return;
    const session = historyDisplay;
    session.loading = true;
    session.error = "";
    syncHistoryFilterControls();
    const result = await send({ action: "historyFilters" }, () => historyDisplay === session);
    if (historyDisplay !== session) return;
    session.loading = false;
    if (result.ok === true && Array.isArray(result.filters) && result.filters.length <= historyPresetLimit
        && result.filters.every(usableHistoryPreset) && new Set(result.filters.map(preset => preset.id)).size === result.filters.length) {
      session.presets = result.filters;
      renderHistoryPresets();
    } else session.error = reportedError(result, "history_filters_failed");
    syncControls();
  }

  async function writeHistoryPreset(action, control) {
    if (control.disabled || !state.project) return;
    const session = historyDisplay;
    const criteria = desiredHistoryCriteria();
    const payload = action === "historyFilterSave" ? {
      action, name: $("history-filter-name").value.trim(), query: desiredHistoryQuery(),
      statusClass: criteria.statusClass, bookmarkedOnly: criteria.bookmarkedOnly,
    } : { action, id: session.selection };
    session.saving = true;
    session.error = session.notice = "";
    syncControls();
    const result = await send(payload, () => historyDisplay === session);
    if (historyDisplay !== session) return;
    session.saving = false;
    if (result.ok === true) {
      if (action === "historyFilterSave" && usableHistoryPreset(result.filter)
          && !session.presets.some(item => item.id === result.filter.id)) {
        session.presets.push(result.filter);
        session.selection = result.filter.id;
        session.notice = "historyFilterSaved";
        $("history-filter-name").value = "";
      } else if (action === "historyFilterDelete" && result.id === payload.id) {
        session.presets = session.presets.filter(item => item.id !== result.id);
        session.selection = "";
        session.notice = "historyFilterRemoved";
      } else {
        dropChangedProject("history_filter_save_unconfirmed");
        return;
      }
      renderHistoryPresets();
    } else session.error = reportedError(result, "history_filter_save_failed");
    syncControls();
    if (document.activeElement === document.body) {
      (control.disabled ? $("history-filter-name") : control).focus({ preventScroll: true });
    }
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
    const showMarks = !captureLocked() && (resourceBranches.selecting || resourceBranches.selected.size > 0);
    if (showMarks) tree.setAttribute("aria-multiselectable", "true");
    else tree.removeAttribute("aria-multiselectable");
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
        button.append(arrow);
        if (showMarks) {
          const eligible = Boolean(resourceAnalysisBranch(item));
          const checked = resourceBranches.selected.has(item.key);
          const marker = node("span", checked ? "✓" : "", "tree-branch-marker");
          marker.dataset.branchMark = "true";
          marker.dataset.unavailable = String(!eligible);
          marker.setAttribute("aria-hidden", "true");
          if (eligible) button.setAttribute("aria-checked", String(checked));
          button.append(marker);
        }
        button.append(node("span", item.title, "tree-label"));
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
      : loadError || (target.scopeOnly ? "scopeNoResources" : target.query ? "resourceNoMatches" : "resourceEmpty");
    empty.hidden = resources.visible.length > 0;
    empty.textContent = tr(text);
    $("retry-resources").hidden = !state.project || !loadError || target.readingPage || readLocked();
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

  function historyCell(row, column, value, className) {
    const entry = cell(row, value, className);
    entry.dataset.historyColumn = column;
    return entry;
  }

  function renderRows() {
    const container = $("history-rows");
    const inHistory = state.view === "proxy";
    const restoreFocus = container.contains(document.activeElement);
    const focusedId = document.activeElement.closest?.("[data-row-id]")?.dataset.rowId;
    const list = document.createDocumentFragment();
    rowButtons.clear();
    for (const row of shownRows()) {
      const trNode = node("tr");
      trNode.dataset.rowId = row.id;
      const button = node("button", row.id, "row-button");
      button.type = "button";
      button.title = button.textContent;
      button.setAttribute("aria-label", tr("viewExchange", { id: row.id }));
      button.setAttribute("aria-haspopup", "menu");
      const identity = cell(trNode, "");
      identity.append(button);
      if (!inHistory && row.source === "har") {
        const badge = node("span", "HAR", "har-source-badge");
        badge.title = tr("harSource");
        badge.setAttribute("aria-label", badge.title);
        identity.append(badge);
      }
      rowButtons.set(row.id, button);
      historyCell(trNode, "host", literal(row.host) || "—");
      historyCell(trNode, "method", literal(row.method) || "—");
      cell(trNode, literal(row.path) || "—");
      const status = Number.isInteger(row.status) ? row.status : null;
      const statusClass = status >= 500 ? "status-error" : status >= 400 ? "status-warn" : status >= 200 && status < 300 ? "status-good" : "";
      historyCell(trNode, "status", status === null ? "—" : String(status), statusClass);
      if (inHistory) {
        historyCell(trNode, "length", bodySize(row.bodyBytes));
        historyCell(trNode, "duration", Number.isFinite(row.durationMs) ? `${humanNumber(row.durationMs, 1)} ms` : "—");
        historyCell(trNode, "time", timestamp(literal(row.startedAt)));
        setBookmarkMarker(historyCell(trNode, "bookmark", "", "marker"), row.bookmarked === true);
        const source = historyCell(trNode, "source", row.source === "har" ? "HAR" : row.source === "recorded" ? tr("historyProxySource") : "—",
          "history-source");
        if (row.source === "har") {
          source.title = tr("historyHarSource");
          source.setAttribute("aria-label", source.title);
        }
      }
      list.append(trNode);
    }
    container.replaceChildren(list);
    highlightRow();
    if (restoreFocus) (rowButtons.get(focusedId) ?? rowButtons.get(current().selected) ?? $("history-scroll")).focus({ preventScroll: true });
    const empty = $("history-empty");
    empty.hidden = shownRows().length > 0;
    const criteria = historyDisplay.criteria;
    const narrowed = inHistory && criteria.enabled
      && (proxy.query || criteria.statusClass !== null || criteria.bookmarkedOnly || criteria.source);
    const scoped = current().scopeOnly && (!inHistory || criteria.enabled);
    empty.textContent = tr(!state.project ? "openPrompt" : narrowed ? "historyNoMatches"
      : scoped ? "scopeNoExchanges" : "noExchanges");
    $("page-count").textContent = state.project && !inHistory ? tr("onPage", { count: humanNumber(shownRows().length) }) : "";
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
    const space = current();
    const selected = space.message?.[sideName];
    const active = space.display[sideName];
    const emptyState = space.readingMessage ? "messageInProgress" : "chooseExchange";
    if (selected && space.fullMessage[sideName]?.id !== space.message.id) {
      void loadFullMessage(space, sideName, space.message.id);
    }
    const full = space.fullMessage[sideName];
    if (selected && full?.id === space.message.id && full.ready) renderFullMessage(sideName, selected, active, full);
    else {
      delete $(`${sideName}-message`).dataset.fullSignature;
      renderPreview(sideName, selected, active, emptyState, selected?.archive);
      if (selected && full?.id === space.message.id) {
        const notice = $(`${sideName}-notice`);
        notice.hidden = false;
        notice.textContent = tr(full.failed ? "messageFullReadFailed" : "messageFullLoading");
      }
    }
    for (const button of $(`${sideName}-panel`).querySelectorAll("[data-mode]")) {
      button.disabled = !selected;
      button.setAttribute("aria-pressed", String(button.dataset.mode === active));
    }
  }

  function fullMessageBodyText(bytes, boundaries = [0]) {
    const parts = boundaries.map(() => "");
    let part = 0;
    for (let index = 0; index < bytes.length;) {
      while (part + 1 < boundaries.length && index >= boundaries[part + 1]) part++;
      const first = bytes[index];
      if (first < 128) {
        parts[part] += first === 10 ? "\n" : first === 9 ? "\t" : first === 13 ? "\\r"
          : first >= 32 && first < 127 ? String.fromCharCode(first) : `\\x${hexByte(first)}`;
        index++;
        continue;
      }
      const width = first >= 0xc2 && first <= 0xdf ? 2 : first >= 0xe0 && first <= 0xef ? 3
        : first >= 0xf0 && first <= 0xf4 ? 4 : 0;
      let valid = width > 0 && index + width <= bytes.length;
      for (let offset = 1; valid && offset < width; offset++) valid = (bytes[index + offset] & 0xc0) === 0x80;
      if (valid && width === 3) valid = !(first === 0xe0 && bytes[index + 1] < 0xa0)
        && !(first === 0xed && bytes[index + 1] >= 0xa0);
      if (valid && width === 4) valid = !(first === 0xf0 && bytes[index + 1] < 0x90)
        && !(first === 0xf4 && bytes[index + 1] >= 0x90);
      if (!valid) {
        parts[part] += `\\x${hexByte(first)}`;
        index++;
        continue;
      }
      let codepoint = first & (width === 2 ? 0x1f : width === 3 ? 0x0f : 0x07);
      for (let offset = 1; offset < width; offset++) codepoint = codepoint << 6 | bytes[index + offset] & 0x3f;
      const character = String.fromCodePoint(codepoint);
      parts[part] += /[\p{C}\u2028\u2029]/u.test(character)
        ? Array.from(bytes.subarray(index, index + width), byte => `\\x${hexByte(byte)}`).join("")
        : character;
      index += width;
    }
    return boundaries.length === 1 ? parts[0] : parts;
  }

  function fullMessageBodyParts(chunks) {
    const size = chunks.reduce((total, chunk) => total + chunk.bytes.length, 0);
    const combined = new Uint8Array(size);
    const boundaries = [];
    let offset = 0;
    for (const chunk of chunks) {
      boundaries.push(offset);
      combined.set(chunk.bytes, offset);
      offset += chunk.bytes.length;
    }
    const text = fullMessageBodyText(combined, boundaries);
    return typeof text === "string" ? [text] : text;
  }

  function fullMessageChunkText(chunk, mode) {
    if (mode !== "hex") return fullMessageBodyText(chunk.bytes);
    const lines = [];
    for (let index = 0; index < chunk.bytes.length; index += 16) {
      const row = chunk.bytes.subarray(index, index + 16);
      const address = (chunk.offset + index).toString(16).padStart(8, "0");
      const pairs = Array.from(row, hexByte).join(" ").padEnd(47, " ");
      const ascii = Array.from(row, byte => byte >= 32 && byte < 127 ? String.fromCharCode(byte) : ".").join("");
      lines.push(`${address}  ${pairs}  ${ascii}`);
    }
    return lines.join("\n");
  }

  function fullMessageHeadText(head) {
    const visible = value => String(value).replaceAll("\r", "\\r").replaceAll("\n", "\\n");
    return [visible(head.firstLine), ...head.headers.map(header =>
      `${visible(header.name)}: ${visible(header.value)}`)].join("\n") + "\n\n";
  }

  function fullMessageNotices(side, selected, full) {
    const notice = $(`${side}-notice`);
    const notes = [];
    if (full.streamError) notes.push(tr("messageFullReadFailed"));
    if (!full.headComplete) notes.push(tr("messageRecordedHeadIncomplete"));
    if (full.head?.headers?.some(header => header.name.toLowerCase() === "transfer-encoding"
        && header.value.split(",").some(value => value.trim().toLowerCase() === "chunked"))) {
      notes.push(tr("messageTransferFramingDecoded"));
    }
    if (full.availableBytes < full.totalBytes) {
      notes.push(tr("messageRecordedBodyIncomplete", {
        shown: humanNumber(full.availableBytes), total: humanNumber(full.totalBytes),
      }));
    } else if (selected.archive === "partial") {
      notes.push(tr("harContentIncomplete"));
    } else if (!full.complete) {
      notes.push(tr("messageRecordedCompletenessUnknown"));
    } else if (selected.archive === "available") {
      notes.push(tr("harContentRepresentation"));
    }
    notice.hidden = notes.length === 0;
    notice.dataset.informational = String(notes.length === 1 && selected.archive === "available");
    notice.textContent = notes.join(" · ");
  }

  function renderFullMessage(side, selected, mode, full) {
    const pre = $(`${side}-message`);
    const signature = `${full.generation}:${full.id}:${mode}:${full.chunks[0]?.offset ?? 0}:${full.end}`;
    if (pre.dataset.fullSignature !== signature) {
      const top = pre.scrollTop;
      const left = pre.scrollLeft;
      const parts = [];
      if (full.chunks[0]?.offset === 0 || !full.chunks.length) {
        const head = node("span", fullMessageHeadText(full.head), "full-message-head");
        parts.push(head);
      }
      const prettyStart = mode === "pretty" && selected.previewTruncated !== true
        && full.complete && full.chunks[0]?.offset === 0 && full.end === full.totalBytes
        && selected.bodyPreviewBytes === full.totalBytes ? selected.pretty?.indexOf("\n\n") ?? -1 : -1;
      const bodyParts = mode === "hex" || prettyStart >= 0 ? null : fullMessageBodyParts(full.chunks);
      for (const [index, chunk] of full.chunks.entries()) {
        const content = prettyStart >= 0 ? chunk.offset === 0 ? selected.pretty.slice(prettyStart + 2) : ""
          : mode === "hex" ? fullMessageChunkText(chunk, mode) : bodyParts[index];
        const body = node("span", content, "full-message-chunk");
        body.dataset.chunkOffset = String(chunk.offset);
        parts.push(body);
      }
      pre.replaceChildren(...parts);
      pre.dataset.fullSignature = signature;
      pre.classList.toggle("is-empty", false);
      pre.classList.toggle("full-message-hex", mode === "hex");
      pre.scrollTop = top;
      pre.scrollLeft = left;
    }
    $(`${side}-size`).textContent = bodySize(full.totalBytes);
    fullMessageNotices(side, selected, full);
  }

  function usableFullChunk(reply, id, side, offset) {
    if (reply.ok !== true || reply.id !== id || reply.side !== side || reply.offset !== offset
        || !Number.isSafeInteger(reply.nextOffset) || reply.nextOffset < offset
        || !Number.isSafeInteger(reply.availableBytes) || reply.availableBytes < reply.nextOffset
        || !Number.isSafeInteger(reply.totalBytes) || reply.totalBytes < reply.availableBytes
        || typeof reply.complete !== "boolean" || typeof reply.bodyBase64 !== "string") return null;
    try {
      const bytes = readBase64(reply.bodyBase64);
      return bytes.length === reply.nextOffset - offset ? bytes : null;
    } catch { return null; }
  }

  async function loadFullMessage(space, side, id) {
    const generation = projectGeneration;
    const workspace = space === proxy ? "proxy" : "target";
    const full = { id, generation, ready: false, failed: false, head: null, headComplete: false,
      chunks: [], end: 0, availableBytes: 0, totalBytes: 0, complete: false, pending: false,
      suppressScroll: false, streamError: false };
    space.fullMessage[side] = full;
    const active = () => generation === projectGeneration && space.message?.id === id && space.fullMessage[side] === full;
    const head = await send({ action: "messageHead", id, side }, active, `messageHead:${workspace}:${side}`);
    if (!active()) return;
    if (head.ok !== true || head.id !== id || head.side !== side || typeof head.firstLine !== "string"
        || !Array.isArray(head.headers) || head.headers.some(row => typeof row?.name !== "string"
          || typeof row?.value !== "string") || typeof head.headComplete !== "boolean") {
      full.failed = true;
      if (space === current()) renderMessage(side);
      return;
    }
    full.head = head;
    full.headComplete = head.headComplete;
    const reply = await send({ action: "messageChunk", id, side, offset: 0, limit: messageChunkBytes },
      active, `messageChunk:${workspace}:${side}`);
    if (!active()) return;
    const bytes = usableFullChunk(reply, id, side, 0);
    if (!bytes) {
      full.failed = true;
      if (space === current()) renderMessage(side);
      return;
    }
    if (bytes.length) full.chunks.push({ offset: 0, bytes });
    full.end = reply.nextOffset;
    full.availableBytes = reply.availableBytes;
    full.totalBytes = reply.totalBytes;
    full.complete = reply.complete;
    full.ready = true;
    if (space === current()) {
      renderMessage(side);
      maybeExtendFullMessage(side);
    }
  }

  async function shiftFullMessage(space, side, direction) {
    const full = space.fullMessage[side];
    if (!full?.ready || full.pending || full.streamError || space !== current()) return;
    const forward = direction === "forward";
    const start = full.chunks[0]?.offset ?? 0;
    const offset = forward ? full.end : Math.max(0, start - messageChunkBytes);
    const limit = forward ? messageChunkBytes : start - offset;
    if (!limit || forward && offset >= full.availableBytes) return;
    full.pending = true;
    const active = () => space === current() && projectGeneration === full.generation && space.message?.id === full.id
      && space.fullMessage[side] === full;
    const reply = await send({ action: "messageChunk", id: full.id, side, offset, limit },
      active, `messageChunk:${space === proxy ? "proxy" : "target"}:${side}`);
    full.pending = false;
    if (!active()) return;
    const bytes = usableFullChunk(reply, full.id, side, offset);
    if (!bytes || !bytes.length || !forward && reply.nextOffset !== start) {
      full.streamError = true;
      renderMessage(side);
      return;
    }
    const pre = $(`${side}-message`);
    const previousTop = pre.scrollTop;
    const anchorOffset = forward && full.chunks.length >= messageWindowChunks
      ? full.chunks[1]?.offset : full.chunks[0]?.offset;
    const anchorSelector = anchorOffset === undefined ? null : `.full-message-chunk[data-chunk-offset="${anchorOffset}"]`;
    const anchorTop = anchorSelector ? pre.querySelector(anchorSelector)?.getClientRects()[0]?.top : undefined;
    if (forward) {
      full.chunks.push({ offset, bytes });
      full.end = reply.nextOffset;
      if (full.chunks.length > messageWindowChunks) full.chunks.shift();
    } else {
      full.chunks.unshift({ offset, bytes });
      if (full.chunks.length > messageWindowChunks) full.chunks.pop();
      full.end = full.chunks.at(-1).offset + full.chunks.at(-1).bytes.length;
    }
    full.availableBytes = reply.availableBytes;
    full.totalBytes = reply.totalBytes;
    full.complete = reply.complete;
    full.suppressScroll = true;
    delete pre.dataset.fullSignature;
    renderMessage(side);
    const nextAnchorTop = anchorSelector ? pre.querySelector(anchorSelector)?.getClientRects()[0]?.top : undefined;
    if (anchorTop !== undefined && nextAnchorTop !== undefined) {
      pre.scrollTop = Math.max(0, previousTop + nextAnchorTop - anchorTop);
    }
    requestAnimationFrame(() => { full.suppressScroll = false; });
    maybeExtendFullMessage(side);
  }

  function maybeExtendFullMessage(side) {
    const space = current();
    const full = space.fullMessage[side];
    const pre = $(`${side}-message`);
    if (!full?.ready || full.pending || full.streamError || full.end >= full.availableBytes) return;
    if (pre.scrollHeight <= pre.clientHeight + 8 || pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 80) {
      void shiftFullMessage(space, side, "forward");
    }
  }

  function renderPreview(prefix, selected, mode, emptyState = "emptyMessage", archive = "") {
    const pre = $(`${prefix}-message`);
    const text = literal(selected?.[mode]);
    pre.classList.toggle("is-empty", !text);
    pre.textContent = text || tr(selected ? "emptyMessage" : emptyState);
    $(`${prefix}-size`).textContent = selected && (archive !== "partial" || selected.bodyBytes > 0) ? bodySize(selected.bodyBytes) : "";
    const notice = $(`${prefix}-notice`);
    const notices = messagePreviewNotices(selected, archive);
    notice.hidden = notices.length === 0;
    notice.dataset.informational = String(archive === "available" && notices.length === 1);
    notice.textContent = notices.join(" · ");
  }

  function messagePreviewNotices(selected, archive) {
    const notices = [];
    if (selected?.comparisonNotice) notices.push(tr(selected.comparisonNotice));
    if (archive) notices.push(tr(archive === "partial" ? "harContentIncomplete" : "harContentRepresentation"));
    if (selected?.previewTruncated === true) {
      if (archive !== "partial") notices.push(tr("previewTruncated"));
      if (Number.isSafeInteger(selected.bodyPreviewBytes) && selected.bodyPreviewBytes >= 0
          && Number.isSafeInteger(selected.bodyBytes) && selected.bodyPreviewBytes < selected.bodyBytes) {
        notices.push(tr("previewBody", { shown: humanNumber(selected.bodyPreviewBytes), total: humanNumber(selected.bodyBytes) }));
      }
    }
    if (selected?.headersOmitted === true) notices.push(tr("headersOmitted"));
    return notices;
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
    if (comparisonInput.open) syncComparisonInputControls();
  }

  function comparisonBody(message) {
    const bytes = recordedBodyBytes(message);
    const knownTotal = Number.isSafeInteger(message.bodyBytes) && message.bodyBytes >= 0;
    const total = knownTotal ? message.bodyBytes : null;
    const valid = bytes && (bytes.length > 0 || (total === 0 && message.archive !== "partial"))
      && (!knownTotal || bytes.length <= total)
      && message.bodyBase64 === btoa(byteString(bytes));
    return { data: valid ? bytes : null, total, incomplete: !valid || bytes.length !== total || message.archive === "partial" };
  }

  const comparisonInput = { open: false, pending: null, pins: new Map() };
  const comparisonInputSides = ["left", "right"];
  const comparisonInputCharacterLimit = 4 * replayBodyLimit;
  const comparisonInputControl = (side, field = "") => $(`comparison-input-${side}${field ? `-${field}` : ""}`);
  const comparisonUsesSaved = side => comparisonInputControl(side, "source").value === "saved";

  function comparisonInputFocus(side) {
    if (!comparisonUsesSaved(side)) return comparisonInputControl(side);
    const record = comparisonInputControl(side, "record");
    return record.disabled ? comparisonInputControl(side, "source") : record;
  }

  function focusComparisonInput(options = { preventScroll: true }) {
    comparisonInputFocus("left").focus(options);
  }

  function openComparisonInput() {
    comparisonInput.open = true;
    syncControls();
    focusComparisonInput();
  }

  function closeComparisonInput(takeFocus = true) {
    if (!comparisonInput.open) return;
    comparisonInput.open = false;
    comparisonInput.pending = null;
    if (comparison?.origin === "input") closeComparison(false);
    else syncControls();
    if (takeFocus) $("workspace-comparer").focus({ preventScroll: true });
  }

  function setComparisonInputError(side, error = "") {
    const notice = comparisonInputControl(side, "error");
    const input = comparisonInputControl(side);
    const record = comparisonInputControl(side, "record");
    notice.hidden = !error;
    notice.textContent = error ? tr(error) : "";
    input.removeAttribute("aria-invalid");
    record.removeAttribute("aria-invalid");
    if (error) {
      notice.dataset.i18n = error;
      (comparisonUsesSaved(side) ? record : input).setAttribute("aria-invalid", "true");
    } else {
      delete notice.dataset.i18n;
    }
  }

  function comparerRecords(side) {
    if (!state.project) return [];
    const records = proxy.rows.filter(row => validProjectId(row.id));
    const pin = comparisonInput.pins.get(side);
    return pin && !records.some(row => row.id === pin.id) ? [pin, ...records] : records;
  }

  function syncComparisonInputControls() {
    const pending = Boolean(comparisonInput.pending);
    const locked = pending || workspaceLocked();
    let pasteVisible = false;
    let ready = !locked;
    for (const side of comparisonInputSides) {
      const source = comparisonInputControl(side, "source");
      const saved = comparisonUsesSaved(side);
      const record = comparisonInputControl(side, "record");
      const direction = comparisonInputControl(side, "direction");
      const input = comparisonInputControl(side);
      const format = comparisonInputControl(side, "format");
      comparisonInputControl(side, "saved").hidden = !saved;
      input.hidden = format.hidden = saved;
      input.disabled = format.disabled = source.disabled = locked;
      pasteVisible ||= !saved;
      if (!saved) continue;

      const rows = comparerRecords(side);
      const signature = JSON.stringify([projectGeneration, state.locale, ...rows.map(row => row.id)]);
      if (record.dataset.signature !== signature) {
        const previous = record.value;
        const options = rows.map(row => {
          const target = (literal(row.url) || (literal(row.host) + literal(row.path))).split(/[?#]/, 1)[0];
          const option = node("option", [`#${row.id}`, literal(row.method).slice(0, 20), target.slice(0, 160)].filter(Boolean).join(" "));
          option.value = row.id;
          return option;
        });
        const placeholder = node("option", tr("compareInputChooseRecord"));
        placeholder.value = "";
        record.replaceChildren(placeholder, ...options);
        if (rows.some(row => row.id === previous)) record.value = previous;
        else if (previous) setComparisonInputError(side, "compareInputUnavailable");
        record.dataset.signature = signature;
      }
      const availability = !state.project ? "compareInputNoProject" : rows.length ? ""
        : proxy.readingPage ? "historyInProgress" : !proxy.loaded && proxy.error ? "compareInputUnavailable" : "compareInputEmptyHistory";
      const notice = comparisonInputControl(side, "availability");
      notice.hidden = !availability;
      const text = availability ? tr(availability) : "";
      if (notice.textContent !== text) notice.textContent = text;
      record.disabled = locked || Boolean(availability);
      direction.disabled = record.disabled || !record.value;
      ready &&= !record.disabled && Boolean(record.value);
    }
    $("comparison-input-limit").hidden = !pasteVisible;
    $("comparison-input-reading").hidden = !pending;
    $("comparison-input-run").disabled = !ready;
    $("comparison-input-clear").disabled = pending;
  }

  function resetComparisonInput() {
    comparisonInput.pending = null;
    comparisonInput.pins.clear();
    if (comparison?.origin === "input") closeComparison(false);
    $("comparison-input-panel").reset();
    for (const side of comparisonInputSides) {
      const record = comparisonInputControl(side, "record");
      record.replaceChildren();
      delete record.dataset.signature;
      setComparisonInputError(side);
    }
    if (comparisonInput.open) syncComparisonInputControls();
  }

  function setComparerRecordedInput(side, selectedExchange, savedDirection, durationMs) {
    if (!comparisonInput.open || comparisonInput.pending || workspaceLocked() || !state.project ||
        !comparisonInputSides.includes(side) || !validProjectId(selectedExchange?.id) ||
        !sideNames.includes(savedDirection)) return false;
    const { id, method, url, status } = selectedExchange;
    comparisonInput.pins.set(side, { id, method, url, status, durationMs });
    comparisonInputControl(side, "source").value = "saved";
    comparisonInputControl(side, "direction").value = savedDirection;
    setComparisonInputError(side);
    syncComparisonInputControls();
    comparisonInputControl(side, "record").value = id;
    syncComparisonInputControls();
    comparisonInputFocus(side).focus({ preventScroll: true });
    return true;
  }

  function pastedComparisonSource(side) {
    const body = comparisonInputControl(side).value;
    const format = comparisonInputControl(side, "format").value;
    if (body.length > comparisonInputCharacterLimit) return { error: "compareInputLimit" };
    const request = comparisonPreviewFromBody("", body, format, false);
    if (request.comparisonNotice === "workbenchBodyLimit") return { error: "compareInputLimit" };
    if (request.comparisonNotice) return { error: format === "hex" ? "decoderInvalidHex" : "decoderInvalidText" };
    return { inputSide: side, inputFormat: format, request };
  }

  function savedComparisonSelection(side) {
    const id = comparisonInputControl(side, "record").value;
    const direction = comparisonInputControl(side, "direction").value;
    const record = comparerRecords(side).find(row => row.id === id);
    if (!record || !sideNames.includes(direction)) return { error: "compareInputUnavailable" };
    return { inputSide: side, savedDirection: direction, id, durationMs: record.durationMs };
  }

  function showComparisonInputErrors(sources) {
    for (const [index, side] of comparisonInputSides.entries()) setComparisonInputError(side, sources[index].error);
    const first = sources.findIndex(source => source.error);
    if (first < 0) return false;
    comparisonInputFocus(comparisonInputSides[first]).focus({ preventScroll: true });
    return true;
  }

  async function loadComparisonInputs(sources) {
    const pending = { generation: projectGeneration };
    comparisonInput.pending = pending;
    syncComparisonInputControls();
    const isCurrent = () => comparisonInput.open && comparisonInput.pending === pending
      && pending.generation === projectGeneration && !workspaceLocked();
    const loaded = new Map();
    try {
      for (const [index, source] of sources.entries()) {
        if (!source.savedDirection) continue;
        const { id, savedDirection, inputSide } = source;
        if (!loaded.has(id)) loaded.set(id, await send({ action: "message", id }, isCurrent));
        if (!isCurrent()) return false;
        const result = loaded.get(id);
        const message = usableMessage(result, id) ? result[savedDirection] : null;
        const record = comparerRecords(inputSide).find(row => row.id === id);
        if (!record || typeof message?.raw !== "string" || typeof message.hex !== "string") {
          sources[index] = { error: "compareInputUnavailable" };
          continue;
        }
        sources[index] = {
          ...source, method: result.method, url: result.url, status: result.status,
          recordedRequestBytes: result.request?.archive === "partial" ? null : result.request?.bodyBytes,
          durationMs: source.durationMs ?? record.durationMs, request: message,
        };
      }
      return true;
    } finally {
      if (comparisonInput.pending === pending) {
        comparisonInput.pending = null;
        if (comparisonInput.open) syncComparisonInputControls();
      }
    }
  }

  async function runComparisonInput(event) {
    event.preventDefault();
    if (!comparisonInput.open || comparison || $("comparison-input-run").disabled || workspaceLocked()) return;
    const generation = projectGeneration;
    const sources = comparisonInputSides.map(side => comparisonUsesSaved(side)
      ? savedComparisonSelection(side) : pastedComparisonSource(side));
    if (showComparisonInputErrors(sources)) return;
    if (sources.some(source => source.savedDirection)) {
      if (!await loadComparisonInputs(sources) || generation !== projectGeneration ||
          !comparisonInput.open || comparison || workspaceLocked()) return;
      for (const [index, source] of sources.entries()) {
        if (source.savedDirection && !comparerRecords(source.inputSide).some(row => row.id === source.id)) {
          sources[index] = { error: "compareInputUnavailable" };
        }
      }
    }
    if (showComparisonInputErrors(sources)) return;
    const mode = sources.every(source => source.savedDirection ? Boolean(source.request.raw)
      : source.inputFormat === "text" && source.request.wordText !== null) ? "words" : "bytes";
    const session = comparisonSession("input", mode);
    session.exchanges = sources;
    comparison = session;
    syncControls();
    renderComparison();
    $("compare-back").focus({ preventScroll: true });
  }

  function setupComparisonInput() {
    for (const side of comparisonInputSides) {
      const input = comparisonInputControl(side);
      // The trailing unit lets validation detect an oversized paste.
      input.maxLength = comparisonInputCharacterLimit + 1;
      input.addEventListener("input", () => setComparisonInputError(side));
      for (const field of ["format", "source", "record", "direction"]) {
        const control = comparisonInputControl(side, field);
        control.addEventListener("change", () => {
          if (field === "record" && control.value !== comparisonInput.pins.get(side)?.id) comparisonInput.pins.delete(side);
          setComparisonInputError(side);
          syncComparisonInputControls();
        });
      }
    }
    $("comparison-input-clear").addEventListener("click", () => {
      resetComparisonInput();
      focusComparisonInput();
    });
    $("comparison-input-panel").addEventListener("submit", event => void runComparisonInput(event));
  }

  function workbenchComparisonText(value, multiline = false) {
    return literal(value).replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/gu, character =>
      multiline && (character === "\n" || character === "\t") ? character
        : `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
  }

  function comparisonPreviewFromBody(head, body, format, incomplete) {
    let bytes = null;
    let comparisonNotice = "";
    try {
      const decoded = format === "hex" ? readHex(body) : utf8Encoder.encode(body);
      if (format === "text" && utf8Decoder.decode(decoded) !== body) throw new TypeError("Invalid UTF-8 text");
      if (decoded.length <= replayBodyLimit) bytes = decoded;
      else comparisonNotice = "workbenchBodyLimit";
    } catch {
      comparisonNotice = "compareDraftInvalidBody";
    }

    const displayedBody = bytes ? showBytes(bytes) : null;
    const hex = bytes ? comparisonHex(bytes) : "";
    const raw = displayedBody ? (displayedBody.format === "text" ? displayedBody.value : hex)
      : workbenchComparisonText(body, true);
    const display = text => [head, text].filter(Boolean).join("\n\n");
    const rawPreview = display(raw);
    const hexPreview = display(hex);
    const bounded = text => text.length > comparisonTextLimit
      ? text.slice(0, comparisonTextLimit).replace(/[\uD800-\uDBFF]$/u, "") : text;
    return {
      raw: bounded(rawPreview), hex: bounded(hexPreview),
      wordText: displayedBody?.format === "text" ? displayedBody.value : null,
      bodyBytes: bytes && !incomplete ? bytes.length : null,
      bodyPreviewBytes: bytes?.length ?? 0,
      bodyBase64: bytes ? btoa(byteString(bytes)) : null,
      previewTruncated: incomplete || !bytes || rawPreview.length > comparisonTextLimit || hexPreview.length > comparisonTextLimit,
      headersOmitted: false, comparisonNotice,
    };
  }

  function workbenchComparisonExchange(draft) {
    const parsed = parseEditableRequest(draft);
    const parts = editableMessageParts(draft);
    const method = workbenchComparisonText(parsed.method ?? "");
    const url = workbenchComparisonText(draft.origin + (parsed.path ?? ""));
    const head = workbenchComparisonText(parts.head ?? draft.requestText, true);
    const request = comparisonPreviewFromBody(head, parts.body ? hexText(parts.body) : "", "hex",
      draft.incomplete || draft.headersIncomplete || Boolean(parsed.error));
    const entry = draft.history[draft.historyIndex];
    const saved = entry?.response;
    const response = saved ? {
      ...comparisonPreviewFromBody(workbenchComparisonText(saved.head, true), saved.body.value, saved.body.format, saved.truncated),
      status: saved.status,
      durationMs: saved.durationMs,
      requestLabel: workbenchComparisonText(`${parseEditableRequest(entry.request).method ?? ""} ${entry.request.origin}${parseEditableRequest(entry.request).path ?? ""}`),
    } : null;
    return { id: draft.id, method, url, request, response };
  }

  function comparisonDiff(session, messages) {
    const key = `${session.side}:${session.mode}`;
    if (session.diffs.has(key)) return session.diffs.get(key);
    const engine = window.wiresiftComparison;
    const body = session.mode === "bytes";
    const inputs = body ? messages.map(comparisonBody) : messages.map(message => {
      return {
        data: comparisonWordData(message, session.origin === "input"),
        incomplete: message.previewTruncated === true || message.headersOmitted === true,
      };
    });
    const missing = inputs.some(input => input.data === null);
    const incomplete = inputs.some(input => input.incomplete);
    const values = !missing && engine ? inputs.map(input => body ? input.data : engine.wordTokens(input.data)) : null;
    const view = { body, inputs, missing, incomplete, diff: values && engine.diff(...values) };
    session.diffs.set(key, view);
    return view;
  }

  function comparisonHeaders(exchange) {
    const message = exchange.request;
    if (!exchange.savedDirection || message?.headersOmitted || !Array.isArray(message?.headers)) {
      return { data: null };
    }
    const lines = [];
    let remaining = comparisonTextLimit;
    let incomplete = message.headersTruncated === true || message.headers.length > headerLimit;
    for (const header of message.headers.slice(0, headerLimit)) {
      if (typeof header?.name !== "string" || typeof header?.value !== "string") {
        incomplete = true;
        continue;
      }
      const line = `${workbenchComparisonText(header.name)}: ${workbenchComparisonText(header.value)}\n`;
      if (line.length > remaining) {
        incomplete = true;
        break;
      }
      lines.push(line);
      remaining -= line.length;
    }
    const uncertainArchive = message.archive === "partial";
    return { data: lines.length || !(incomplete || uncertainArchive) ? lines : null, incomplete, uncertainArchive };
  }

  function comparisonHeaderDiff(session) {
    const key = "headers";
    if (session.diffs.has(key)) return session.diffs.get(key);
    const inputs = session.exchanges.map(comparisonHeaders);
    const missing = inputs.some(input => input.data === null);
    const incomplete = inputs.some(input => input.incomplete || input.uncertainArchive);
    const diff = missing ? null : window.wiresiftComparison?.diff(...inputs.map(input => input.data));
    const view = { body: false, inputs, missing, incomplete, diff };
    session.diffs.set(key, view);
    return view;
  }

  function comparisonWordData(message, useInputText) {
    if (useInputText && Object.hasOwn(message, "wordText")) return message.wordText;
    const raw = literal(message.raw);
    return raw && raw.length <= comparisonTextLimit ? raw : null;
  }

  function comparisonHex(values, offset = 0) {
    const parts = [];
    for (const byte of values) {
      if (offset > 0) parts.push(offset % 16 === 0 ? "\n" : " ");
      parts.push(hexByte(byte));
      offset++;
    }
    return parts.join("");
  }

  function renderComparisonMarks(pre, runs, body, changedKind) {
    const fragment = document.createDocumentFragment();
    let offset = 0;
    for (const { kind, values } of runs) {
      if (kind !== "equal" && kind !== changedKind) continue;
      let text = body ? comparisonHex(values, offset) : values.join("");
      if (body && offset > 0 && kind !== "equal") {
        fragment.append(text[0]);
        text = text.slice(1);
      }
      offset += values.length;
      if (kind === "equal") fragment.append(text);
      else {
        const change = node(kind === "added" ? "ins" : "del", text, "comparison-mark");
        change.dataset.diff = kind;
        fragment.append(change);
      }
    }
    if (offset > 0) pre.replaceChildren(fragment);
  }

  function renderComparisonBody(prefix, message, input) {
    const pre = $(`${prefix}-message`);
    const length = input.data?.length ?? 0;
    pre.classList.toggle("is-empty", length === 0);
    pre.textContent = length ? comparisonHex(input.data) : tr(input.data ? "compareEmptyBody" : "compareBodyUnavailable");
    $(`${prefix}-size`).textContent = bodySize(message.bodyBytes);
    const notice = $(`${prefix}-notice`);
    const archive = message.archive;
    notice.hidden = !archive && !message.comparisonNotice && (!input.data || !input.incomplete);
    notice.dataset.informational = String(archive === "available" && !input.incomplete);
    notice.textContent = message.comparisonNotice ? tr(message.comparisonNotice)
      : archive ? tr(archive === "partial" ? "harContentIncomplete" : "harContentRepresentation")
      : notice.hidden ? "" : input.total === null ? tr("compareBodyLengthUnknown")
        : tr("previewBody", { shown: humanNumber(length), total: humanNumber(input.total) });
  }

  function renderComparisonHeaders(prefix, { data, incomplete, uncertainArchive }) {
    const pre = $(`${prefix}-message`);
    pre.classList.toggle("is-empty", !data?.length);
    pre.textContent = data?.length ? data.join("") : tr(data ? "noHeaders" : "compareHeaderNoData");
    $(`${prefix}-size`).textContent = "";
    const notice = $(`${prefix}-notice`);
    notice.hidden = !incomplete && !uncertainArchive;
    notice.dataset.informational = "false";
    notice.textContent = incomplete ? tr("compareHeaderPartial")
      : uncertainArchive ? tr("compareHeaderArchiveUnknown") : "";
  }

  function comparisonHeaderLabel(view) {
    if (view.missing) return tr("compareHeaderMissing");
    if (!view.diff) return tr("compareDiffUnavailable");
    const { removed, added, coarse } = view.diff;
    if (!removed && !added) return tr(view.incomplete ? "compareHeaderAvailableMatch" : "compareHeaderMatch");
    const parts = [tr("compareHeaderChanges", { removed: humanNumber(removed), added: humanNumber(added) })];
    if (view.incomplete) parts.push(tr("comparePartialDiff"));
    if (coarse) parts.push(tr("compareCoarseDiff"));
    return parts.join(" · ");
  }

  function comparisonDiffLabel(view, fromInput) {
    if (view.missing) return tr(view.body ? "compareBytesUnavailable" : "compareWordsUnavailable");
    if (!view.diff) return tr("compareDiffUnavailable");
    const { removed, added, coarse } = view.diff;
    if (!removed && !added) {
      if (fromInput && !view.incomplete) return tr(view.body ? "compareInputBytesMatch" : "compareInputTextMatch");
      return tr(view.body ? (view.incomplete ? "compareIncompleteBodies" : "compareSameBodies")
        : view.incomplete ? "compareIncomplete" : "compareSamePreview");
    }
    const countKey = view.body ? (coarse ? "compareByteGroups" : "compareByteChanges")
      : coarse ? "compareWordGroups" : "compareWordChanges";
    const parts = [tr(countKey, { removed: humanNumber(removed), added: humanNumber(added) })];
    if (view.incomplete) parts.push(tr("comparePartialDiff"));
    if (coarse) parts.push(tr("compareCoarseDiff"));
    return parts.join(" · ");
  }

  function comparisonMetricSide(exchange) {
    const message = exchange.request;
    const { data, total, incomplete } = comparisonBody(message);
    const archivePartial = message.archive === "partial";
    const bodySize = archivePartial ? null : total;
    const requestSize = exchange.savedDirection === "request" ? bodySize : exchange.recordedRequestBytes;
    const coverage = archivePartial ? "compareMetricPartial"
      : data === null ? null
      : incomplete || message.previewTruncated || message.headersOmitted ? "compareMetricPartial"
      : message.archive === "available" ? "compareMetricArchive" : "compareMetricComplete";
    return {
      bodySize,
      available: data?.length ?? null,
      requestSize: Number.isSafeInteger(requestSize) && requestSize >= 0 ? requestSize : null,
      status: Number.isInteger(exchange.status) && exchange.status >= 100 && exchange.status <= 599 ? exchange.status : null,
      duration: Number.isFinite(exchange.durationMs) && exchange.durationMs >= 0 ? exchange.durationMs : null,
      coverage,
    };
  }

  function formatComparisonMetric(value, kind, difference = false) {
    if (kind === "coverage") return tr(value);
    const number = new Intl.NumberFormat(state.locale, {
      maximumFractionDigits: kind === "duration" ? 1 : 0,
      signDisplay: difference ? "exceptZero" : "auto",
    }).format(value);
    if (kind === "status") return number;
    if (kind === "duration") return tr("compareMetricMilliseconds", { value: number });
    return tr("bodySize", { bytes: number });
  }

  function comparisonMetricRow(label, left, right, kind) {
    const row = node("tr");
    const heading = node("th", tr(label));
    heading.scope = "row";
    row.append(heading);
    for (const value of [left, right]) {
      const cell = node("td", value === null ? tr("compareMetricUnavailable") : formatComparisonMetric(value, kind));
      if (value === null) cell.dataset.unavailable = "true";
      row.append(cell);
    }
    const both = left !== null && right !== null;
    const delta = !both || kind === "coverage" ? "—"
      : kind === "status" ? tr(left === right ? "compareMetricStatusSame" : "compareMetricStatusChanged")
      : formatComparisonMetric(right - left, kind, true);
    row.append(node("td", delta));
    return row;
  }

  function renderComparisonResultView(session) {
    const views = $("comparison-result-views");
    const panel = $("comparison-metrics");
    const available = session?.origin === "input" && session.exchanges.length === 2;
    const headersAvailable = available && session.exchanges.some(exchange => exchange.savedDirection);
    const metrics = available && session.resultView === "metrics";
    const activeView = metrics ? "metrics" : headersAvailable && session.resultView === "headers" ? "headers" : "differences";
    views.hidden = !available;
    panel.hidden = !metrics;
    $("comparison-panel").dataset.resultView = activeView;
    $("comparison-format").hidden = activeView === "headers";
    for (const button of views.querySelectorAll("[data-comparison-result-view]")) {
      const choice = button.dataset.comparisonResultView;
      button.disabled = choice === "headers" && !headersAvailable;
      button.setAttribute("aria-pressed", String(choice === activeView));
    }

    const rows = $("comparison-metrics-rows");
    if (!available) {
      for (const side of ["left", "right"]) $(`comparison-metrics-${side}`).textContent = "";
      rows.replaceChildren();
      panel.scrollTop = panel.scrollLeft = 0;
      return;
    }
    if (!metrics) return;
    $("comparison-metrics-left").textContent = $("baseline-title").textContent;
    $("comparison-metrics-right").textContent = $("selected-title").textContent;
    const [left, right] = session.exchanges.map(comparisonMetricSide);
    if (session.exchanges.every(exchange => !exchange.savedDirection)) {
      rows.replaceChildren(comparisonMetricRow("compareMetricInputSize", left.available, right.available, "bytes"));
      return;
    }
    rows.replaceChildren(
      comparisonMetricRow("compareMetricStatus", left.status, right.status, "status"),
      comparisonMetricRow("compareMetricDuration", left.duration, right.duration, "duration"),
      comparisonMetricRow("compareMetricBodySize", left.bodySize, right.bodySize, "bytes"),
      comparisonMetricRow("compareMetricAvailableSize", left.available, right.available, "bytes"),
      comparisonMetricRow("compareMetricRequestSize", left.requestSize, right.requestSize, "bytes"),
      comparisonMetricRow("compareMetricCoverage", left.coverage, right.coverage, "coverage"),
    );
  }

  function renderComparison() {
    if (!comparison) return;
    const { exchanges, side, mode, error, origin } = comparison;
    const fromInput = origin === "input";
    const hasSavedInput = fromInput && exchanges.some(exchange => exchange.savedDirection);
    const headersOnly = hasSavedInput && comparison.resultView === "headers";
    const draftComparison = origin === "workbench" || origin === "variants";
    const ready = exchanges.length === 2;
    $("comparison-controls").hidden = $("comparison-pair").hidden = !ready;
    const status = $("comparison-status");
    let label = tr(error || "compareReading");
    let view = null;
    let hasMarks = false;
    if (ready) {
      const messages = exchanges.map(exchange => exchange[side]);
      const comparable = messages.every(Boolean);
      $("comparison-direction").hidden = Boolean(fromInput);
      if (headersOnly) view = comparisonHeaderDiff(comparison);
      else if (comparable && (mode === "words" || mode === "bytes")) view = comparisonDiff(comparison, messages);
      hasMarks = Boolean(view?.diff?.added || view?.diff?.removed);
      for (const [index, prefix] of ["baseline", "selected"].entries()) {
        const exchange = exchanges[index];
        const message = messages[index];
        const savedInput = fromInput && exchange.savedDirection;
        const title = exchange.draftLabel ? workbenchDraftLabel(exchange.draftLabel)
          : savedInput ? tr(savedInput === "response" ? "compareInputSavedResponse" : "compareInputSavedRequest", { id: exchange.id })
          : fromInput ? tr(prefix === "baseline" ? "compareInputLeft" : "compareInputRight")
          : tr(draftComparison ? "workbenchCompareRecorded" : prefix === "baseline" ? "compareBaselineId" : "compareSelectedId",
            { id: exchange.id });
        $(`${prefix}-title`).textContent = title;
        const target = $(`${prefix}-target`);
        target.hidden = fromInput && !savedInput;
        target.textContent = target.title = target.hidden ? "" : `${literal(exchange.method)} ${literal(exchange.url)}`;
        const provenance = $(`${prefix}-provenance`);
        provenance.hidden = !draftComparison;
        const source = side === "response" ? (message?.requestLabel ? tr("workbenchCompareOutcomeSource", { request: message.requestLabel })
          : message ? tr("workbenchCompareRecordedSource") : "") : exchange.draftLabel ? tr("workbenchCompareDraftSource") : "";
        provenance.textContent = provenance.title = source;
        provenance.hidden ||= !source;
        const timing = $(`${prefix}-time`);
        timing.hidden = !message || !(draftComparison && side === "response" || savedInput === "response");
        if (!timing.hidden) {
          const duration = message.durationMs ?? exchange.durationMs;
          const status = message.status ?? exchange.status;
          const details = [];
          if (Number.isInteger(status)) details.push(tr("workbenchCompareStatus", { status }));
          details.push(Number.isFinite(duration) && duration >= 0 ? tr("compareDurationMs", { ms: humanNumber(duration, 1) })
            : tr("workbenchCompareTimingUnavailable"));
          timing.textContent = details.join(" · ");
        } else timing.textContent = "";
        if (headersOnly) renderComparisonHeaders(prefix, view.inputs[index]);
        else if (mode === "bytes" && message) renderComparisonBody(prefix, message, view?.inputs[index] ?? comparisonBody(message));
        else renderPreview(prefix, message, mode === "hex" ? "hex" : "raw",
          "workbenchCompareOutcomeUnavailable", message?.archive);
        const pre = $(`${prefix}-message`);
        if (hasMarks) {
          renderComparisonMarks(pre, view.diff.runs, view.body, index === 0 ? "removed" : "added");
          pre.setAttribute("aria-describedby", `comparison-legend ${prefix}-notice`);
        } else if (headersOnly && !$(`${prefix}-notice`).hidden) pre.setAttribute("aria-describedby", `${prefix}-notice`);
        else pre.removeAttribute("aria-describedby");
      }
      if (headersOnly) label = comparisonHeaderLabel(view);
      else if (!comparable) label = tr("workbenchCompareOutcomeUnavailable");
      else if (view) label = comparisonDiffLabel(view, fromInput);
      else {
        const [left, right] = messages;
        const incomplete = messages.some(message => message.previewTruncated === true || message.headersOmitted === true);
        label = tr(left[mode] !== right[mode] ? "compareDifferentPreview" : incomplete ? "compareIncomplete" : "compareSamePreview");
      }
      for (const button of $("comparison-controls").querySelectorAll("button")) {
        const selected = button.dataset.comparisonMode ?? button.dataset.comparisonSide;
        button.setAttribute("aria-pressed", String(selected === mode || selected === side));
        button.hidden = fromInput && !hasSavedInput && (selected === "raw" || selected === "hex");
        button.disabled = fromInput && selected === "words"
          && messages.some(message => !message || comparisonWordData(message, true) === null);
        if (selected === "bytes") {
          const labelKey = fromInput && !hasSavedInput ? "compareInputBytes" : "compareBodyBytes";
          if (button.dataset.i18n !== labelKey) {
            button.dataset.i18n = labelKey;
            button.textContent = tr(labelKey);
          }
        }
      }
    }
    $("comparison-legend").hidden = !hasMarks;
    $("comparison-sync").checked = comparison.linkScroll;
    for (const key of ["removed", "added", "coarse"]) {
      if (view?.diff) status.dataset[key] = String(view.diff[key]);
      else delete status.dataset[key];
    }
    if (status.textContent !== label) status.textContent = label;
    renderComparisonResultView(comparison);
  }

  function mirrorComparisonScroll(source) {
    if (!comparison?.linkScroll) return;
    const expected = comparison.mirroredScroll.get(source);
    comparison.mirroredScroll.delete(source);
    if (expected && expected.top === source.scrollTop && expected.left === source.scrollLeft) return;
    const target = $(source.id === "baseline-message" ? "selected-message" : "baseline-message");
    const top = Math.max(0, Math.min(source.scrollTop, target.scrollHeight - target.clientHeight));
    const left = Math.max(0, Math.min(source.scrollLeft, target.scrollWidth - target.clientWidth));
    if (target.scrollTop === top && target.scrollLeft === left) return;
    target.scrollTop = top;
    target.scrollLeft = left;
    comparison.mirroredScroll.set(target, { top: target.scrollTop, left: target.scrollLeft });
  }

  function closeComparison(takeFocus = true) {
    if (!comparison) return;
    const { origin } = comparison;
    comparison = null;
    renderComparisonResultView(null);
    const status = $("comparison-status");
    status.textContent = "";
    for (const key of ["removed", "added", "coarse"]) delete status.dataset[key];
    $("comparison-legend").hidden = true;
    for (const prefix of ["baseline", "selected"]) {
      $(`${prefix}-title`).textContent = "";
      const target = $(`${prefix}-target`);
      target.textContent = target.title = "";
      for (const name of ["time", "provenance"]) {
        const info = $(`${prefix}-${name}`);
        info.hidden = true;
        info.textContent = info.title = "";
      }
      renderPreview(prefix, null, "raw");
      const pre = $(`${prefix}-message`);
      pre.removeAttribute("aria-describedby");
      pre.scrollTop = pre.scrollLeft = 0;
    }
    syncControls();
    if (origin === "input") {
      if (takeFocus && comparisonInput.open) {
        const run = $("comparison-input-run");
        const control = run.disabled ? comparisonInputFocus("left") : run;
        (control.disabled ? $("workspace-title") : control).focus({ preventScroll: true });
      }
      return;
    }
    if (origin === "variants" && variants.open) {
      if (takeFocus) focusVariants({ preventScroll: true });
      return;
    }
    if (origin === "workbench" && workbench.open) {
      if (takeFocus) $("workbench-compare-target").focus({ preventScroll: true });
      return;
    }
    $("history-scroll").scrollTop = proxy.scrollTop;
    if (takeFocus) (rowButtons.get(proxy.selected) ?? $("search")).focus({ preventScroll: true });
  }

  async function openComparison() {
    if ($("compare-open").disabled || comparison) return;
    const session = comparisonSession();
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

  function comparisonSession(origin = "history", mode = "raw") {
    return { origin, mode, exchanges: [], side: "request",
      error: "", diffs: new Map(), linkScroll: false, mirroredScroll: new Map() };
  }

  function workbenchComparisonTargets(draft) {
    if (!draft) return [];
    const source = draft.sourceId ?? draft.id;
    const targets = [];
    if (validProjectId(source)) targets.push({ key: `saved:${source}`, id: source, label: tr("workbenchCompareOriginal", { id: source }) });
    if (comparisonBaseline !== source && validProjectId(comparisonBaseline)) {
      targets.push({ key: `saved:${comparisonBaseline}`, id: comparisonBaseline, label: tr("compareBaselineId", { id: comparisonBaseline }) });
    }
    for (const candidate of workbench.drafts.values()) {
      if (candidate === draft) continue;
      targets.push({ key: `draft:${candidate.id}`, candidate, label: workbenchDraftLabel(candidate) });
    }
    return targets;
  }

  function syncWorkbenchComparisonControls(draft) {
    $("workbench-compare-actions").hidden = !draft;
    const targets = workbenchComparisonTargets(draft);
    const picker = $("workbench-compare-target");
    const signature = JSON.stringify(targets.map(({ key, label }) => [key, label]));
    if (picker.dataset.signature !== signature) {
      const previous = picker.value;
      picker.dataset.signature = signature;
      picker.replaceChildren(...targets.map(({ key, label }) => {
        const option = node("option", label);
        option.value = key;
        return option;
      }));
      if (targets.some(({ key }) => key === previous)) picker.value = previous;
    }
    const locked = !draft || !targets.length || Boolean(workbench.pending) || workspaceLocked();
    picker.disabled = locked;
    $("workbench-compare-open").disabled = locked || !picker.value;
  }

  function comparisonDraft(draft) {
    return { ...workbenchComparisonExchange(draft), draftLabel: { id: draft.id, name: draft.name } };
  }

  async function openWorkbenchComparison() {
    if ($("workbench-compare-open").disabled || !workbench.open || comparison) return;
    const draft = workbench.drafts.get(workbench.active);
    const selected = $("workbench-compare-target").value;
    const peer = workbenchComparisonTargets(draft).find(({ key }) => key === selected);
    if (!draft || !peer) return;
    const session = comparisonSession("workbench", "words");
    await openDraftComparison(session, draft, peer);
  }

  async function openVariantComparison(draft) {
    if (!variants.open || comparison || workspaceLocked() || !isWorkbenchVariantId(draft.id)
      || workbench.drafts.get(draft.id) !== draft || !validProjectId(draft.sourceId)) return;
    const session = comparisonSession("variants", "words");
    await openDraftComparison(session, draft, { id: draft.sourceId });
  }

  async function openDraftComparison(session, draft, peer) {
    const currentDraft = comparisonDraft(draft);
    comparison = session;
    if (peer.candidate) session.exchanges.push(comparisonDraft(peer.candidate), currentDraft);
    syncControls();
    renderComparison();
    $("compare-back").focus({ preventScroll: true });

    if (!peer.id) return;
    const active = () => comparison === session && !workspaceLocked();
    const result = await send({ action: "message", id: peer.id }, active);
    if (comparison !== session) return;
    if (usableMessage(result, peer.id)) {
      const history = proxy.rows.find(row => row.id === peer.id);
      session.exchanges.push({ ...result, durationMs: history?.durationMs }, currentDraft);
    } else session.error = reportedError(result);
    renderComparison();
  }

  function readHex(value) {
    const text = hexWithoutSpacing(value);
    if (!isWholeHex(text)) throw new TypeError("Invalid hex");
    const bytes = new Uint8Array(text.length / 2);
    for (let index = 0; index < bytes.length; index++) bytes[index] = Number.parseInt(text.slice(index * 2, index * 2 + 2), 16);
    return bytes;
  }

  const hexWithoutSpacing = value => value.replace(/[\t\n\f\r ]/g, "");
  const isWholeHex = text => text.length % 2 === 0 && !/[^0-9a-f]/i.test(text);
  const hexByte = byte => byte.toString(16).padStart(2, "0");
  const hexText = bytes => Array.from(bytes, hexByte).join("");
  const byteString = bytes => Array.from(bytes, byte => String.fromCharCode(byte)).join("");
  const readBase64 = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));

  function writeBase64url(bytes) {
    return btoa(byteString(bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function readBase64url(bytes) {
    const value = byteString(bytes);
    const match = /^([A-Za-z0-9_-]*)(={0,2})$/.exec(value);
    if (!match || match[0] !== value) throw new TypeError("Invalid Base64url");
    const [, data, padding] = match;
    const requiredPadding = (4 - data.length % 4) % 4;
    if (requiredPadding === 3 || (padding && padding.length !== requiredPadding)) throw new TypeError("Invalid Base64url padding");
    const decoded = readBase64(data.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(requiredPadding));
    // atob accepts nonzero pad bits. Require the data to round-trip to its canonical spelling.
    if (writeBase64url(decoded) !== data) throw new TypeError("Noncanonical Base64url");
    return decoded;
  }

  function readPercent(bytes) {
    const decoded = new Uint8Array(bytes.length);
    let written = 0;
    for (let index = 0; index < bytes.length; index++) {
      if (bytes[index] === 0x25) {
        const pair = String.fromCharCode(bytes[index + 1], bytes[index + 2]);
        if (!/^[0-9a-f]{2}$/i.test(pair)) throw new TypeError("Invalid percent escape");
        decoded[written++] = Number.parseInt(pair, 16);
        index += 2;
      } else {
        decoded[written++] = bytes[index];
      }
    }
    return decoded.subarray(0, written);
  }

  const decoderFormats = window.wiresiftDecoder;
  const decoderCodecs = {
    percent: {
      encode: bytes => Array.from(bytes, byte => {
        const character = String.fromCharCode(byte);
        return /[0-9A-Za-z._~-]/.test(character) ? character : `%${hexByte(byte).toUpperCase()}`;
      }).join(""),
      decode: readPercent,
      invalid: "decoderInvalidPercent",
    },
    base64: { encode: bytes => btoa(byteString(bytes)), decode: bytes => readBase64(byteString(bytes)), invalid: "decoderInvalidBase64" },
    base64url: { encode: writeBase64url, decode: readBase64url, invalid: "decoderInvalidBase64Url" },
    hex: { encode: hexText, decode: bytes => readHex(byteString(bytes)), invalid: "decoderInvalidHex" },
    html: { ...decoderFormats.html, invalid: "decoderInvalidHtml" },
    binary: { ...decoderFormats.binary, invalid: "decoderInvalidBinary" },
    octal: { ...decoderFormats.octal, invalid: "decoderInvalidOctal" },
  };

  function showBytes(bytes) {
    try {
      const value = utf8Decoder.decode(bytes);
      // Textareas normalize CR line endings. Display binary and unsafe control characters as exact hex.
      if (!/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(value)) {
        return { value, format: "text" };
      }
    } catch {
      // The bytes are not valid UTF-8.
    }
    return { value: hexText(bytes), format: "hex" };
  }

  function decoderInputSpan(value, format, range) {
    if (range === null) return { value };
    const { start, end } = range;
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end <= start || end > value.length) {
      return { error: "decoderSelectInput" };
    }
    const selected = value.slice(start, end);
    if (format === "hex") {
      const digits = hexWithoutSpacing(selected);
      if (!digits) return { error: "decoderSelectInput" };
      if (!isWholeHex(hexWithoutSpacing(value.slice(0, start))) || !isWholeHex(digits)) {
        return { error: "decoderHexSelection" };
      }
    } else if (/[\uD800-\uDFFF]/u.test(selected)) {
      // The Unicode flag treats intact surrogate pairs as single code points.
      return { error: "decoderInvalidText" };
    }
    return { value: selected };
  }

  function renderDecoder() {
    const source = $("decoder-source");
    const data = decoder.source;
    source.hidden = !data;
    source.textContent = !data ? "" : tr(data.key, {
      side: tr(data.side), id: data.id, shown: humanNumber(data.shown), total: humanNumber(data.total),
    });
    if (data?.archivePartial) source.append(" ", tr("harContentIncomplete"));
    const result = decoder.result;
    const output = $("decoder-output");
    if (output.value !== (result?.value ?? "")) output.value = result?.value ?? "";
    $("decoder-output-format").textContent = !result ? "" : tr(result.format === "text" ? "decoderText" : "decoderHexBytes");
    $("decoder-reuse").disabled = !result;
    const unavailable = decoder.codec === "gzip" && !decoderFormats.supportsGzip;
    $("decoder-run").disabled = Boolean(decoder.pending) || unavailable;
    $("decoder-input").setAttribute("aria-invalid", String(Boolean(decoder.error)));
    $("decoder-status").dataset.error = String(Boolean(decoder.error));
    $("decoder-status").textContent = decoder.error ? tr(decoder.error, { count: humanNumber(decoderLimit) })
      : decoder.pending ? tr("decoderWorking") : unavailable ? tr("decoderGzipUnavailable") : result ? tr("decoderReady") : "";
    renderDecoderHistory();
  }

  function renderDecoderHistory() {
    const toggle = $("decoder-history-toggle");
    const count = decoder.steps.length;
    toggle.setAttribute("aria-expanded", String(decoder.historyOpen));
    toggle.textContent = count ? tr("decoderHistoryCount", { count: humanNumber(count) }) : tr("decoderHistory");
    $("decoder-history").hidden = !decoder.historyOpen;
    $("decoder-history-empty").hidden = count > 0;
    $("decoder-history-clear").disabled = count === 0;
    const list = $("decoder-step-list");
    if (!decoder.historyOpen) {
      list.replaceChildren();
      return;
    }
    const restoreFocus = list.contains(document.activeElement) ? document.activeElement.dataset.decoderStep : null;
    const items = document.createDocumentFragment();
    const labels = new Map(Array.from($("decoder-codec").options, option => [option.value, option.textContent]));
    let restored;
    for (const step of decoder.steps) {
      const item = node("li");
      const label = tr("decoderStepLabel", {
        step: humanNumber(step.id), operation: tr(step.direction === "encode" ? "decoderEncode" : "decoderDecode"),
        codec: labels.get(step.codec),
      });
      const button = node("button", label);
      button.type = "button";
      button.dataset.decoderStep = String(step.id);
      if (step.result.range) button.append(" ", node("span", tr("decoderSelectionOnly"), "decoder-step-selection"));
      if (step.id === decoder.activeStep) button.setAttribute("aria-current", "step");
      button.tabIndex = step.id === (decoder.activeStep ?? decoder.steps[0]?.id) ? 0 : -1;
      if (restoreFocus === button.dataset.decoderStep) restored = button;
      item.append(button);
      items.append(item);
    }
    list.replaceChildren(items);
    if (restored) restored.focus({ preventScroll: true });
  }

  function setDecoderInput(value, format) {
    $("decoder-input").value = value;
    $("decoder-format").value = format;
    $("decoder-selection-only").checked = false;
    invalidateDecoderResult();
  }

  function invalidateDecoderResult() {
    cancelDecoderOperation();
    decoder.result = null;
    decoder.activeStep = null;
    decoder.error = "";
    renderDecoder();
  }

  function decoderFailed(error) {
    decoder.result = null;
    decoder.activeStep = null;
    decoder.error = error;
    renderDecoder();
  }

  function runDecoder(event) {
    event.preventDefault();
    if ($("decoder-run").disabled) return;
    const input = $("decoder-input");
    const format = $("decoder-format").value;
    const direction = $("decoder-direction").value;
    const range = $("decoder-selection-only").checked ? { start: input.selectionStart, end: input.selectionEnd } : null;
    if (input.value.length > decoderLimit) {
      decoderFailed("decoderTooLong");
      return;
    }
    const step = { value: input.value, format, direction, codec: decoder.codec, source: decoder.source };
    const { value, error } = decoderInputSpan(step.value, format, range);
    if (error) {
      decoderFailed(error);
      return;
    }

    let bytes;
    const isHex = format === "hex";
    try {
      bytes = isHex ? readHex(value) : utf8Encoder.encode(value);
      if (!isHex && utf8Decoder.decode(bytes) !== value) throw new TypeError("Invalid UTF-8 text");
    } catch {
      decoderFailed(isHex ? "decoderInvalidHex" : "decoderInvalidText");
      return;
    }

    if (step.codec === "gzip") {
      void runDecoderGzip(step, bytes, range);
      return;
    }
    const codec = decoderCodecs[step.codec];
    let result;
    try {
      if (direction === "encode") {
        const encoded = codec.encode(bytes);
        result = step.codec === "html" ? showBytes(utf8Encoder.encode(encoded)) : { value: encoded, format: "text" };
      } else result = showBytes(codec.decode(bytes));
    } catch {
      decoderFailed(codec.invalid);
      return;
    }
    saveDecoderResult(step, result, range);
  }

  function saveDecoderResult(step, result, range) {
    if (result.value.length > decoderLimit) {
      decoderFailed("decoderTooLong");
      return;
    }
    decoder.result = { ...result, range };
    decoder.error = "";
    const id = decoder.nextStep++;
    decoder.steps.unshift({ ...step, id, result: decoder.result });
    decoder.steps.length = Math.min(decoder.steps.length, decoderStepLimit);
    decoder.activeStep = id;
    renderDecoder();
  }

  function cancelDecoderOperation() {
    const pending = decoder.pending;
    decoder.pending = null;
    pending?.controller.abort();
  }

  async function runDecoderGzip(step, bytes, range) {
    const apply = $("decoder-run");
    const restoreFocus = document.activeElement === apply;
    const operation = { controller: new AbortController(), range };
    decoder.pending = operation;
    decoder.result = null;
    decoder.activeStep = null;
    decoder.error = "";
    renderDecoder();
    const compress = step.direction === "encode";
    const { signal } = operation.controller;
    let output;
    let failure;
    try {
      output = compress ? await decoderFormats.gzip.encode(bytes, decoderLimit / 2, signal)
        : await decoderFormats.gzip.decode(bytes, decoderLimit, signal);
    } catch (error) {
      failure = error instanceof RangeError ? "decoderTooLong" : "decoderInvalidGzip";
    }
    if (decoder.pending !== operation) return;
    decoder.pending = null;
    if (failure) decoderFailed(failure);
    else {
      const result = compress ? { value: hexText(output), format: "hex" } : showBytes(output);
      saveDecoderResult(step, result, range);
    }
    if (restoreFocus && document.activeElement === document.body && decoder.open) apply.focus();
  }

  function setDecoderCodec(codec) {
    decoder.codec = codec;
    $("decoder-codec").value = codec;
  }

  function restoreDecoderStep(id) {
    const step = decoder.steps.find(entry => entry.id === id);
    if (!step) return;
    cancelDecoderOperation();
    const input = $("decoder-input");
    input.value = step.value;
    $("decoder-format").value = step.format;
    $("decoder-direction").value = step.direction;
    setDecoderCodec(step.codec);
    const range = step.result.range;
    $("decoder-selection-only").checked = Boolean(range);
    if (range) input.setSelectionRange(range.start, range.end);
    Object.assign(decoder, { source: step.source, result: step.result, error: "", activeStep: id });
    renderDecoder();
  }

  function clearDecoderHistory() {
    cancelDecoderOperation();
    Object.assign(decoder, { steps: [], activeStep: null, nextStep: 1 });
  }

  function openDecoder(originControl = null) {
    if (state.projectAction !== null || pendingAnnotation !== null) return;
    if (!decoder.open) {
      closeStandaloneTools();
      closeProjectSearch(false);
      closeActivity(false);
      closeWorkbench(false);
      closeOrganizer(false);
      closeComparison(false);
      closeSettings(false);
      current().scrollTop = $("history-scroll").scrollTop;
      decoder.open = true;
      decoder.originControl = originControl;
      syncControls();
    }
    $("decoder-input").focus();
  }

  function closeDecoder(takeFocus = true) {
    if (!decoder.open) return;
    if (decoder.pending) {
      cancelDecoderOperation();
      renderDecoder();
    }
    decoder.open = false;
    const control = decoder.originControl;
    decoder.originControl = null;
    syncControls();
    $("history-scroll").scrollTop = current().scrollTop;
    if (!takeFocus) return;
    if (control && !control.disabled) control.focus({ preventScroll: true });
    else focusWorkspace({ preventScroll: true });
  }

  function decodeMessageBody(side, control) {
    const exchange = current().message;
    if (!exchange || state.projectAction !== null || pendingAnnotation !== null) return;
    const message = exchange[side];
    const { bodyBytes: total, bodyPreviewBytes: shown, bodyBase64 } = message;
    const knownTotal = Number.isSafeInteger(total) && total >= 0;
    let key = "decoderBodyUnavailable";
    let input = { value: "", format: "text" };
    if (Number.isSafeInteger(shown) && shown >= 0 && (!knownTotal || shown <= total)
        && typeof bodyBase64 === "string" && bodyBase64.length <= decoderLimit
        && bodyBase64.length === Math.ceil(shown / 3) * 4) {
      try {
        const bytes = readBase64(bodyBase64);
        if (bytes.length === shown) {
          if (shown) input = showBytes(bytes);
          if (knownTotal && shown < total) key = message.archive ? "harDecoderBodyPartial" : "decoderBodyPartial";
          else if (shown) key = message.archive ? "harDecoderBody" : knownTotal ? "decoderBodyFull" : "decoderBodyRecorded";
          else if (knownTotal && total === 0 && message.archive !== "partial") key = "decoderBodyEmpty";
        }
      } catch {
        // The bridge supplied no usable recorded bytes.
      }
    }
    decoder.source = { key, side, id: exchange.id, shown, total,
      archivePartial: message.archive === "partial" && key !== "harDecoderBodyPartial" };
    setDecoderInput(input.value, input.format);
    openDecoder(control);
  }

  function recordedBodyBytes(message) {
    const { bodyBase64, bodyPreviewBytes } = message;
    if (!Number.isSafeInteger(bodyPreviewBytes) || bodyPreviewBytes < 0 || bodyPreviewBytes > replayBodyLimit
        || typeof bodyBase64 !== "string" || bodyBase64.length !== Math.ceil(bodyPreviewBytes / 3) * 4) return null;
    try {
      const bytes = readBase64(bodyBase64);
      return bytes.length === bodyPreviewBytes ? bytes : null;
    } catch {
      return null;
    }
  }

  function replayPath(path) {
    return path.length <= 2048 && path.startsWith("/") && !path.startsWith("//")
      && !/[#\\]|[^\x21-\x7e]/.test(path);
  }

  function replayOrigin(origin) {
    if (typeof origin !== "string" || origin.length > 1024) return false;
    const match = /^(https?):\/\/(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([0-9]{1,5}))?\/?$/i.exec(origin);
    if (!match || (match[3] && (Number(match[3]) < 1 || Number(match[3]) > 65535))) return false;
    const authority = match[2].toLowerCase();
    if (!authority.startsWith("[")) {
      const name = authority.replace(/\.$/, "");
      const labels = name.split(".");
      const ipv4 = labels.length === 4 && labels.every(label => /^\d+$/.test(label));
      if (ipv4) {
        if (labels.some(label => (label.length > 1 && label.startsWith("0")) || Number(label) > 255)) return false;
      } else if (name.length > 253 || !labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
          || !/[a-z]/.test(labels.at(-1)) || labels.every(label => /^(?:\d+|0x[0-9a-f]+)$/.test(label))) return false;
    }
    try {
      const parsed = new URL(origin);
      return ["http:", "https:"].includes(parsed.protocol) && !parsed.username && !parsed.password
        && !parsed.search && !parsed.hash && parsed.pathname === "/" && !parsed.hostname.includes("::ffff:");
    } catch {
      return false;
    }
  }

  function replayHeaderPairs(text, bodyLength) {
    if (typeof text !== "string" || text.length > 32768) return { error: "workbenchHeaderLimit" };
    const lines = text.replaceAll("\r\n", "\n").split("\n");
    if (lines.at(-1) === "") lines.pop();
    if (lines.length > 64) return { error: "workbenchHeaderLimit" };
    const headers = [];
    const unique = new Set();
    let bytes = 0;
    for (const line of lines) {
      if (!line) return { error: "workbenchInvalidHeaders" };
      const colon = line.indexOf(":");
      const name = line.slice(0, colon);
      const field = line.slice(colon + 1);
      const value = field.startsWith(" ") ? field.slice(1) : field;
      if (colon < 1 || name.length > 256 || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)
          || value.length > 8192 || /[^\t\x20-\x7e\x80-\xff]/.test(value)) return { error: "workbenchInvalidHeaders" };
      const lower = name.toLowerCase();
      if (lower === "transfer-encoding" || (["host", "content-length"].includes(lower) && unique.has(lower))) {
        return { error: "workbenchInvalidHeaders" };
      }
      if (lower === "content-length" && (!/^\d+$/.test(value) || Number(value) !== bodyLength)) {
        return { error: "workbenchContentLength" };
      }
      bytes += name.length + value.length + 4;
      if (bytes > 16 * 1024) return { error: "workbenchHeaderLimit" };
      unique.add(lower);
      headers.push([name, value]);
    }
    return { headers, error: "" };
  }

  function latin1Bytes(value) {
    const bytes = new Uint8Array(value.length);
    for (let index = 0; index < value.length; index++) {
      const code = value.charCodeAt(index);
      if (code > 255) throw new TypeError("Header is not Latin-1");
      bytes[index] = code;
    }
    return bytes;
  }

  function concatBytes(...parts) {
    const joined = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
    let offset = 0;
    for (const part of parts) {
      joined.set(part, offset);
      offset += part.length;
    }
    return joined;
  }

  function editableMessageParts(draft) {
    if (draft.requestView === "hex") {
      let bytes;
      try {
        bytes = readHex(draft.requestText);
      } catch {
        return { error: "decoderInvalidHex" };
      }
      let separator = -1;
      let width = 4;
      for (let index = 0; index + 3 < bytes.length; index++) {
        if (bytes[index] === 13 && bytes[index + 1] === 10 && bytes[index + 2] === 13 && bytes[index + 3] === 10) {
          separator = index;
          break;
        }
      }
      if (separator < 0) {
        width = 2;
        for (let index = 0; index + 1 < bytes.length; index++) {
          if (bytes[index] === 10 && bytes[index + 1] === 10) {
            separator = index;
            break;
          }
        }
      }
      if (separator < 0) return { error: "workbenchInvalidRequest" };
      const head = byteString(bytes.subarray(0, separator)).replaceAll("\r\n", "\n");
      return { head, body: bytes.subarray(separator + width) };
    }
    const text = draft.requestText;
    const crlfSeparator = text.indexOf("\r\n\r\n");
    const lfSeparator = text.indexOf("\n\n");
    const crlf = crlfSeparator >= 0 && (lfSeparator < 0 || crlfSeparator < lfSeparator);
    const separator = crlf ? crlfSeparator : lfSeparator;
    if (separator < 0) return { error: "workbenchInvalidRequest" };
    const bodyText = text.slice(separator + (crlf ? 4 : 2));
    const body = utf8Encoder.encode(bodyText);
    try {
      if (utf8Decoder.decode(body) !== bodyText) return { error: "decoderInvalidText" };
    } catch {
      return { error: "decoderInvalidText" };
    }
    return { head: text.slice(0, separator).replaceAll("\r\n", "\n"), body };
  }

  function editableRequestBytes(draft) {
    if (draft.requestView === "hex") return readHex(draft.requestText);
    const parts = editableMessageParts(draft);
    if (parts.error) throw new TypeError(parts.error);
    return concatBytes(latin1Bytes(parts.head.replaceAll("\n", "\r\n")), new Uint8Array([13, 10, 13, 10]), parts.body);
  }

  function rawEditableMessage(bytes) {
    const parts = editableMessageParts({ requestView: "hex", requestText: hexText(bytes) });
    if (parts.error) return null;
    // Textareas normalize CRLF on assignment, so keep this body in the exact-byte Hex editor.
    if (parts.body.includes(13)) return null;
    const body = showBytes(parts.body);
    return body.format === "text" ? `${parts.head}\n\n${body.value}` : null;
  }

  function parseEditableRequest(draft) {
    const parts = editableMessageParts(draft);
    if (parts.error) return parts;
    if (parts.body.length > replayBodyLimit) return { error: "workbenchBodyLimit" };
    const lines = parts.head.split("\n");
    const line = /^([^ ]+) ([^ ]+) HTTP\/1\.1$/.exec(lines.shift() ?? "");
    if (!line || !replayMethod.test(line[1]) || !replayPath(line[2])) return { error: "workbenchInvalidRequest" };
    const parsed = replayHeaderPairs(lines.join("\n"), parts.body.length);
    return parsed.error ? parsed : { method: line[1], path: line[2], headers: parsed.headers, body: parts.body, error: "" };
  }

  function capturedReplayHeaders(request) {
    const source = Array.isArray(request.headers) ? request.headers : [];
    let text = "";
    let incomplete = request.headersOmitted === true || request.headersTruncated === true || !Array.isArray(request.headers);
    for (const header of source) {
      if (typeof header?.name !== "string" || typeof header?.value !== "string") {
        incomplete = true;
        continue;
      }
      const line = `${header.name}: ${header.value}`;
      if (text.length + line.length + Number(Boolean(text)) > 32768) {
        incomplete = true;
        break;
      }
      text += (text ? "\n" : "") + line;
    }
    if (source.length > 64) incomplete = true;
    return { text, incomplete };
  }

  function newReplayDraft(exchange) {
    const request = exchange.request;
    const bytes = recordedBodyBytes(request);
    // Keep the captured spelling of path segments and query parameters.
    const url = exchange.url.endsWith("…") ? null : /^(https?):\/\/([^/?#\\\s]+)([^#\\\s]*)$/i.exec(exchange.url);
    const origin = url ? `${url[1].toLowerCase()}://${url[2]}` : "";
    const suffix = url?.[3] ?? "";
    const candidate = suffix.startsWith("?") ? "/" + suffix : suffix || "/";
    const headers = capturedReplayHeaders(request);
    const head = `${exchange.method} ${replayPath(candidate) ? candidate : "/"} HTTP/1.1\n${headers.text ? headers.text + "\n" : ""}\n`;
    const body = bytes ?? new Uint8Array();
    const displayedBody = showBytes(body);
    let requestText = head + (displayedBody.format === "text" ? displayedBody.value : "");
    let requestView = "raw";
    if (displayedBody.format === "hex") {
      try {
        requestText = hexText(concatBytes(latin1Bytes(head.replaceAll("\n", "\r\n")), body));
        requestView = "hex";
      } catch {
        requestText = head + displayedBody.value;
      }
    }
    return {
      id: exchange.id, origin: replayOrigin(origin) ? origin : "", sourceOrigin: replayOrigin(origin) ? origin : "",
      requestText, requestView,
      incomplete: bytes === null || request.bodyBytes !== bytes.length || request.archive === "partial", name: "", nameEdit: "",
      headersIncomplete: headers.incomplete,
      error: "", localOutcome: "", history: [], historyIndex: -1,
    };
  }

  function newWorkbenchStorage() {
    return { phase: "idle", revision: 0, savedRevision: 0, saving: false, saved: false, restored: false, error: "", seed: null };
  }

  function workbenchChanged() {
    const storage = workbench.storage;
    ++storage.revision;
    if (storage.error !== "workbench_save_unconfirmed") storage.error = "";
  }

  function isWorkbenchVariantId(value) {
    return typeof value === "string" && value.startsWith(workbenchVariantPrefix)
      && validProjectId(value.slice(workbenchVariantPrefix.length));
  }

  function workbenchDraftLabel(draft) {
    if (draft.name) return draft.name;
    if (isWorkbenchVariantId(draft.id)) {
      return tr("workbenchVariantId", { id: draft.id.slice(workbenchVariantPrefix.length) });
    }
    return tr("workbenchDraftId", { id: draft.id });
  }

  function canDuplicateWorkbenchDraft(draft) {
    return workbench.open && Boolean(draft) && !comparison && workbench.drafts.size < replayDraftLimit
      && workbench.storage.phase === "ready" && !workbench.storage.saving && !workbench.pending && !replayLocked();
  }

  function duplicateWorkbenchDraft() {
    const source = workbench.drafts.get(workbench.active);
    if (!canDuplicateWorkbenchDraft(source)) return;
    let number = 1;
    while (workbench.drafts.has(workbenchVariantPrefix + number)) number++;
    const id = workbenchVariantPrefix + number;
    const variant = {
      ...workbenchEditor(source), id, sourceId: source.sourceId ?? source.id,
      incomplete: source.incomplete, headersIncomplete: source.headersIncomplete,
      sourceOrigin: source.sourceOrigin,
      name: "", nameEdit: "", error: "", localOutcome: "",
      history: [], historyIndex: -1,
    };
    workbench.drafts.set(id, variant);
    workbench.active = id;
    workbench.notice = "";
    workbenchChanged();
    renderWorkbench();
    $("workbench-name").focus({ preventScroll: true });
  }

  function validProjectId(value) {
    return typeof value === "string" && idPattern.test(value) && !/[^0-9]/.test(value)
      && (value.length < 19 || value <= "9223372036854775807");
  }

  function replaySourceId(draft) {
    const source = draft?.sourceId ?? draft?.id;
    return validProjectId(source) ? source : null;
  }


  function emptyOrganizer() {
    return { active: "inbox", collections: [], items: [], snapshots: new Map() };
  }

  function organizerState(open = false) {
    return {
      ...emptyOrganizer(), open, originControl: null, phase: "idle", saving: false, saved: false, dirty: false,
      error: "", seed: null, view: "inbox", selected: null, display: { request: "raw", response: "raw" },
    };
  }

  function usableOrganizerName(name) {
    return typeof name === "string" && name.length <= organizerNameLimit * 2
      && !/^[\p{White_Space}\u001c-\u001f]*$/u.test(name)
      && [...name].length <= organizerNameLimit && !noteProblem(name);
  }

  function boundedOrganizerDocument(document) {
    return typeof document === "string" && document.length <= organizerDocumentLimit
      && utf8Encoder.encode(document).length <= organizerDocumentLimit;
  }

  function organizerPreview(preview) {
    const count = value => Number.isSafeInteger(value) && value >= 0;
    return typeof preview?.raw === "string" && typeof preview.hex === "string"
      && (preview.bodyBytes === null || count(preview.bodyBytes)) && count(preview.bodyPreviewBytes)
      && (preview.archive === undefined || ["partial", "available"].includes(preview.archive))
      && typeof preview.previewTruncated === "boolean" && typeof preview.headersOmitted === "boolean";
  }

  function organizerExchange(message, id) {
    return Boolean(message) && message.id === id && typeof message.method === "string" && typeof message.url === "string"
      && Number.isInteger(message.status) && message.status >= 100 && message.status <= 599
      && organizerPreview(message.request) && organizerPreview(message.response);
  }

  function parseOrganizer(document) {
    if (!boundedOrganizerDocument(document)) return null;
    if (document === "") return emptyOrganizer();
    try {
      const { version, active, collections, items, snapshots } = JSON.parse(document);
      if (version !== 1 || !Array.isArray(collections) || collections.length > organizerCollectionLimit
          || !Array.isArray(items) || items.length > organizerItemLimit || !snapshots
          || typeof snapshots !== "object" || Array.isArray(snapshots)) return null;
      const collectionIds = new Set(["inbox"]);
      const result = emptyOrganizer();
      for (const { id, name } of collections) {
        if (!validProjectId(id) || collectionIds.has(id) || !usableOrganizerName(name)) return null;
        collectionIds.add(id);
        result.collections.push({ id, name });
      }
      if (!collectionIds.has(active)) return null;
      result.active = active;
      const itemIds = new Set();
      for (const { id, exchangeId, collection, status, note } of items) {
        if (!validProjectId(id) || itemIds.has(id) || !validProjectId(exchangeId) || !collectionIds.has(collection)
            || !organizerStatusLabels.has(status) || typeof note !== "string" || noteProblem(note)) return null;
        const message = snapshots[exchangeId];
        if (!Object.hasOwn(snapshots, exchangeId) || !organizerExchange(message, exchangeId)) return null;
        itemIds.add(id);
        result.items.push({ id, exchangeId, collection, status, note });
        result.snapshots.set(exchangeId, message);
      }
      return Object.keys(snapshots).length === result.snapshots.size ? result : null;
    } catch {
      return null;
    }
  }

  const organizerEditable = () => Boolean(state.project) && organizer.phase === "ready" && !workspaceLocked()
    && !organizer.saving && !scope.saving && !workbench.storage.saving && organizer.error !== "organizer_save_unconfirmed";
  const organizerCollections = () => [{ id: "inbox", name: tr("organizerInbox") }, ...organizer.collections];
  const selectedOrganizerItem = () => organizer.items.find(item => item.id === organizer.selected && item.collection === organizer.view);

  function nextOrganizerId() {
    const ids = new Set([...organizer.collections, ...organizer.items].map(entry => entry.id));
    let id = 1;
    while (ids.has(String(id))) id++;
    return String(id);
  }

  function organizerChanged() {
    organizer.active = organizer.view;
    organizer.dirty = true;
    organizer.error = "";
  }

  function selectOrganizerCollection(id, itemId = null, updateName = true) {
    organizer.view = id;
    if (organizer.active !== id && organizerEditable()) organizerChanged();
    organizer.selected = itemId ?? organizer.items.find(item => item.collection === organizer.view)?.id ?? null;
    if (updateName) $("organizer-collection-name").value = organizer.collections.find(collection => collection.id === organizer.view)?.name ?? "";
    renderOrganizer();
  }

  function organizerNotice() {
    if (organizer.error) return ["error", tr(organizer.error, { count: humanNumber(annotationLimit) })];
    if (!state.project) return ["empty", tr("noProject")];
    if (organizer.phase === "loading") return ["loading", tr("organizerLoading")];
    if (organizer.saving) return ["saving", tr("organizerSaving")];
    if (captureLocked()) return ["locked", tr("organizerCaptureLocked")];
    if (organizer.dirty) return ["dirty", tr("organizerDirty")];
    if (organizer.saved) return ["saved", tr("organizerSaved")];
    return ["ready", ""];
  }

  function syncOrganizerControls() {
    const editable = organizerEditable();
    const item = selectedOrganizerItem();
    const name = $("organizer-collection-name");
    const cleanName = name.value.trim();
    const validName = usableOrganizerName(cleanName);
    const collection = organizer.collections.find(entry => entry.id === organizer.view);
    const destination = $("organizer-destination");
    name.disabled = !editable;
    $("organizer-add-collection").disabled = !editable || !validName || organizer.collections.length >= organizerCollectionLimit;
    $("organizer-rename-collection").disabled = !editable || !validName || !collection || cleanName === collection.name;
    for (const button of $("organizer-collections").querySelectorAll("button")) {
      button.disabled = organizer.phase !== "ready" || organizer.saving;
    }
    $("organizer-item-note").disabled = $("organizer-item-status").disabled = $("organizer-remove-item").disabled = !editable || !item;
    destination.disabled = !editable || !item || !destination.value;
    $("organizer-move").disabled = destination.disabled;
    $("organizer-copy").disabled = destination.disabled || organizer.items.length >= organizerItemLimit;
    const status = $("organizer-storage-status");
    const [stateName, label] = organizerNotice();
    status.dataset.state = stateName;
    if (status.textContent !== label) status.textContent = label;
    $("organizer-retry").hidden = !state.project || organizer.phase !== "failed";
    $("organizer-retry").disabled = workspaceLocked();
    $("organizer-save").disabled = !editable || !organizer.dirty;
    $("request-organizer").disabled = !state.project || workspaceLocked() || organizer.phase === "loading"
      || organizer.saving || organizer.error === "organizer_save_unconfirmed"
      || !validProjectId(current().message?.id) || !organizerExchange(current().message, current().selected);
  }

  function renderOrganizerPreview() {
    const item = selectedOrganizerItem();
    const message = organizer.snapshots.get(item?.exchangeId);
    for (const side of sideNames) {
      const mode = organizer.display[side];
      for (const button of document.querySelectorAll(`[data-organizer-side="${side}"] button`)) {
        button.disabled = !message?.[side];
        button.setAttribute("aria-pressed", String(button.dataset.organizerMode === mode));
      }
      renderPreview(`organizer-${side}`, message?.[side], mode, "organizerChooseItem", message?.[side]?.archive);
    }
  }

  function renderOrganizerItems() {
    const rows = document.createDocumentFragment();
    let count = 0;
    for (const item of organizer.items) {
      if (item.collection !== organizer.view) continue;
      count++;
      const row = node("tr");
      const message = organizer.snapshots.get(item.exchangeId);
      const button = node("button", `#${item.exchangeId} · ${literal(message?.method)}`, "organizer-select");
      button.type = "button";
      button.dataset.organizerItem = item.id;
      button.setAttribute("aria-pressed", String(item.id === organizer.selected));
      cell(row, "").append(button);
      cell(row, literal(message?.url), "organizer-url");
      cell(row, tr(organizerStatusLabels.get(item.status)));
      rows.append(row);
    }
    $("organizer-items").replaceChildren(rows);
    $("organizer-list-count").textContent = count ? humanNumber(count) : "";
    const empty = $("organizer-empty");
    empty.hidden = count !== 0 || organizer.phase !== "ready";
    empty.textContent = tr(organizer.view === "inbox" ? "organizerEmpty" : "organizerCollectionEmpty");
  }

  function renderOrganizer() {
    const collections = organizerCollections();
    const pane = $("organizer-collections");
    pane.replaceChildren(...collections.map(({ id, name }) => {
      const button = node("button", name, "organizer-select");
      button.type = "button";
      button.dataset.organizerCollection = id;
      button.setAttribute("aria-pressed", String(organizer.view === id));
      button.title = name;
      return button;
    }));
    $("organizer-list-title").textContent = collections.find(collection => collection.id === organizer.view)?.name ?? "";
    renderOrganizerItems();
    const item = selectedOrganizerItem();
    $("organizer-item-controls").hidden = !item;
    $("organizer-item-note").value = item?.note ?? "";
    $("organizer-item-status").value = item?.status ?? "new";
    const destination = $("organizer-destination");
    const previousDestination = destination.value;
    destination.replaceChildren(...collections.filter(collection => collection.id !== organizer.view).map(({ id, name }) => {
      const choice = node("option", name);
      choice.value = id;
      return choice;
    }));
    if ([...destination.options].some(option => option.value === previousDestination)) destination.value = previousDestination;
    renderOrganizerPreview();
    syncOrganizerControls();
  }

  function seedOrganizer() {
    const exchange = organizer.seed;
    if (!exchange || !organizerEditable()) return;
    organizer.seed = null;
    const existing = organizer.items.find(item => item.exchangeId === exchange.id && item.collection === "inbox");
    if (existing) {
      selectOrganizerCollection("inbox", existing.id);
      return;
    }
    if (organizer.items.length >= organizerItemLimit) {
      organizer.error = "organizerItemLimit";
      return;
    }
    const id = nextOrganizerId();
    const note = exchange.annotation?.note;
    organizer.items.push({
      id, exchangeId: exchange.id, collection: "inbox", status: "new",
      note: typeof note === "string" && !noteProblem(note) ? note : "",
    });
    if (!organizer.snapshots.has(exchange.id)) organizer.snapshots.set(exchange.id, exchange);
    organizerChanged();
    selectOrganizerCollection("inbox", id);
  }

  async function loadOrganizer() {
    if (!state.project || workspaceLocked() || !["idle", "failed"].includes(organizer.phase)) return;
    const session = organizer;
    const isCurrent = () => organizer === session;
    session.phase = "loading";
    session.error = "";
    syncControls();
    const reply = await send({ action: "organizerLoad" }, isCurrent);
    if (!isCurrent()) return;
    const loaded = reply.ok === true ? parseOrganizer(reply.organizer) : null;
    if (loaded) {
      Object.assign(session, loaded);
      session.phase = "ready";
      selectOrganizerCollection(session.active);
      seedOrganizer();
    } else {
      session.phase = "failed";
      session.error = reportedError(reply, "organizer_load_failed");
    }
    syncControls();
    if (session.open && loaded && document.activeElement === $("organizer-back")) focusOrganizerItem();
  }

  async function saveOrganizer() {
    if ($("organizer-save").disabled) return;
    const session = organizer;
    const { active, collections, items } = session;
    const snapshot = JSON.stringify({ version: 1, active, collections, items });
    if (!boundedOrganizerDocument(snapshot)) {
      session.error = "organizerTooLarge";
      syncOrganizerControls();
      return;
    }
    session.saving = true;
    session.error = "";
    syncControls();
    const isCurrent = () => organizer === session;
    const reply = await send({ action: "organizerSave", organizer: snapshot }, isCurrent);
    if (!isCurrent()) return;
    session.saving = false;
    const saved = reply.ok === true && reply.organizer !== "" ? parseOrganizer(reply.organizer) : null;
    if (saved) {
      const selected = selectedOrganizerItem()?.id ?? null;
      Object.assign(session, saved, { saved: true, dirty: false });
      const viewing = organizerCollections().some(collection => collection.id === session.view) ? session.view : session.active;
      session.view = viewing;
      session.selected = session.items.some(item => item.id === selected && item.collection === viewing)
        ? selected : session.items.find(item => item.collection === viewing)?.id ?? null;
      renderOrganizer();
    } else {
      session.error = reply.ok === true ? "organizer_save_unconfirmed"
        : reply.error === "not_found" ? "organizerSourceMissing" : reportedError(reply, "organizer_save_failed");
    }
    syncControls();
  }

  function focusOrganizerItem() {
    const list = $("organizer-items");
    const selected = list.querySelector('[aria-pressed="true"]');
    (selected ?? $("organizer-back")).focus({ preventScroll: true });
  }

  function openOrganizer(exchange = null, originControl = null) {
    if (state.projectAction !== null || pendingAnnotation !== null) return;
    if (!organizer.open) {
      closeStandaloneTools();
      closeProjectSearch(false);
      closeActivity(false);
      closeWorkbench(false);
      closeDecoder(false);
      closeComparison(false);
      closeSettings(false);
      current().scrollTop = $("history-scroll").scrollTop;
      organizer.open = true;
      organizer.originControl = originControl;
    }
    if (validProjectId(exchange?.id)) organizer.seed = exchange;
    if (organizer.phase === "ready") seedOrganizer();
    else if (organizer.phase === "idle") void loadOrganizer();
    syncControls();
    if (organizer.phase === "failed" && !$("organizer-retry").disabled) $("organizer-retry").focus();
    else focusOrganizerItem();
  }

  function closeOrganizer(takeFocus = true) {
    if (!organizer.open) return;
    organizer.open = false;
    const control = organizer.originControl;
    organizer.originControl = null;
    syncControls();
    $("history-scroll").scrollTop = current().scrollTop;
    if (!takeFocus) return;
    if (control && !control.disabled) control.focus({ preventScroll: true });
    else focusWorkspace({ preventScroll: true });
  }

  function saveOrganizerCollection(rename = false) {
    const control = $(rename ? "organizer-rename-collection" : "organizer-add-collection");
    if (control.disabled) return;
    const name = $("organizer-collection-name").value.trim();
    const id = rename ? organizer.view : nextOrganizerId();
    if (rename) organizer.collections.find(collection => collection.id === id).name = name;
    else organizer.collections.push({ id, name });
    organizerChanged();
    selectOrganizerCollection(id, rename ? organizer.selected : null);
    $("organizer-collection-name").focus();
  }

  function transferOrganizerItem(copy) {
    if ($(copy ? "organizer-copy" : "organizer-move").disabled) return;
    const item = selectedOrganizerItem();
    const collection = $("organizer-destination").value;
    const existing = organizer.items.find(entry => entry.exchangeId === item.exchangeId && entry.collection === collection);
    let id = existing?.id ?? item.id;
    if (!existing) {
      if (copy) {
        id = nextOrganizerId();
        organizer.items.push({ ...item, id, collection });
      } else item.collection = collection;
      organizerChanged();
    }
    selectOrganizerCollection(collection, id);
    focusOrganizerItem();
  }

  function workbenchEditor(value) {
    if (typeof value?.origin !== "string" || value.origin.length > replayEditorLimits.origin) return null;
    if (typeof value.requestText === "string") {
      return value.requestText.length <= replayEditorLimits.requestText && ["raw", "hex"].includes(value.requestView)
        ? { origin: value.origin, requestText: value.requestText, requestView: value.requestView } : null;
    }
    // Older version 1 snapshots held separate method, path, headers and body fields.
    if (typeof value.method !== "string" || value.method.length > 64 || typeof value.path !== "string"
        || value.path.length > 2048 || typeof value.contentType !== "string" || value.contentType.length > 128
        || typeof value.body !== "string" || value.body.length > 12288 || !["text", "hex"].includes(value.format)
        || (value.headers !== undefined && (typeof value.headers !== "string" || value.headers.length > 32768))) return null;
    let headers = value.headers ?? "";
    if (value.contentType && !/(^|\n)content-type:/i.test(headers)) {
      headers += `${headers ? "\n" : ""}Content-Type: ${value.contentType}`;
    }
    const head = `${value.method} ${value.path} HTTP/1.1\n${headers ? headers + "\n" : ""}\n`;
    if (value.format === "text") return { origin: value.origin, requestText: head + value.body, requestView: "raw" };
    let requestText;
    let headBytes;
    try {
      headBytes = latin1Bytes(head.replaceAll("\n", "\r\n"));
    } catch {
      return null;
    }
    try {
      requestText = hexText(concatBytes(headBytes, readHex(value.body)));
    } catch {
      requestText = hexText(headBytes) + value.body;
    }
    return requestText.length <= replayEditorLimits.requestText
      ? { origin: value.origin, requestText, requestView: "hex" } : null;
  }

  function boundedReplayBody(body, format) {
    try {
      const bytes = format === "hex" ? readHex(body) : utf8Encoder.encode(body);
      return bytes.length <= replayBodyLimit && (format === "hex" || utf8Decoder.decode(bytes) === body);
    } catch {
      return false;
    }
  }

  function savedReplayEntry(value) {
    const request = workbenchEditor(value?.request);
    if (!request || !replayOrigin(request.origin) || parseEditableRequest(request).error) return null;
    if (value.response === null) {
      return errorCodes.has(value.error) ? { request, response: null, error: value.error } : null;
    }
    const response = value.response;
    const body = response?.body;
    if (value.error !== "" || typeof response?.head !== "string" || response.head.length > 65536
        || !Number.isInteger(response.status) || response.status < 100 || response.status > 599
        || !Number.isFinite(response.durationMs) || response.durationMs < 0 || typeof response.truncated !== "boolean"
        || (response.bodyBytes !== undefined && (!Number.isSafeInteger(response.bodyBytes) || response.bodyBytes < 0))
        || typeof body?.value !== "string" || body.value.length > 2 * replayBodyLimit
        || !["text", "hex"].includes(body.format) || !boundedReplayBody(body.value, body.format)) return null;
    return {
      request, error: "", response: {
        head: response.head, status: response.status, durationMs: response.durationMs, truncated: response.truncated,
        ...(response.bodyBytes !== undefined ? { bodyBytes: response.bodyBytes } : {}),
        body: { value: body.value, format: body.format },
      },
    };
  }

  function parseWorkbenchSnapshot(snapshot) {
    if (typeof snapshot !== "string" || snapshot.length > workbenchSnapshotLimit
        || utf8Encoder.encode(snapshot).length > workbenchSnapshotLimit) return null;
    if (snapshot === "") return { active: null, drafts: new Map() };
    let data;
    try {
      data = JSON.parse(snapshot);
    } catch {
      return null;
    }
    if (data?.version !== 1 || !Array.isArray(data.drafts) || data.drafts.length > replayDraftLimit) return null;
    const drafts = new Map();
    for (const value of data.drafts) {
      const fields = workbenchEditor(value);
      const variant = isWorkbenchVariantId(value?.id);
      if (!fields || drafts.has(value.id) || (!variant && !validProjectId(value.id)) || typeof value.name !== "string"
          || value.name.length > 64 || typeof value.incomplete !== "boolean" || !Array.isArray(value.history)
          || (value.headersIncomplete !== undefined && typeof value.headersIncomplete !== "boolean")
          || (value.sourceOrigin !== undefined && (typeof value.sourceOrigin !== "string"
            || (value.sourceOrigin !== "" && !replayOrigin(value.sourceOrigin))))
          || value.history.length > replayHistoryLimit || !Number.isInteger(value.historyIndex)
          || (value.history.length === 0 ? value.historyIndex !== -1
            : value.historyIndex < 0 || value.historyIndex >= value.history.length)) return null;
      if (variant ? !validProjectId(value.sourceId) : Object.hasOwn(value, "sourceId")) return null;
      const history = value.history.map(savedReplayEntry);
      if (history.includes(null)) return null;
      drafts.set(value.id, {
        ...fields, id: value.id, name: value.name, nameEdit: value.name, incomplete: value.incomplete,
        headersIncomplete: value.headersIncomplete ?? false,
        sourceOrigin: value.sourceOrigin ?? "",
        ...(variant ? { sourceId: value.sourceId } : {}),
        history, historyIndex: value.historyIndex, error: "", localOutcome: "",
      });
    }
    if (drafts.size ? !drafts.has(data.active) : data.active !== null) return null;
    return { active: data.active, drafts };
  }

  function workbenchSnapshot() {
    const drafts = Array.from(workbench.drafts.values(), draft => ({
      ...workbenchEditor(draft), id: draft.id, name: draft.name, incomplete: draft.incomplete,
      headersIncomplete: draft.headersIncomplete,
      sourceOrigin: draft.sourceOrigin,
      ...(isWorkbenchVariantId(draft.id) ? { sourceId: draft.sourceId } : {}),
      history: draft.history, historyIndex: draft.historyIndex,
    }));
    return JSON.stringify({ version: 1, active: workbench.active, drafts });
  }

  function convertEditableRequestView(draft, view) {
    let bytes;
    try {
      bytes = editableRequestBytes(draft);
    } catch {
      return draft.requestView === "hex" ? "decoderInvalidHex" : "workbenchInvalidRequest";
    }
    const text = view === "hex" ? hexText(bytes) : rawEditableMessage(bytes);
    if (text === null) return "workbenchRawRequiresText";
    if (text.length > replayEditorLimits.requestText) return "workbenchMessageLimit";
    draft.requestText = text;
    draft.requestView = view;
    return "";
  }

  function clearWorkbenchFields() {
    for (const id of Object.values(replayFields)) $(id).value = "";
    $("workbench-name").value = "";
    $("workbench-response-message").value = "";
    for (const id of ["workbench-response-size", "workbench-history-request-message", "workbench-history-position", "workbench-request-notice",
      "workbench-response-notice", "workbench-status"]) $(id).textContent = "";
  }

  function responseBodyBytes(result) {
    return result.body.format === "hex" ? readHex(result.body.value) : utf8Encoder.encode(result.body.value);
  }

  function responseMessage(result, view) {
    if (view === "raw") return `${result.head}\n\n${result.body.value}`;
    let head;
    try {
      head = latin1Bytes(result.head.replaceAll("\n", "\r\n"));
    } catch {
      head = utf8Encoder.encode(result.head.replaceAll("\n", "\r\n"));
    }
    return hexText(concatBytes(head, new Uint8Array([13, 10, 13, 10]), responseBodyBytes(result)));
  }

  function renderWorkbenchStorage() {
    const storage = workbench.storage;
    const dirty = storage.revision !== storage.savedRevision;
    const status = $("workbench-storage-status");
    let phase = "loaded";
    let label = storage.restored ? "workbenchStorageRestored" : "workbenchStorageSession";
    if (storage.error) {
      phase = "error";
      label = storage.error;
    } else if (storage.phase === "loading") {
      phase = "loading";
      label = "workbenchStorageLoading";
    } else if (storage.saving) {
      phase = "saving";
      label = "workbenchStorageSaving";
    } else if (dirty) {
      phase = "dirty";
      label = storage.saved || storage.restored ? "workbenchStorageDirty" : "workbenchStorageSessionDirty";
    } else if (storage.saved) {
      phase = "saved";
      label = "workbenchStorageSaved";
    }
    status.dataset.state = phase;
    const message = tr(label) + (capture.snapshot?.state === "running" && storage.phase === "ready" && dirty
      ? " " + tr("workbenchSaveAfterCapture") : "");
    if (status.textContent !== message) status.textContent = message;
    $("workbench-retry-load").hidden = storage.phase !== "failed";
    $("workbench-retry-load").disabled = state.projectAction !== null;
    $("workbench-save").disabled = !state.project || storage.phase !== "ready" || !dirty || storage.saving
      || storage.error === "workbench_save_unconfirmed" || Boolean(workbench.pending) || workspaceLocked();
  }

  function workbenchEncodedRows(value) {
    const rows = [];
    const decodeField = raw => {
      if (/%(?![0-9a-fA-F]{2})/.test(raw)) return { value: raw, valid: false };
      try {
        return { value: decodeURIComponent(raw.replaceAll("+", " ")), valid: true };
      } catch {
        return { value: raw, valid: false };
      }
    };
    for (const segment of value.split("&")) {
      if (!segment) continue;
      const separator = segment.indexOf("=");
      const rawName = separator < 0 ? segment : segment.slice(0, separator);
      const rawValue = separator < 0 ? null : segment.slice(separator + 1);
      const name = decodeField(rawName);
      const field = rawValue === null ? null : decodeField(rawValue);
      rows.push({ rawName, rawValue, name: name.value, value: field?.value ?? null,
        decode: !name.valid || field?.valid === false ? "invalid"
          : name.value !== rawName || field !== null && field.value !== rawValue ? "decoded" : "raw" });
    }
    return { rows };
  }

  function workbenchCookieRows(headers) {
    const rows = [];
    for (const [name, value] of headers) {
      if (name.toLowerCase() !== "cookie") continue;
      let start = 0;
      let quoted = false;
      let escaped = false;
      for (let index = 0; index <= value.length; index++) {
        if (index < value.length) {
          const character = value[index];
          if (character === "\\" && quoted && !escaped) { escaped = true; continue; }
          if (character === '"' && !escaped) quoted = !quoted;
          if (character !== ";" || quoted) { escaped = false; continue; }
        }
        const part = value.slice(start, index).trim();
        if (part) {
          const separator = part.indexOf("=");
          rows.push({ name: (separator < 0 ? part : part.slice(0, separator)).trim(),
            value: separator < 0 ? null : part.slice(separator + 1).trim() });
        }
        start = index + 1;
        escaped = false;
      }
    }
    return { rows };
  }

  function workbenchResponseHeaders(response) {
    if (!response) return [];
    const lines = response.head.replaceAll("\r\n", "\n").split("\n").slice(1);
    const rows = [];
    for (const line of lines) {
      const separator = line.indexOf(":");
      if (separator <= 0) continue;
      rows.push({ name: line.slice(0, separator), value: line.slice(separator + 1).trimStart() });
    }
    return rows;
  }

  function workbenchResponseCookies(headers) {
    const rows = [];
    for (const header of headers) {
      if (header.name.toLowerCase() !== "set-cookie") continue;
      const pair = header.value.split(";", 1)[0].trim();
      const separator = pair.indexOf("=");
      if (separator <= 0) continue;
      rows.push({ name: pair.slice(0, separator).trim(), value: pair.slice(separator + 1).trim() });
    }
    return { rows };
  }

  function workbenchFieldWindow(total, saved, direction = "current") {
    let start = saved && saved.start < total ? saved.start : 0;
    let end = Math.min(total, Math.max(start + 1, saved?.end ?? 64));
    if (direction === "more" && end < total) {
      end = Math.min(total, end + 64);
      start = Math.max(0, end - 128);
    } else if (direction === "earlier" && start) {
      start = Math.max(0, start - 64);
      end = Math.min(total, start + 128);
    }
    return { start, end };
  }

  function workbenchDetailGroup(key, title, rows, rerender, options = {}) {
    // The editable message is bounded, but a long query can contain thousands
    // of fields. Keep the Inspector DOM small while making every field reachable.
    const { start, end } = workbenchFieldWindow(rows.length, workbenchInspectorWindows.get(key));
    const group = detailGroup(key, title, rows.slice(start, end), { ...options, counted: false });
    if (options.counted !== false) {
      const count = rows.length && (start || end < rows.length)
        ? `${humanNumber(start + 1)}–${humanNumber(end)} / ${humanNumber(rows.length)}`
        : humanNumber(rows.length);
      group.querySelector("summary").append(" ", node("span", count, "inspector-count"));
    }
    if (start || end < rows.length) {
      const controls = node("div", "", "inspector-field-nav");
      const add = (label, direction) => {
        const button = node("button", tr(label));
        button.type = "button";
        button.dataset.inspectorPage = direction;
        button.addEventListener("click", () => {
          workbenchInspectorWindows.set(key, workbenchFieldWindow(rows.length, { start, end }, direction));
          rerender();
          const current = [...$("workbench-inspector-fields").querySelectorAll("[data-inspector-group]")]
            .find(item => item.dataset.inspectorGroup === key);
          (current.querySelector(`[data-inspector-page="${direction}"]`) ?? current.querySelector("summary"))
            .focus({ preventScroll: true });
        });
        controls.append(button);
      };
      if (start) add("inspectorEarlierFields", "earlier");
      if (end < rows.length) add("inspectorMoreFields", "more");
      group.append(controls);
    }
    return group;
  }

  function syncWorkbenchInspector() {
    const visible = workbench.inspectorVisible;
    $("workbench-inspector").hidden = !visible;
    $("workbench-inspector-divider").hidden = !visible;
    $("workbench-layout").classList.toggle("inspector-hidden", !visible);
    $("workbench-show-inspector").hidden = visible;
    $("workbench-show-inspector").setAttribute("aria-expanded", String(visible));
  }

  function renderWorkbenchInspector(draft, response) {
    const panel = $("workbench-inspector-fields");
    if (draft !== renderedWorkbenchInspectorDraft) {
      workbenchInspectorWindows.clear();
      renderedWorkbenchInspectorDraft = draft;
    }
    for (const group of panel.querySelectorAll("[data-inspector-group]")) {
      workbenchInspectorExpansion.set(group.dataset.inspectorGroup, group.open);
    }
    const focusedGroup = panel.contains(document.activeElement)
      ? document.activeElement.closest("[data-inspector-group]")?.dataset.inspectorGroup : null;
    if (!draft) {
      panel.replaceChildren(node("p", tr("workbenchEmpty"), "empty"));
      return;
    }
    const parsed = parseEditableRequest(draft);
    if (parsed.error) {
      panel.replaceChildren(node("p", tr(parsed.error), "empty"));
      return;
    }
    const origin = replayOrigin(draft.origin) ? new URL(draft.origin) : null;
    const attrs = [
      { name: tr("method"), value: parsed.method },
      { name: tr("path"), value: parsed.path },
      { name: tr("host"), value: parsed.headers.find(([name]) => name.toLowerCase() === "host")?.[1] ?? origin?.host ?? null },
      { name: tr("inspectorScheme"), value: origin?.protocol.slice(0, -1) ?? null },
      { name: tr("inspectorHttpVersion"), value: "HTTP/1.1" },
    ];
    const queryAt = parsed.path.indexOf("?");
    const query = workbenchEncodedRows(queryAt < 0 ? "" : parsed.path.slice(queryAt + 1));
    const contentType = parsed.headers.find(([name]) => name.toLowerCase() === "content-type")?.[1] ?? "";
    const formType = contentType.split(";", 1)[0].trim().toLowerCase();
    let form = { rows: [], notice: "inspectorNotForm" };
    if (formType === "application/x-www-form-urlencoded") {
      try {
        const charset = /(?:^|;)\s*charset\s*=\s*([^;]+)/i.exec(contentType)?.[1]?.replaceAll('"', "").trim();
        if (charset && !["utf-8", "utf8"].includes(charset.toLowerCase())) throw new TypeError("Unsupported charset");
        form = { ...workbenchEncodedRows(utf8Decoder.decode(parsed.body)), notice: "" };
      } catch {
        form = { rows: [], notice: "inspectorUnsupportedForm" };
      }
    }
    const cookies = workbenchCookieRows(parsed.headers);
    const requestHeaders = parsed.headers.map(([name, value]) => ({ name, value }));
    const responseHeaders = workbenchResponseHeaders(response);
    const responseCookies = workbenchResponseCookies(responseHeaders);
    const rerender = () => renderWorkbenchInspector(draft, response);
    const groups = [
      workbenchDetailGroup("workbenchAttributes", "inspectorRequestAttributes", attrs, rerender, { opened: true }),
      workbenchDetailGroup("workbenchQuery", "inspectorQuery", query.rows, rerender),
      workbenchDetailGroup("workbenchForm", "inspectorForm", form.rows, rerender,
        { notices: form.notice ? [form.notice] : [] }),
      workbenchDetailGroup("workbenchRequestCookies", "inspectorRequestCookies", cookies.rows, rerender),
      workbenchDetailGroup("workbenchResponseCookies", "inspectorResponseCookies", responseCookies.rows, rerender),
      workbenchDetailGroup("workbenchRequestHeaders", "requestHeaders", requestHeaders, rerender),
      workbenchDetailGroup("workbenchResponseHeaders", "responseHeaders", responseHeaders, rerender,
        { notices: response ? [] : ["workbenchResponseEmpty"] }),
    ];
    for (const group of groups) group.open = workbenchInspectorExpansion.get(group.dataset.inspectorGroup) ?? group.open;
    panel.replaceChildren(...groups);
    groups.find(group => group.dataset.inspectorGroup === focusedGroup)?.querySelector("summary").focus({ preventScroll: true });
  }

  function renderWorkbench() {
    if (!workbench.open) return;
    renderWorkbenchStorage();
    syncWorkbenchInspector();
    const draft = workbench.drafts.get(workbench.active);
    syncWorkbenchComparisonControls(draft);
    $("workbench-duplicate").disabled = !canDuplicateWorkbenchDraft(draft);
    $("workbench-to-variants").disabled = !draft || !replaySourceId(draft) || Boolean(workbench.pending) || variants.running;
    $("workbench-empty").hidden = Boolean(draft);
    $("workbench-draft").hidden = $("workbench-tabbar").hidden = !draft;
    const tabs = $("workbench-tabs");
    const ids = [...workbench.drafts.keys()];
    const signature = [state.locale, ...ids].join(":");
    if (tabs.dataset.signature !== signature) {
      tabs.dataset.signature = signature;
      tabs.replaceChildren(...ids.map(id => {
        const button = node("button");
        button.type = "button";
        button.dataset.draft = id;
        return button;
      }));
    }
    for (const button of tabs.children) {
      const tab = workbench.drafts.get(button.dataset.draft);
      const name = workbenchDraftLabel(tab);
      if (button.textContent !== name) button.textContent = button.title = name;
      button.setAttribute("aria-pressed", String(tab === draft));
    }
    if (!draft) {
      clearWorkbenchFields();
      renderWorkbenchInspector(null, null);
      return;
    }

    const pending = workbench.pending?.draft === draft ? workbench.pending : null;
    const isSending = Boolean(pending);
    for (const [key, id] of Object.entries(replayFields)) {
      const control = $(id);
      if (control.value !== draft[key]) control.value = draft[key];
      control.disabled = isSending;
    }
    for (const button of $("workbench-request-views").querySelectorAll("button")) {
      button.setAttribute("aria-pressed", String(button.dataset.workbenchView === draft.requestView));
      button.disabled = isSending;
    }
    $("workbench-close").disabled = $("workbench-replace-body").disabled = $("workbench-clear-headers").disabled = isSending;
    const name = $("workbench-name");
    if (name.value !== draft.nameEdit) name.value = draft.nameEdit;
    $("workbench-rename").disabled = draft.nameEdit.trim() === draft.name;
    $("workbench-send").hidden = false;
    $("workbench-send").title = tr("workbenchSendShortcut");
    $("workbench-send").setAttribute("aria-keyshortcuts", navigator.platform.startsWith("Mac")
      ? "Control+Space Meta+Enter" : "Control+Space");
    $("workbench-send").disabled = Boolean(workbench.pending) || workbench.approving
      || draft.incomplete || draft.headersIncomplete || replayLocked();
    const originHint = $("workbench-origin-hint");
    originHint.dataset.i18n = "workbenchOriginHint";
    const hintText = tr("workbenchOriginHint");
    if (originHint.textContent !== hintText) originHint.textContent = hintText;
    $("workbench-cancel").hidden = !pending;
    $("workbench-cancel").disabled = !pending || pending.cancelState === "requested";
    $("workbench-origin").setAttribute("aria-invalid", String(draft.error === "replay_invalid_destination"));
    $("workbench-request-message").setAttribute("aria-invalid", String(["workbenchInvalidRequest", "workbenchInvalidHeaders", "workbenchHeaderLimit", "workbenchContentLength", "workbenchBodyLimit", "decoderInvalidHex"].includes(draft.error)));
    const requestNotice = $("workbench-request-notice");
    requestNotice.hidden = !draft.incomplete && !draft.headersIncomplete;
    requestNotice.textContent = [draft.headersIncomplete ? tr("workbenchHeadersIncomplete") : "",
      draft.incomplete ? tr("workbenchIncomplete") : ""].filter(Boolean).join(" ");

    const entry = draft.history[draft.historyIndex];
    const result = entry?.response;
    $("workbench-history").hidden = !entry;
    $("workbench-history-prev").disabled = draft.historyIndex <= 0;
    $("workbench-history-next").disabled = draft.historyIndex >= draft.history.length - 1;
    $("workbench-history-restore").disabled = !entry || isSending;
    const position = $("workbench-history-position");
    const positionText = entry
      ? tr("workbenchHistoryPosition", { current: humanNumber(draft.historyIndex + 1), total: humanNumber(draft.history.length) }) : "";
    if (position.textContent !== positionText) position.textContent = positionText;
    $("workbench-response-empty").hidden = Boolean(entry);
    $("workbench-response-message").hidden = !result;
    $("workbench-response-request").hidden = !entry;
    const request = entry?.request;
    $("workbench-history-request-message").textContent = request ? `${request.origin}\n${request.requestText}` : "";
    if (result?.body.format === "hex") draft.responseView = "hex";
    const responseView = draft.responseView ?? "raw";
    for (const button of $("workbench-response-views").querySelectorAll("button")) {
      button.setAttribute("aria-pressed", String(button.dataset.workbenchResponseView === responseView));
      button.disabled = !result || (button.dataset.workbenchResponseView === "raw" && result.body.format === "hex");
    }
    $("workbench-response-message").value = result ? responseMessage(result, responseView) : "";
    $("workbench-response-size").textContent = result ? bodySize(result.bodyBytes ?? responseBodyBytes(result).length) : "";
    const responseNotice = $("workbench-response-notice");
    responseNotice.hidden = !result?.truncated;
    responseNotice.textContent = result?.truncated ? tr("workbenchResponseTruncated") : "";
    const status = $("workbench-status");
    const error = workbench.notice || draft.error || (!pending && !draft.localOutcome ? entry?.error : "");
    const progress = pending?.cancelState === "requested" ? "workbenchCancelling"
      : pending?.cancelState === "missed" ? "workbenchCancelMissed" : pending ? "workbenchSending" : "";
    status.dataset.error = String(Boolean(error) && error !== "replay_cancelled");
    const statusText = error ? tr(error) : progress ? tr(progress) : draft.localOutcome ? tr(draft.localOutcome)
      : capture.pending || capture.uncertain ? tr("workbenchCaptureBusy")
      : result ? tr("workbenchResult", { status: result.status, ms: humanNumber(result.durationMs, 1) }) : "";
    if (status.textContent !== statusText) status.textContent = statusText;
    renderWorkbenchInspector(draft, result);
  }

  function seedWorkbenchDraft(seed) {
    if (!seed || (seed.ifEmpty && workbench.drafts.size)) return;
    const exchange = seed.exchange;
    if (exchange.id === workbench.active) return;
    if (!workbench.drafts.has(exchange.id)) {
      if (workbench.drafts.size >= replayDraftLimit) {
        workbench.notice = "workbenchDraftLimit";
        return;
      }
      workbench.drafts.set(exchange.id, newReplayDraft(exchange));
    }
    workbench.active = exchange.id;
    workbenchChanged();
  }

  async function loadWorkbench() {
    const storage = workbench.storage;
    if (!state.project || state.projectAction !== null || !["idle", "failed"].includes(storage.phase)) return;
    storage.phase = "loading";
    storage.error = "";
    syncControls();
    const isCurrent = () => workbench.storage === storage;
    const reply = await send({ action: "workbenchLoad" }, isCurrent);
    if (!isCurrent()) return;
    const loaded = reply.ok === true ? parseWorkbenchSnapshot(reply.snapshot) : null;
    if (!loaded) {
      storage.phase = "failed";
      storage.error = reportedError(reply, "workbench_load_failed");
    } else {
      storage.phase = "ready";
      storage.restored = reply.snapshot !== "";
      workbench.active = loaded.active;
      workbench.drafts = loaded.drafts;
      seedWorkbenchDraft(storage.seed);
      storage.seed = null;
    }
    syncControls();
    if (workbench.open && workbench.active && document.activeElement === $("workbench-back")) {
      $("workbench-origin").focus({ preventScroll: true });
    }
  }

  async function saveWorkbench() {
    const storage = workbench.storage;
    if ($("workbench-save").disabled) return;
    const snapshot = workbenchSnapshot();
    if (snapshot.length > workbenchSnapshotLimit || utf8Encoder.encode(snapshot).length > workbenchSnapshotLimit) {
      storage.error = "workbenchStorageTooLarge";
      renderWorkbenchStorage();
      return;
    }
    const revision = storage.revision;
    storage.saving = true;
    storage.error = "";
    syncControls();
    const isCurrent = () => workbench.storage === storage;
    const reply = await send({ action: "workbenchSave", snapshot }, isCurrent);
    if (!isCurrent()) return;
    storage.saving = false;
    if (reply.ok === true) {
      storage.savedRevision = revision;
      storage.saved = true;
    } else {
      storage.error = reportedError(reply, "workbench_save_failed");
    }
    syncControls();
  }

  function openWorkbench(exchange = null, originControl = null, seedIfEmpty = false) {
    if (state.projectAction !== null || pendingAnnotation !== null) return;
    if (comparison?.origin === "workbench") {
      closeComparison();
      return;
    }
    workbench.notice = "";
    if (!workbench.open) {
      closeStandaloneTools();
      closeProjectSearch(false);
      closeActivity(false);
      closeOrganizer(false);
      closeDecoder(false);
      closeComparison(false);
      closeSettings(false);
      current().scrollTop = $("history-scroll").scrollTop;
      workbench.open = true;
      workbench.originControl = originControl;
    }
    const storage = workbench.storage;
    const seed = validProjectId(exchange?.id) ? { exchange, ifEmpty: seedIfEmpty } : null;
    if (storage.phase === "ready") seedWorkbenchDraft(seed);
    else {
      if (seed && (!storage.seed || !seedIfEmpty)) storage.seed = seed;
      if (storage.phase === "idle") void loadWorkbench();
    }
    syncControls();
    const control = storage.phase === "loading" ? $("workbench-back") : storage.phase === "failed" ? $("workbench-retry-load")
      : workbench.active ? $("workbench-origin") : $("workbench-empty");
    (control.disabled ? $("workbench-back") : control).focus();
  }

  function closeWorkbench(takeFocus = true) {
    if (!workbench.open) return;
    workbench.open = false;
    const { originControl: control, fromVariants } = workbench;
    workbench.originControl = null;
    workbench.fromVariants = false;
    if (comparison?.origin === "workbench") closeComparison(false);
    else syncControls();
    $("history-scroll").scrollTop = current().scrollTop;
    if (!takeFocus) return;
    if (fromVariants && !$("workspace-variants").disabled) openStandaloneTool("variants");
    else if (control && !control.disabled) control.focus({ preventScroll: true });
    else focusWorkspace({ preventScroll: true });
  }

  const variants = {
    open: false, selected: null, rendered: null, section: "saved", sourceId: null, sourceOrigin: "",
    sourceIssue: "", positions: [], prepared: null, planError: "variationsNoSource", planCount: 0,
    results: [], selectedResult: 0, selectedPreview: 0, followNewest: true,
    running: false, paused: false, cancelled: false,
    pendingAttempt: null, pendingDispatched: false, wake: null, runId: 0, outcome: "", deadlineTimer: null,
  };

  function resetVariants() {
    cancelVariations();
    clearTimeout(variants.deadlineTimer);
    variants.deadlineTimer = null;
    ++variants.runId;
    variants.running = variants.paused = variants.cancelled = false;
    variants.pendingAttempt = null;
    variants.selected = null;
    variants.rendered = null;
    variants.section = "saved";
    variants.sourceId = null;
    variants.sourceOrigin = "";
    variants.sourceIssue = "";
    variants.positions = [];
    variants.prepared = null;
    variants.planError = "variationsNoSource";
    variants.planCount = 0;
    variants.results = [];
    variants.selectedResult = variants.selectedPreview = 0;
    variants.followNewest = true;
    variants.outcome = "";
    $("variations-origin").value = $("variations-message").value = "";
    for (const set of document.querySelectorAll(".variations-set")) set.value = "";
    $("variations-mode").value = "sequential";
    $("variations-sync-host").checked = true;
    $("variants-list").replaceChildren();
  }

  function focusVariants(options = { preventScroll: true }) {
    if (variants.section === "run") {
      $(variants.running ? variants.cancelled ? "variants-run-tab" : "variations-cancel"
        : variants.sourceId ? "variations-message" : "variants-run-tab").focus(options);
      return;
    }
    const table = $("variants-table-scroll");
    const selected = table.hidden ? null : $("variants-list").querySelector('[aria-pressed="true"]');
    const retry = $("variants-load-retry");
    (selected ?? (retry.hidden || retry.disabled ? $("variants-status") : retry)).focus(options);
  }

  function openVariants() {
    variants.open = true;
    if (state.project && workbench.storage.phase === "idle") void loadWorkbench();
    else syncControls();
    focusVariants();
  }

  function seedVariations(draft) {
    const sourceId = replaySourceId(draft);
    if (!sourceId || !state.project || variants.running) return;
    let message = draft.requestText;
    if (draft.requestView === "hex") {
      try { message = rawEditableMessage(readHex(message)); }
      catch { message = null; }
    }
    variants.sourceId = sourceId;
    variants.sourceOrigin = draft.sourceOrigin;
    variants.sourceIssue = draft.headersIncomplete ? "workbenchHeadersIncomplete"
      : draft.incomplete ? "workbenchIncomplete" : typeof message !== "string" ? "variationsBinary" : "";
    variants.positions = [];
    variants.results = [];
    variants.selectedResult = variants.selectedPreview = 0;
    variants.followNewest = true;
    variants.outcome = "";
    $("variations-origin").value = draft.origin;
    $("variations-message").value = message ?? "";
    $("variations-sync-host").checked = true;
    variants.section = "run";
    openStandaloneTool("variants");
    updateVariationsPlan();
    $("variations-message").focus({ preventScroll: true });
  }

  function variationsPayloads() {
    return [...document.querySelectorAll(".variations-set")].map(field => {
      if (!field.value) return [];
      const lines = field.value.replaceAll("\r\n", "\n").split("\n");
      if (lines.at(-1) === "") lines.pop();
      return lines;
    });
  }

  function updateVariationsPlan() {
    variants.prepared = null;
    variants.planCount = 0;
    variants.planError = !variants.sourceId ? "variationsNoSource" : variants.sourceIssue || "";
    if (!variants.planError) {
      const proposed = window.wiresiftVariations.plan({
        origin: $("variations-origin").value, message: $("variations-message").value,
        positions: variants.positions, sets: variationsPayloads(), mode: $("variations-mode").value,
        hostReference: variants.sourceOrigin, syncHost: $("variations-sync-host").checked,
      });
      variants.planCount = proposed.count ?? 0;
      variants.planError = {
        invalid: variants.positions.length ? "variationsInvalidPosition" : "variationsNoPositions",
        overlap: "variationsOverlap", payloads: "variationsInvalidPayloads", limit: "variationsLimit",
      }[proposed.error] ?? "";
      if (!variants.planError) {
        const prepared = [];
        for (const item of proposed.cases) {
          const parsed = parseEditableRequest({ requestView: "raw", requestText: item.message });
          if (!replayOrigin(item.origin) || parsed.error) {
            variants.planError = replayOrigin(item.origin) ? parsed.error : "replay_invalid_destination";
            break;
          }
          prepared.push({ ...item, parsed });
        }
        if (!variants.planError) variants.prepared = prepared;
      }
    }
    renderVariations();
  }

  function renderVariationMarkers(field) {
    const control = $(field === "origin" ? "variations-origin" : "variations-message");
    const preview = $(`variations-marked-${field}`);
    const value = control.value;
    const marked = variants.positions.map((position, index) => ({ ...position, number: index + 1 }))
      .filter(position => position.field === field);
    const selected = document.activeElement === control && control.selectionStart !== control.selectionEnd
      ? { start: control.selectionStart, end: control.selectionEnd } : null;
    const boundaries = [...new Set([0, value.length, ...marked.flatMap(position => [position.start, position.end]),
      ...(selected ? [selected.start, selected.end] : [])])].sort((a, b) => a - b);
    const parts = [];
    for (let index = 0; index < boundaries.length; index++) {
      const start = boundaries[index];
      for (const position of marked.filter(item => item.start === start && item.end === start)) {
        const marker = node("mark", "│");
        marker.title = tr("variationsPositionNumber", { number: position.number });
        marker.dataset.position = String(position.number);
        parts.push(marker);
      }
      const end = boundaries[index + 1];
      if (end === undefined || end === start) continue;
      const text = value.slice(start, end);
      const position = marked.find(item => item.start <= start && end <= item.end);
      const current = selected && selected.start <= start && end <= selected.end;
      const segment = position ? node("mark", text) : current ? node("span", text) : document.createTextNode(text);
      if (position) {
        segment.title = tr("variationsPositionNumber", { number: position.number });
        segment.dataset.position = String(position.number);
      }
      if (current) segment.className = "variations-current-selection";
      parts.push(segment);
    }
    const top = preview.scrollTop;
    const left = preview.scrollLeft;
    preview.replaceChildren(...parts);
    preview.scrollTop = top;
    preview.scrollLeft = left;
  }

  function syncVariationMarkerScroll(field) {
    const control = $(field === "origin" ? "variations-origin" : "variations-message");
    const preview = $(`variations-marked-${field}`);
    const height = control.scrollHeight - control.clientHeight;
    const width = control.scrollWidth - control.clientWidth;
    preview.scrollTop = height > 0 ? control.scrollTop / height * Math.max(0, preview.scrollHeight - preview.clientHeight) : 0;
    preview.scrollLeft = width > 0 ? control.scrollLeft / width * Math.max(0, preview.scrollWidth - preview.clientWidth) : 0;
  }

  function revealVariationMarker(field, number) {
    const preview = $(`variations-marked-${field}`);
    preview.querySelector(`mark[data-position="${number}"]`)?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  function renderVariationsGlobalStatus() {
    const button = $("variations-global-status");
    button.hidden = !variants.running || variants.open;
    button.textContent = variants.running ? tr(variants.outcome || "variationsRunning", {
      done: humanNumber(variants.results.length), count: humanNumber(variants.planCount),
    }) : "";
  }

  function recordVariationResult(result) {
    variants.results.push(result);
    if (variants.followNewest) variants.selectedResult = variants.results.length - 1;
  }

  function selectVariationResult(index) {
    if (!variants.results[index]) return;
    variants.selectedResult = index;
    variants.followNewest = false;
    renderVariations();
  }

  function focusVariationResult(button) {
    button.focus({ preventScroll: true });
    button.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  function renderVariationResultRows() {
    const rows = $("variations-result-rows");
    if (rows.childElementCount > variants.results.length) rows.replaceChildren();
    for (let index = rows.childElementCount; index < variants.results.length; index++) {
      const row = node("tr");
      const button = node("button", String(index + 1), "row-button");
      button.type = "button";
      button.dataset.result = String(index);
      cell(row, "").append(button);
      for (let column = 0; column < 4; column++) cell(row, "");
      rows.append(row);
    }
    if (rows.dataset.locale !== state.locale || rows.dataset.count !== String(variants.results.length)) {
      rows.dataset.locale = state.locale;
      rows.dataset.count = String(variants.results.length);
      variants.results.forEach((result, index) => {
        const row = rows.children[index];
        const values = [result.payloads.filter(value => value !== null).join(" · "),
          result.error ? tr(result.error) : String(result.status),
          Number.isSafeInteger(result.bodyBytes) ? humanNumber(result.bodyBytes) : "—",
          result.durationMs === null ? "—" : `${humanNumber(result.durationMs)} ms`];
        values.forEach((value, column) => {
          const item = row.children[column + 1];
          item.textContent = item.title = value;
        });
      });
    }
    for (const button of rows.querySelectorAll("button[data-result]")) {
      button.setAttribute("aria-pressed", String(Number(button.dataset.result) === variants.selectedResult));
    }
  }

  function renderVariations() {
    renderVariationsGlobalStatus();
    $("variants-saved-view").hidden = variants.section !== "saved";
    $("variants-run-view").hidden = variants.section !== "run";
    $("variants-saved-tab").setAttribute("aria-pressed", String(variants.section === "saved"));
    $("variants-run-tab").setAttribute("aria-pressed", String(variants.section === "run"));
    $("variants-saved-tab").disabled = variants.running;
    renderVariationMarkers("origin");
    renderVariationMarkers("message");
    const source = $("variations-source");
    source.textContent = variants.sourceId
      ? tr("variationsSource", { id: variants.sourceId, origin: variants.sourceOrigin }) : tr("variationsNoSource");
    const positions = $("variations-positions");
    positions.replaceChildren(...variants.positions.map((position, index) => {
      const button = node("button", tr("variationsPosition", {
        number: index + 1, field: tr(position.field === "origin" ? "variationsTargetField" : "variationsRequestField"),
        text: (position.field === "origin" ? $("variations-origin") : $("variations-message")).value.slice(position.start, position.end) || "∅",
      }));
      button.type = "button";
      button.dataset.position = String(index);
      button.title = tr("variationsRemovePosition");
      button.disabled = variants.running;
      return button;
    }));
    const mode = $("variations-mode").value;
    const usedSets = mode === "sequential" || mode === "shared" ? 1 : variants.positions.length;
    for (const field of document.querySelectorAll(".variations-set")) {
      field.closest("label").hidden = Number(field.dataset.set) >= usedSets;
      field.disabled = variants.running;
    }
    for (const id of ["variations-origin", "variations-message", "variations-mode", "variations-mark-origin",
      "variations-mark-message", "variations-clear-positions"]) $(id).disabled = variants.running || !variants.sourceId;
    $("variations-sync-host").disabled = variants.running || !variants.sourceId;
    const planStatus = $("variations-plan-status");
    planStatus.dataset.error = String(Boolean(variants.planError));
    planStatus.textContent = variants.planError
      ? tr(variants.planError, { count: humanNumber(variants.planCount) })
      : tr("variationsCount", { count: humanNumber(variants.prepared.length) });
    const preview = $("variations-preview-case");
    const cases = variants.prepared ?? [];
    const signature = `${state.locale}:${cases.length}`;
    if (preview.dataset.signature !== signature) {
      preview.dataset.signature = signature;
      preview.replaceChildren(...cases.map((_, index) => {
        const option = node("option", tr("variationsCase", { number: humanNumber(index + 1) }));
        option.value = String(index);
        return option;
      }));
    }
    variants.selectedPreview = Math.min(variants.selectedPreview, Math.max(0, cases.length - 1));
    preview.value = String(variants.selectedPreview);
    preview.disabled = !cases.length;
    const selectedCase = cases[variants.selectedPreview];
    $("variations-preview-target").textContent = selectedCase?.origin ?? "";
    $("variations-preview-request").textContent = selectedCase?.message ?? "";
    $("variations-start").disabled = replayLocked() || !cases.length || !state.project;
    $("variations-pause").hidden = $("variations-cancel").hidden = !variants.running;
    $("variations-pause").textContent = tr(variants.paused ? "variationsResume" : "variationsPause");
    $("variations-pause").disabled = variants.cancelled;
    $("variations-cancel").disabled = variants.cancelled;
    const runStatus = $("variations-run-status");
    runStatus.textContent = variants.outcome ? tr(variants.outcome, {
      done: humanNumber(variants.results.length), count: humanNumber(variants.planCount),
    }) : "";
    runStatus.dataset.error = String(["variationsTimedOut", "variationsFailed"].includes(variants.outcome));
    renderVariationResultRows();
    const result = variants.results[variants.selectedResult];
    $("variations-result-request").textContent = result ? `${result.origin}\n${result.message}` : "";
    $("variations-result-response").textContent = result
      ? result.error ? tr(result.error) : result.response : "";
  }

  function markVariationPosition(field) {
    if (!variants.sourceId || variants.running || variants.positions.length >= window.wiresiftVariations.limits.positions) {
      variants.planError = "variationsPositionLimit";
      renderVariations();
      return;
    }
    const control = $(field === "origin" ? "variations-origin" : "variations-message");
    const position = { field, start: control.selectionStart, end: control.selectionEnd };
    if (variants.positions.some(other => other.field === field
        && (position.start < other.end && other.start < position.end
          || position.start === other.start && position.end === other.end))) {
      variants.planError = "variationsOverlap";
      renderVariations();
      return;
    }
    variants.positions.push(position);
    updateVariationsPlan();
    control.focus({ preventScroll: true });
    revealVariationMarker(field, variants.positions.length);
  }

  function cancelVariations(reason = "variationsCancelling") {
    if (!variants.running) return;
    variants.cancelled = true;
    variants.outcome = reason;
    variants.wake?.();
    if (variants.pendingAttempt && variants.pendingDispatched) {
      void callNative({ action: "cancelReplay", attempt: variants.pendingAttempt });
    }
    renderVariations();
  }

  function waitVariations(ms) {
    return new Promise(resolve => {
      const timer = setTimeout(() => { variants.wake = null; resolve(); }, ms);
      variants.wake = () => { clearTimeout(timer); variants.wake = null; resolve(); };
    });
  }

  function approveVariationsTargets(cases) {
    const dialog = $("variations-target-dialog");
    $("variations-target-summary").textContent = cases.map((item, index) => {
      const host = item.parsed.headers.find(([name]) => name.toLowerCase() === "host")?.[1] ?? "—";
      return `${index + 1}. ${item.parsed.method} ${item.origin}${item.parsed.path} · Host: ${host}`;
    }).join("\n");
    return new Promise(resolve => {
      dialog.addEventListener("close", () => resolve(dialog.returnValue === "send"), { once: true });
      dialog.returnValue = "";
      dialog.showModal();
    });
  }

  async function runVariations() {
    if (variants.running || replayLocked() || !variants.prepared?.length || !state.project) return;
    const cases = variants.prepared;
    const sourceId = variants.sourceId;
    const project = state.project;
    if (cases.some(item => item.origin !== variants.sourceOrigin) && !await approveVariationsTargets(cases)) return;
    if (variants.running || replayLocked() || variants.prepared !== cases || state.project !== project) return;
    variants.results = [];
    variants.selectedResult = 0;
    variants.followNewest = true;
    variants.running = true;
    variants.cancelled = variants.paused = false;
    variants.outcome = "variationsRunning";
    const runId = ++variants.runId;
    const deadline = Date.now() + 120000;
    variants.deadlineTimer = setTimeout(() => {
      if (variants.runId === runId) cancelVariations("variationsTimedOut");
    }, 120000);
    syncControls();
    for (const item of cases) {
      if (variants.cancelled || variants.runId !== runId || state.project !== project) break;
      if (Date.now() >= deadline) { variants.outcome = "variationsTimedOut"; break; }
      while (variants.paused && !variants.cancelled && Date.now() < deadline) {
        await waitVariations(Math.min(10000, Math.max(1, deadline - Date.now())));
      }
      if (Date.now() >= deadline) { variants.outcome = "variationsTimedOut"; break; }
      if (variants.cancelled || variants.runId !== runId || state.project !== project) break;
      const attempt = String(++replayAttempt);
      variants.pendingAttempt = attempt;
      variants.pendingDispatched = false;
      const started = Date.now();
      const parsed = item.parsed;
      const reply = await send({
        action: "replay", id: sourceId, attempt, origin: item.origin, method: parsed.method,
        path: parsed.path, contentType: "", headers: parsed.headers, bodyBase64: btoa(byteString(parsed.body)),
      }, () => {
        if (variants.cancelled || variants.runId !== runId || state.project !== project) return false;
        variants.pendingDispatched = true;
        return true;
      });
      const dispatched = variants.pendingDispatched;
      variants.pendingAttempt = null;
      variants.pendingDispatched = false;
      if (variants.runId !== runId || state.project !== project) break;
      if (variants.cancelled && !dispatched) break;
      const bytes = reply.ok === true ? recordedBodyBytes(reply) : null;
      const error = bytes === null || !Number.isInteger(reply.status) || !Array.isArray(reply.headers)
        ? reportedError(reply, "replay_failed") : "";
      const response = error ? "" : [
        ["HTTP/1.1", reply.status, literal(reply.reason)].join(" ").trimEnd(),
        ...reply.headers.slice(0, headerLimit).map(header => `${literal(header?.name)}: ${literal(header?.value)}`),
        "", showBytes(bytes).value, reply.previewTruncated === true ? tr("workbenchResponseTruncated") : "",
      ].join("\n");
      recordVariationResult({ ...item, status: reply.status, bodyBytes: reply.bodyBytes,
        durationMs: Number.isFinite(reply.durationMs) ? reply.durationMs : null,
        error, response });
      variants.outcome = variants.outcome === "variationsTimedOut" ? "variationsTimedOut"
        : variants.cancelled ? "variationsCancelling" : variants.paused ? "variationsPaused" : "variationsRunning";
      renderVariations();
      const remaining = 250 - (Date.now() - started);
      if (remaining > 0 && !variants.cancelled) await waitVariations(remaining);
    }
    if (variants.runId === runId) {
      clearTimeout(variants.deadlineTimer);
      variants.deadlineTimer = null;
      variants.running = false;
      variants.paused = false;
      variants.pendingAttempt = null;
      variants.outcome = variants.outcome === "variationsTimedOut" ? "variationsTimedOut"
        : variants.cancelled ? "variationsCancelled" : "variationsFinished";
      renderVariations();
      syncControls();
    }
  }

  function closeVariants(takeFocus = true) {
    if (!variants.open) return;
    variants.open = false;
    if (comparison?.origin === "variants") closeComparison(false);
    else syncControls();
    if (takeFocus) focusWorkspace({ preventScroll: true });
  }

  function variantBodySize(draft) {
    const parts = editableMessageParts(draft);
    if (parts.error) return tr("variantsInvalidBody");
    if (draft.incomplete && !parts.body.length) return tr("inspectorUnavailableValue");
    const size = bodySize(parts.body.length);
    return draft.incomplete ? tr("variantsPartialBody", { size }) : size;
  }

  function renderVariants() {
    if (!variants.open || comparison?.origin === "variants") return;
    renderVariations();
    const list = $("variants-list");
    const { phase, error, revision } = workbench.storage;
    const previousFocus = document.activeElement;
    const rendered = variants.rendered;
    if (rendered?.drafts !== workbench.drafts || rendered.revision !== revision || rendered.locale !== state.locale) {
      variants.rendered = { drafts: workbench.drafts, revision, locale: state.locale };
      const drafts = [...workbench.drafts.values()].filter(draft => isWorkbenchVariantId(draft.id));
      if (!drafts.some(draft => draft.id === variants.selected)) variants.selected = drafts[0]?.id ?? null;
      const elements = drafts.map(draft => {
        const row = node("tr");
        const name = workbenchDraftLabel(draft);
        const button = node("button", name, "row-button");
        button.type = "button";
        button.dataset.variantId = draft.id;
        button.title = name;
        cell(row, "").append(button);
        cell(row, `#${draft.sourceId}`);
        const request = parseEditableRequest(draft);
        cell(row, request.method || "—");
        cell(row, request.path || "—");
        cell(row, variantBodySize(draft));
        return row;
      });
      list.replaceChildren(...elements);
    }
    for (const button of list.querySelectorAll("button")) {
      const selected = button.dataset.variantId === variants.selected;
      button.closest("tr").dataset.selected = String(selected);
      button.setAttribute("aria-pressed", String(selected));
      button.tabIndex = selected ? 0 : -1;
    }

    const status = $("variants-status");
    const retry = $("variants-load-retry");
    const showingDrafts = phase === "ready" && list.childElementCount > 0;
    $("variants-table-scroll").hidden = $("variants-actions").hidden = !showingDrafts;
    retry.hidden = phase !== "failed";
    retry.disabled = replayLocked();
    $("variants-open-workbench").disabled = !showingDrafts || replayLocked() || Boolean(workbench.pending);
    $("variants-compare").disabled = !showingDrafts || workspaceLocked() || Boolean(workbench.pending);
    status.dataset.error = String(phase === "failed");
    const key = !state.project ? "variantsProjectRequired" : phase === "failed" ? error
      : phase !== "ready" ? "workbenchStorageLoading" : showingDrafts ? "variantsOffline" : "variantsEmpty";
    const message = tr(key);
    if (status.textContent !== message) status.textContent = message;
    const lostRow = previousFocus?.matches("button[data-variant-id]") && (!showingDrafts || !list.contains(previousFocus));
    if (lostRow || (previousFocus === retry && retry.hidden) || (previousFocus === status && showingDrafts)) focusVariants();
  }

  function bindVariantsEvents() {
    $("variants-saved-tab").addEventListener("click", () => { variants.section = "saved"; renderVariants(); });
    $("variants-run-tab").addEventListener("click", () => { variants.section = "run"; renderVariants(); });
    for (const id of ["variations-origin", "variations-message"]) {
      $(id).addEventListener("input", () => {
        variants.positions = [];
        updateVariationsPlan();
      });
    }
    $("variations-mode").addEventListener("change", updateVariationsPlan);
    $("variations-sync-host").addEventListener("change", updateVariationsPlan);
    for (const field of document.querySelectorAll(".variations-set")) field.addEventListener("input", updateVariationsPlan);
    for (const field of ["origin", "message"]) {
      const control = $(field === "origin" ? "variations-origin" : "variations-message");
      for (const event of ["select", "keyup", "mouseup", "focus"]) {
        control.addEventListener(event, () => {
          renderVariationMarkers(field);
          syncVariationMarkerScroll(field);
        });
      }
      control.addEventListener("scroll", () => syncVariationMarkerScroll(field));
    }
    document.addEventListener("selectionchange", () => {
      if (document.activeElement === $("variations-origin")) renderVariationMarkers("origin");
      if (document.activeElement === $("variations-message")) renderVariationMarkers("message");
    });
    $("variations-mark-origin").addEventListener("click", () => markVariationPosition("origin"));
    $("variations-mark-message").addEventListener("click", () => markVariationPosition("message"));
    $("variations-clear-positions").addEventListener("click", () => {
      variants.positions = [];
      updateVariationsPlan();
    });
    $("variations-positions").addEventListener("click", event => {
      const button = event.target.closest("button[data-position]");
      if (!button || variants.running) return;
      variants.positions.splice(Number(button.dataset.position), 1);
      updateVariationsPlan();
    });
    $("variations-preview-case").addEventListener("change", event => {
      variants.selectedPreview = Number(event.currentTarget.value);
      renderVariations();
    });
    $("variations-start").addEventListener("click", () => void runVariations());
    $("variations-pause").addEventListener("click", () => {
      if (!variants.running || variants.cancelled) return;
      variants.paused = !variants.paused;
      if (!variants.paused) variants.wake?.();
      variants.outcome = variants.paused ? "variationsPaused" : "variationsRunning";
      renderVariations();
    });
    $("variations-cancel").addEventListener("click", () => cancelVariations());
    $("variations-result-rows").addEventListener("click", event => {
      const button = event.target.closest("button[data-result]");
      if (!button) return;
      selectVariationResult(Number(button.dataset.result));
    });
    $("variations-result-rows").addEventListener("focusin", event => {
      const button = event.target.closest("button[data-result]");
      if (button) selectVariationResult(Number(button.dataset.result));
    });
    $("variations-result-rows").addEventListener("keydown", event => {
      const button = reportRowNeighbor(event, "data-result");
      if (!button) return;
      focusVariationResult(button);
    });
    const list = $("variants-list");
    const select = id => {
      variants.selected = id;
      renderVariants();
      focusVariants({ preventScroll: false });
    };
    list.addEventListener("click", event => {
      const button = event.target.closest("tr")?.querySelector("button[data-variant-id]");
      if (button) select(button.dataset.variantId);
    });
    list.addEventListener("keydown", event => {
      const button = reportRowNeighbor(event, "data-variant-id");
      if (button) select(button.dataset.variantId);
    });
    $("variants-load-retry").addEventListener("click", () => void loadWorkbench());
    $("variants-open-workbench").addEventListener("click", event => {
      const id = variants.selected;
      if (!variants.open || event.currentTarget.disabled || !workbench.drafts.has(id)) return;
      if (workbench.active !== id) {
        workbench.active = id;
        workbenchChanged();
      }
      openWorkbench(null, event.currentTarget);
      workbench.fromVariants = true;
      syncControls();
    });
    $("variants-compare").addEventListener("click", event => {
      const draft = workbench.drafts.get(variants.selected);
      if (variants.open && !event.currentTarget.disabled && draft) void openVariantComparison(draft);
    });
  }

  bindVariantsEvents();

  function approveWorkbenchDestination() {
    const dialog = $("workbench-credential-dialog");
    return new Promise(resolve => {
      dialog.addEventListener("close", () => resolve(dialog.returnValue === "send"), { once: true });
      dialog.returnValue = "";
      dialog.showModal();
      $("workbench-credential-cancel").focus();
    });
  }

  async function sendReplay() {
    const draft = workbench.drafts.get(workbench.active);
    const sourceId = replaySourceId(draft);
    if (!draft || !sourceId || draft.incomplete || draft.headersIncomplete
        || workbench.pending || workbench.approving || replayLocked()) return;
    workbench.notice = "";
    draft.localOutcome = "";
    const origin = draft.origin;
    const parsed = parseEditableRequest(draft);
    draft.error = !replayOrigin(origin) ? "replay_invalid_destination" : parsed.error;
    if (draft.error) {
      renderWorkbench();
      return;
    }
    const request = workbenchEditor(draft);
    if (origin !== draft.sourceOrigin) {
      workbench.approving = true;
      syncControls();
      const approved = await approveWorkbenchDestination();
      workbench.approving = false;
      syncControls();
      if (!approved) return;
      if (!workbench.open || replayLocked() || workbench.drafts.get(workbench.active) !== draft || draft.origin !== origin
          || draft.requestText !== request.requestText || draft.requestView !== request.requestView) return;
    }
    const attempt = String(++replayAttempt);
    const pending = { attempt, draft, dispatched: false, cancelState: "" };
    workbench.pending = pending;
    syncControls();
    const result = await send({
      action: "replay", id: sourceId, attempt, origin, method: parsed.method, path: parsed.path,
      contentType: "", headers: parsed.headers, bodyBase64: btoa(byteString(parsed.body)),
    }, () => {
      if (workbench.pending !== pending || pending.cancelState === "requested" || replayEnvironmentLocked()) return false;
      pending.dispatched = true;
      return true;
    });
    if (workbench.pending !== pending) return;
    workbench.pending = null;
    if (!pending.dispatched) {
      draft.localOutcome = pending.cancelState === "requested" ? "workbenchCancelledBeforeSend" : "";
      syncControls();
      return;
    }
    const bytes = result.ok === true ? recordedBodyBytes(result) : null;
    const entry = { request, response: null, error: "" };
    if (bytes === null || !Number.isInteger(result.status) || !Array.isArray(result.headers)) {
      entry.error = reportedError(result, "replay_failed");
    } else {
      const statusLine = ["HTTP/1.1", result.status, literal(result.reason)].join(" ").trimEnd();
      const headers = result.headers.slice(0, headerLimit).map(header => literal(header?.name) + ": " + literal(header?.value));
      entry.response = {
        head: [statusLine, ...headers].join("\n"), body: showBytes(bytes),
        status: result.status, durationMs: result.durationMs, bodyBytes: result.bodyBytes,
        truncated: result.previewTruncated === true || bytes.length < result.bodyBytes,
      };
      draft.responseView = entry.response.body.format === "hex" ? "hex" : "raw";
    }
    if (draft.history.length === replayHistoryLimit) draft.history.shift();
    draft.history.push(entry);
    draft.historyIndex = draft.history.length - 1;
    workbenchChanged();
    syncControls();
  }

  async function cancelReplay() {
    const pending = workbench.pending;
    if (!pending || pending.draft.id !== workbench.active || pending.cancelState === "requested") return;
    pending.cancelState = "requested";
    syncControls();
    if (!pending.dispatched) {
      const queued = bridgeQueue.get("replay");
      if (queued?.data.attempt === pending.attempt) {
        bridgeQueue.delete("replay");
        queued.resolve({ ok: false, error: "replay_cancelled" });
      }
      return;
    }
    const result = await callNative({ action: "cancelReplay", attempt: pending.attempt });
    if (workbench.pending === pending && result.ok !== true) {
      pending.cancelState = "missed";
      syncControls();
    }
  }

  function valuesList(rows, className = "inspector-values") {
    const list = node("dl", "", className);
    for (const row of rows) {
      const entry = node("div", "", "inspector-value");
      const name = node("dt");
      name.append(row.name ? node("code", row.name) : node("span", tr("inspectorEmptyValue")));
      const value = node("dd");
      if (row.value) value.append(node("code", row.value));
      else value.append(node("span", tr(row.value === null ? "inspectorNoValue" : "inspectorEmptyValue"), "muted"));
      if (row.decode === "invalid") value.append(node("p", tr("inspectorInvalidEncoding"), "inspector-notice"));
      if (typeof row.rawName === "string" && (row.rawName !== row.name || row.rawValue !== row.value)) {
        const source = node("details", "", "inspector-source");
        const raw = row.rawValue === null ? row.rawName : `${row.rawName}=${literal(row.rawValue)}`;
        source.append(node("summary", tr("inspectorRecordedField")), node("code", raw));
        value.append(source);
      }
      if (Array.isArray(row.attributes) && row.attributes.length) {
        const attributes = valuesList(row.attributes, "inspector-values inspector-cookie-attributes");
        attributes.setAttribute("aria-label", tr("inspectorCookieAttributes"));
        value.append(attributes);
      }
      entry.append(name, value);
      list.append(entry);
    }
    return list;
  }

  function detailGroup(key, title, rows, { opened = false, counted = true, notices = [] } = {}) {
    const group = node("details", "", "inspector-group");
    group.dataset.inspectorGroup = key;
    group.open = opened;
    const summary = node("summary", tr(title));
    if (counted) {
      const partial = notices.includes("inspectorLimited");
      const count = node("span", partial && !rows.length ? "…" : humanNumber(rows.length), "inspector-count");
      if (partial) {
        if (rows.length) count.append("…");
        count.title = tr("inspectorLimited");
      }
      summary.append(" ", count);
    }
    group.append(summary);
    for (const notice of notices) {
      const neutral = ["inspectorNoFields", "inspectorNotForm", "noHeaders"].includes(notice);
      group.append(node("p", tr(notice), neutral ? "empty" : "inspector-notice"));
    }
    if (rows.length) group.append(valuesList(rows));
    return group;
  }

  function inspectorFields(key, title, fields, headersOmitted = false) {
    const rows = Array.isArray(fields?.rows) ? fields.rows : [];
    const noticesByState = {
      not_form: "inspectorNotForm",
      incomplete: key === "form" ? "inspectorIncompleteForm" : "inspectorIncompleteTarget",
      unsupported: "inspectorUnsupportedForm",
      unavailable: headersOmitted ? "headersOmitted" : "inspectorUnavailable",
    };
    const known = fields?.state === "parsed";
    const notices = known ? [] : [noticesByState[fields?.state] || "inspectorUnavailable"];
    if (known && fields.truncated === true) notices.push("inspectorLimited");
    if (known && !rows.length && !notices.length) notices.push("inspectorNoFields");
    return detailGroup(key, title, rows, { counted: known || rows.length > 0, notices });
  }

  function showDetailView(view) {
    if (view === detailView) return;
    detailView = view;
    $("details-fields").hidden = view !== "inspector";
    $("details-notes").hidden = view !== "notes";
    for (const button of document.querySelectorAll("[data-inspector-view]")) {
      button.setAttribute("aria-pressed", String(button.dataset.inspectorView === view));
    }
    $("details-content").scrollTop = 0;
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
    const empty = $("annotation-empty");
    empty.hidden = Boolean(draft) || !$("annotation-unavailable").hidden;
    empty.textContent = tr(current().readingMessage ? "messageInProgress" : "chooseExchange");
    if (reopenDraft) {
      showDetailView("notes");
      editor.open = true;
    }
    syncAnnotationControls();
  }

  function renderDetails() {
    renderAnnotation();
    const panel = $("details-fields");
    const { message, readingMessage } = current();
    const empty = readingMessage ? "messageInProgress" : "chooseExchange";
    if (renderedDetails?.message === message && renderedDetails.locale === state.locale && renderedDetails.empty === empty) return;
    renderedDetails = { message, locale: state.locale, empty };
    for (const group of panel.querySelectorAll("[data-inspector-group]")) {
      inspectorExpansion.set(group.dataset.inspectorGroup, group.open);
    }
    if (!message) {
      panel.replaceChildren(node("p", tr(empty), "empty"));
      return;
    }
    const focusedGroup = panel.contains(document.activeElement)
      ? document.activeElement.closest("[data-inspector-group]")?.dataset.inspectorGroup : null;
    const fields = message.details;
    const attrs = fields?.attributes;
    const attributes = [
      [tr("method"), literal(attrs?.method) || literal(message.method) || "—"],
      [tr("path"), literal(attrs?.path) || tr("inspectorUnavailableValue")],
      [tr("inspectorScheme"), literal(attrs?.scheme) || tr("inspectorUnavailableValue")],
      [tr("inspectorHttpVersion"), literal(attrs?.httpVersion) || tr("inspectorUnavailableValue")],
    ].map(([name, value]) => ({ name, value }));
    const groups = [
      detailGroup("attributes", "inspectorRequestAttributes", attributes, {
        opened: true, notices: attrs?.truncated === true ? ["inspectorLimited"] : [],
      }),
      inspectorFields("query", "inspectorQuery", fields?.query),
      inspectorFields("form", "inspectorForm", fields?.form, message.request.headersOmitted === true),
      inspectorFields("requestCookies", "inspectorRequestCookies", fields?.requestCookies, message.request.headersOmitted === true),
      inspectorFields("responseCookies", "inspectorResponseCookies", fields?.responseCookies, message.response.headersOmitted === true),
    ];
    const source = fields?.provenance;
    if (source?.source === "har") {
      const provenance = [
        { name: tr("harFile"), value: literal(source.name) },
        { name: tr("harIndex"), value: humanNumber(source.index) },
      ];
      if (source.durationKnown === false) provenance.push({ name: tr("duration"), value: tr("inspectorUnavailableValue") });
      groups.unshift(detailGroup("provenance", "harSource", provenance, { counted: false }));
    }
    for (const side of sideNames) {
      const headers = Array.isArray(message[side].headers) ? message[side].headers : [];
      const omitted = message[side].headersOmitted === true;
      const limited = message[side].headersTruncated === true || headers.length > headerLimit;
      const items = headers.slice(0, headerLimit).map(entry => ({ name: literal(entry?.name), value: literal(entry?.value) }));
      groups.push(detailGroup(`${side}Headers`, `${side}Headers`, items, {
        counted: !omitted,
        notices: omitted ? ["headersOmitted"] : limited ? ["inspectorLimited"] : headers.length ? [] : ["noHeaders"],
      }));
    }
    for (const group of groups) {
      group.open = inspectorExpansion.get(group.dataset.inspectorGroup) ?? group.open;
    }
    panel.replaceChildren(...groups);
    groups.find(group => group.dataset.inspectorGroup === focusedGroup)?.querySelector("summary").focus({ preventScroll: true });
  }

  function renderMessages() {
    for (const side of sideNames) renderMessage(side);
    renderDetails();
  }

  function renderEvidence() {
    const active = current();
    if (evidence && (!state.project || active !== evidence.space || active.selected !== evidence.id)) evidence = null;
    const locked = workspaceLocked();
    const open = $("evidence-open");
    open.disabled = !state.project || !active.message || locked;
    open.title = captureLocked() ? tr("evidenceCaptureLocked") : "";
    $("evidence-panel").hidden = !evidence;
    $("message-area").hidden = Boolean(evidence || har);
    if (!evidence) {
      $("evidence-document").textContent = "";
      return;
    }

    $("evidence-exchange").textContent = tr("evidenceExchange", { id: evidence.id });
    $("evidence-format").disabled = locked;
    $("evidence-format").value = evidence.format;
    $("evidence-close").disabled = evidence.saving;
    $("evidence-save").disabled = locked || !evidence.preview;
    const retry = $("evidence-retry");
    retry.hidden = evidence.loading || Boolean(evidence.preview);
    retry.disabled = locked;
    const status = $("evidence-status");
    const key = evidence.saving ? "evidenceSaving" : evidence.loading ? "evidenceLoading"
      : captureLocked() ? "evidenceCaptureLocked" : evidence.status;
    status.dataset.error = String(errorCodes.has(key));
    const text = key ? tr(key) : "";
    if (status.textContent !== text) status.textContent = text;
    const document = $("evidence-document");
    const preview = evidence.preview?.document ?? "";
    if (document.textContent !== preview) document.textContent = preview;
    $("evidence-panel").setAttribute("aria-busy", String(evidence.loading || evidence.saving));
  }

  function openEvidence() {
    if ($("evidence-open").disabled || !current().selected) return;
    evidence = { space: current(), id: current().selected, format: "har", preview: null, request: 0,
      loading: false, saving: false, status: "" };
    void loadEvidence();
    $("evidence-format").focus({ preventScroll: true });
  }

  function closeEvidence() {
    if (!evidence || evidence.saving) return;
    evidence = null;
    renderEvidence();
    const origin = $("evidence-open");
    if (!origin.disabled) origin.focus({ preventScroll: true });
    else focusWorkspace({ preventScroll: true });
  }

  async function loadEvidence() {
    if (!evidence || workspaceLocked()) return;
    const view = evidence;
    const { id, format } = view;
    const request = ++view.request;
    view.preview = null;
    view.loading = true;
    view.status = "";
    renderEvidence();
    const currentRequest = () => evidence === view && view.request === request && !captureLocked();
    const result = await send({ action: "evidencePreview", id, format }, currentRequest);
    if (evidence !== view || view.request !== request) return;
    view.loading = false;
    const document = literal(result.document);
    const digest = literal(result.digest);
    if (currentRequest() && result.ok === true && result.id === id && result.format === format
        && evidenceDigest.test(digest) && document && utf8Encoder.encode(document).length <= evidenceDocumentLimit) {
      view.preview = { document, digest };
    } else {
      view.status = reportedError(result, "evidence_preview_failed");
    }
    renderEvidence();
  }

  async function saveEvidence() {
    if (!evidence?.preview || workspaceLocked()) return;
    const view = evidence;
    const { id, format, preview: { digest } } = view;
    view.saving = true;
    view.status = "";
    syncControls();
    const result = await send({ action: "evidenceSave", id, format, digest, locale: state.locale }, () => evidence === view);
    if (evidence !== view) return;
    view.saving = false;
    if (result.ok === true && result.cancelled === true) view.status = "";
    else if (result.ok === true && result.id === id && result.format === format && result.digest === digest) {
      view.status = "evidenceSaved";
    } else {
      view.status = reportedError(result, "evidence_save_unconfirmed");
      if (view.status === "evidence_changed") view.preview = null;
    }
    syncControls();
    if (document.activeElement === document.body) {
      $(view.preview ? "evidence-save" : "evidence-retry").focus({ preventScroll: true });
    }
  }

  function usableHAR(result) {
    if (result.ok !== true || !evidenceDigest.test(literal(result.digest))
        || !literal(result.name) || result.name.length > 1024 || !Array.isArray(result.rows)
        || result.rows.length > harEntryLimit || !Number.isSafeInteger(result.omittedCount) || result.omittedCount < 0) return false;
    const indexes = new Set();
    return result.rows.every(row => {
      if (!row || !Number.isInteger(row.index) || row.index < 1 || row.index > harEntryLimit || indexes.has(row.index)
          || !literal(row.method) || row.method.length > 128 || !literal(row.url) || row.url.length > 4096
          || !Number.isInteger(row.status) || row.status < 100 || row.status > 599
          || typeof row.requestIncomplete !== "boolean" || typeof row.responseIncomplete !== "boolean") return false;
      indexes.add(row.index);
      return true;
    });
  }

  function renderHARRows() {
    const list = document.createDocumentFragment();
    for (const row of har?.archive?.rows ?? []) {
      const trNode = node("tr");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.dataset.harIndex = String(row.index);
      checkbox.checked = har.included.has(row.index);
      checkbox.setAttribute("aria-label", tr("harIncludeRow", { index: humanNumber(row.index) }));
      cell(trNode, "").append(checkbox);
      cell(trNode, humanNumber(row.index));
      cell(trNode, row.method);
      cell(trNode, row.url);
      cell(trNode, String(row.status));
      const partial = row.requestIncomplete ? (row.responseIncomplete ? "harBothPartial" : "harRequestPartial")
        : row.responseIncomplete ? "harResponsePartial" : "harComplete";
      cell(trNode, tr(partial), partial === "harComplete" ? "muted" : "status-warn");
      list.append(trNode);
    }
    $("har-rows").replaceChildren(list);
  }

  function syncHARControls() {
    const locked = workspaceLocked();
    const open = $("har-open");
    open.disabled = !state.project || state.view !== "proxy" || locked;
    open.setAttribute("aria-expanded", String(Boolean(har)));
    open.title = captureLocked() ? tr("harCaptureLocked") : "";
    $("har-panel").hidden = !har;
    if (!har) return;
    const archive = har.archive;
    const length = archive?.rows.length ?? 0;
    const count = har.included.size;
    const ready = Boolean(length);
    $("har-name").textContent = archive?.name ?? "";
    $("har-name").title = archive?.name ?? "";
    $("har-close").disabled = harBusy();
    $("har-choose").disabled = locked;
    $("har-table-scroll").hidden = !ready;
    for (const id of ["har-select-all", "har-clear", "har-commit"]) $(id).hidden = !ready;
    $("har-select-all").disabled = locked || count === length;
    $("har-clear").disabled = locked || count === 0;
    $("har-commit").disabled = locked || count === 0;
    for (const input of $("har-rows").querySelectorAll("[data-har-index]")) {
      input.checked = har.included.has(Number(input.dataset.harIndex));
      input.disabled = locked;
    }
    $("har-selection").textContent = archive ? tr("harSelected", {
      count: humanNumber(count), total: humanNumber(length), omitted: humanNumber(archive.omittedCount),
    }) : "";
    const status = $("har-status");
    const key = har.pending || har.status || (archive && !ready ? "harNoEntries" : "");
    status.dataset.error = String(errorCodes.has(key));
    const message = key ? tr(key, har.counts ?? {}) : "";
    if (status.textContent !== message) status.textContent = message;
    $("har-panel").setAttribute("aria-busy", String(harBusy()));
  }

  function closeHAR(takeFocus = true) {
    if (!har || harBusy()) return;
    har = null;
    renderHARRows();
    syncControls();
    if (takeFocus && !$("har-open").disabled) $("har-open").focus({ preventScroll: true });
  }

  async function pickHAR({ returnOnCancel = false } = {}) {
    if (!har || workspaceLocked()) return;
    const review = har;
    review.archive = null;
    review.included.clear();
    review.pending = "harReading";
    review.status = "";
    renderHARRows();
    syncControls();
    const result = await send({ action: "harPreview", locale: state.locale }, () => har === review);
    if (har !== review) return;
    review.pending = "";
    if (result.ok === true && result.cancelled === true) {
      if (returnOnCancel) {
        closeHAR();
        return;
      }
    } else if (usableHAR(result)) {
      review.archive = result;
      review.included = new Set(result.rows.map(row => row.index));
      renderHARRows();
    } else {
      review.status = reportedError(result, "har_import_failed");
    }
    syncControls();
    (review.included.size ? $("har-commit") : $("har-choose")).focus({ preventScroll: true });
  }

  async function importHAR() {
    if (!har?.archive || har.included.size === 0 || workspaceLocked()) return;
    const review = har;
    const payload = {
      action: "harImport", digest: review.archive.digest, entries: Array.from(review.included).sort((a, b) => a - b),
    };
    review.pending = "harImporting";
    review.status = "";
    syncControls();
    const result = await send(payload, () => har === review);
    if (har !== review) return;
    review.pending = "";
    const confirmed = result.ok === true && Number.isSafeInteger(result.imported) && result.imported >= 0
      && Number.isSafeInteger(result.duplicates) && result.duplicates >= 0
      && result.imported + result.duplicates === payload.entries.length;
    if (result.ok === true && !confirmed) {
      dropChangedProject("har_import_unconfirmed", { importFailed: true });
      return;
    }
    review.status = confirmed ? "harImported" : reportedError(result, "har_import_failed");
    activity.lastImport = { status: review.status, imported: result.imported, duplicates: result.duplicates };
    if (confirmed) {
      review.counts = { imported: humanNumber(result.imported), duplicates: humanNumber(result.duplicates) };
      target.loaded = false;
    }
    if (confirmed || review.status === "har_source_changed") {
      review.archive = null;
      review.included.clear();
      renderHARRows();
    }
    syncControls();
    if (!activity.open) ($(review.archive ? "har-commit" : "har-close")).focus({ preventScroll: true });
    if (confirmed && result.imported > 0) {
      await readPage(proxy, [null], proxy.query, { preserveSelection: true });
    }
  }

  function apiState(open = false) {
    return { open, initialized: false, pending: false, result: null, inputs: null, error: "", record: null };
  }

  function openAPI() {
    if (state.view !== "target" || api.pending || review.pending || mapCompare.pending || resourceAnalysis.report?.saving) return;
    clearResourceAnalysis();
    if (!api.initialized) {
      $("api-origin").value = resources.items.get(resources.selected)?.origin ?? "";
      api.initialized = true;
    }
    scope.open = false;
    review.open = mapCompare.open = false;
    api.open = true;
    renderAPI();
    syncControls();
  }

  function apiInputs() {
    return { origin: $("api-origin").value.trim(), prefix: $("api-prefix").value.trim() };
  }

  function validAPIReply(result) {
    const nonnegative = value => Number.isSafeInteger(value) && value >= 0;
    return result.ok === true && evidenceDigest.test(literal(result.digest))
      && typeof result.name === "string" && result.name && result.name.length <= 1024
      && typeof result.version === "string" && result.version && result.version.length <= 128
      && typeof result.origin === "string" && result.origin.length <= 1024
      && typeof result.prefix === "string" && result.prefix.length <= 1024
      && nonnegative(result.observedOmitted) && nonnegative(result.operationsOmitted)
      && typeof result.capped === "boolean" && Array.isArray(result.rows) && result.rows.length <= apiResultLimit
      && result.rows.every(row => row && literal(row.method) && row.method.length <= 128
        && literal(row.path).startsWith("/") && row.path.length <= 4096 && apiCoverageLabels.has(row.state)
        && nonnegative(row.count) && row.count <= 1000 && (row.id === null || validProjectId(row.id)));
  }

  function renderSavedExchange(tool, record) {
    $(`${tool}-record`).hidden = !record;
    $(`${tool}-panel`).dataset.record = String(Boolean(record));
    if (!record) {
      for (const side of sideNames) $(`${tool}-${side}-message`).textContent = "";
      return;
    }
    $(`${tool}-record-title`).textContent = tr("evidenceExchange", { id: record.id });
    const error = $(`${tool}-record-error`);
    error.hidden = !record.error;
    error.textContent = record.error ? tr(record.error) : "";
    for (const side of sideNames) {
      const message = record.message?.[side];
      renderPreview(`${tool}-${side}`, message, "raw", record.error ? "emptyMessage" : "messageInProgress", message?.archive);
    }
  }

  async function loadSavedExchange(record, isCurrent, render, mayDispatch = isCurrent) {
    const result = await send({ action: "message", id: record.id }, mayDispatch);
    if (!isCurrent()) return;
    if (usableMessage(result, record.id)) record.message = result;
    else record.error = reportedError(result, "not_found");
    render();
  }

  function projectSearchState(open = false) {
    return { open, page: null, cursors: [null], attempt: null, record: null, notice: "" };
  }

  function projectSearchOptions() {
    return {
      query: $("project-search-query").value,
      location: $("project-search-location").value,
      caseSensitive: $("project-search-case").checked,
      scopeOnly: $("project-search-scope").checked,
    };
  }

  function projectSearchCannotRead() {
    return !state.project || workspaceLocked();
  }

  function projectSearchableQuery(query) {
    return query.trim() !== "" && !query.includes("\0") && utf8Encoder.encode(query).length <= projectSearchQueryBytes;
  }

  function validProjectSearchReply(reply, before, location) {
    const count = value => Number.isInteger(value) && value >= 0 && value <= 200;
    if (reply.ok !== true || Object.keys(reply).length !== 5 || !Array.isArray(reply.rows) || reply.rows.length > 50
        || !count(reply.scanned) || !count(reply.incomplete) || reply.incomplete > reply.scanned
        || reply.rows.length > reply.scanned) return false;
    let last = before === null ? null : BigInt(before);
    for (const row of reply.rows) {
      if (!row || Object.keys(row).length !== 5 || !validProjectId(row.id)
          || typeof row.method !== "string" || Array.from(row.method).length > 80
          || typeof row.url !== "string" || Array.from(row.url).length > 1024
          || !Number.isInteger(row.status) || row.status < 100 || row.status > 599
          || !Array.isArray(row.fields) || row.fields.length < 1 || row.fields.length > projectSearchFieldLabels.size
          || new Set(row.fields).size !== row.fields.length
          || !row.fields.every(field => projectSearchFieldLabels.has(field) && (location === "all" || field === location))) return false;
      const id = BigInt(row.id);
      if (last !== null && id >= last) return false;
      last = id;
    }
    return reply.nextBefore === null || ((reply.scanned === 200 || reply.rows.length === 50) && validProjectId(reply.nextBefore)
      && (before === null || BigInt(reply.nextBefore) < BigInt(before))
      && (last === null || BigInt(reply.nextBefore) <= last));
  }

  function syncProjectSearchControls() {
    const { attempt, cursors, page, notice, record } = projectSearch;
    const options = projectSearchOptions();
    const blocked = projectSearchCannotRead();
    for (const id of ["query", "location", "case", "scope"]) $(`project-search-${id}`).disabled = blocked;
    $("project-search-run").disabled = blocked || Boolean(attempt) || !options.query.trim();
    $("project-search-cancel").hidden = !attempt;
    const same = page && JSON.stringify(options) === JSON.stringify(page.options);
    $("project-search-prev").disabled = blocked || Boolean(attempt) || !same || cursors.length < 2;
    $("project-search-next").disabled = blocked || Boolean(attempt) || !same || page.nextBefore === null;
    $("project-search-results").setAttribute("aria-busy", String(Boolean(attempt)));
    for (const button of $("project-search-rows").querySelectorAll("button")) button.disabled = blocked || Boolean(attempt);
    $("project-search-query").setAttribute("aria-invalid", String(notice === "projectSearchInvalidQuery"));
    const status = $("project-search-status");
    const summary = page ? tr("projectSearchSummary", { scanned: humanNumber(page.scanned), count: humanNumber(page.rows.length) }) : "";
    const coverage = page?.incomplete ? tr("projectSearchIncomplete", { count: humanNumber(page.incomplete) }) : "";
    const text = attempt ? tr("projectSearchRunning") : captureLocked() ? tr("projectSearchStopCapture")
      : notice ? tr(notice) : !state.project ? tr("openPrompt") : [summary, coverage].filter(Boolean).join(" ");
    status.dataset.error = String(errorCodes.has(notice) || notice === "projectSearchInvalidQuery");
    if (status.textContent !== text) status.textContent = text;
    $("project-search-record-close").disabled = !record;
  }

  function renderProjectSearchRecord() {
    const { record, page } = projectSearch;
    renderSavedExchange("project-search", record);
    $("project-search-results-divider").hidden = !record;
    const note = $("project-search-record-note");
    const matched = page?.rows.find(row => row.id === record?.id)?.fields.includes("notes");
    const text = matched ? literal(record.message?.annotation?.note) : "";
    note.hidden = !text;
    note.textContent = text;
    for (const button of $("project-search-rows").querySelectorAll("button")) {
      const selected = button.dataset.projectSearchExchange === record?.id;
      button.setAttribute("aria-expanded", String(selected));
      button.closest("tr").dataset.selected = String(selected);
    }
  }

  function renderProjectSearch() {
    const { page } = projectSearch;
    const list = document.createDocumentFragment();
    for (const row of page?.rows ?? []) {
      const entry = node("tr");
      cell(entry, row.method || "—");
      const button = node("button", row.url || tr("evidenceExchange", { id: row.id }), "row-button");
      button.type = "button";
      button.title = button.textContent;
      button.dataset.projectSearchExchange = row.id;
      button.setAttribute("aria-controls", "project-search-record");
      cell(entry, "").append(button);
      cell(entry, String(row.status));
      cell(entry, row.fields.map(field => tr(projectSearchFieldLabels.get(field))).join(", "));
      list.append(entry);
    }
    $("project-search-rows").replaceChildren(list);
    $("project-search-results").hidden = !page;
    $("project-search-empty").hidden = !page || page.rows.length > 0;
    renderProjectSearchRecord();
    syncProjectSearchControls();
  }

  async function runProjectSearch(options, cursors, origin) {
    if (projectSearch.attempt || projectSearchCannotRead()) return;
    if (!projectSearchableQuery(options.query)) {
      projectSearch.notice = "projectSearchInvalidQuery";
      syncProjectSearchControls();
      $("project-search-query").focus();
      return;
    }
    const session = projectSearch;
    const attempt = {};
    session.attempt = attempt;
    session.notice = "";
    const isCurrent = () => projectSearch === session && session.attempt === attempt;
    const mayDispatch = () => isCurrent() && !projectSearchCannotRead();
    syncProjectSearchControls();
    let before = cursors.at(-1);
    let scanned = 0;
    let incomplete = 0;
    let page;
    for (let reads = 0; reads < projectSearchPageReads; reads++) {
      const command = { action: "searchMessages", ...options };
      if (before !== null) command.before = before;
      const reply = await send(command, mayDispatch);
      if (!isCurrent()) return;
      if (!validProjectSearchReply(reply, before, options.location)) {
        session.notice = reportedError(reply, "message_search_failed");
        break;
      }
      scanned += reply.scanned;
      incomplete += reply.incomplete;
      page = { options, rows: reply.rows, nextBefore: reply.nextBefore, scanned, incomplete };
      before = reply.nextBefore;
      if (page.rows.length || before === null) break;
    }
    session.attempt = null;
    if (!session.notice && page) {
      session.cursors = cursors;
      session.page = page;
      session.record = null;
      $("project-search-scroll").scrollTop = 0;
      renderProjectSearch();
    } else syncProjectSearchControls();
    if (session.open && document.activeElement === document.body) {
      const focus = $("project-search-rows").querySelector("button") ?? origin;
      (focus.disabled ? $("project-search-query") : focus).focus({ preventScroll: true });
    }
  }

  function cancelProjectSearch(takeFocus = true) {
    if (!projectSearch.attempt) return;
    projectSearch.attempt = null;
    projectSearch.notice = "projectSearchCancelled";
    syncProjectSearchControls();
    if (takeFocus) $("project-search-query").focus();
  }

  async function selectProjectSearchRecord(id) {
    if (projectSearchCannotRead() || projectSearch.attempt || !projectSearch.page?.rows.some(row => row.id === id)) return;
    const session = projectSearch;
    const record = { id, message: null, error: "" };
    session.record = record;
    renderProjectSearchRecord();
    $("project-search-record-close").disabled = false;
    $("project-search-record-close").focus();
    const isCurrent = () => projectSearch === session && session.record === record;
    await loadSavedExchange(record, isCurrent, renderProjectSearchRecord, () => isCurrent() && !projectSearchCannotRead());
  }

  function closeProjectSearchRecord() {
    const id = projectSearch.record?.id;
    projectSearch.record = null;
    renderProjectSearchRecord();
    if (id) $("project-search-rows").querySelector(`[data-project-search-exchange="${id}"]`)?.focus({ preventScroll: true });
  }

  function invalidateProjectSearch() {
    if (!projectSearch.page && !projectSearch.attempt) return;
    Object.assign(projectSearch, { page: null, record: null, attempt: null, cursors: [null], notice: "projectSearchChanged" });
    renderProjectSearch();
  }

  function openProjectSearch() {
    if (projectSearch.open || $("workspace-search").disabled) return;
    closeStandaloneTools();
    closeSettings(false);
    closeActivity(false);
    closeComparison(false);
    closeDecoder(false);
    closeWorkbench(false);
    closeOrganizer(false);
    current().scrollTop = $("history-scroll").scrollTop;
    projectSearch.open = true;
    syncControls();
    focusWorkspace();
  }

  function closeProjectSearch(takeFocus = true) {
    if (!projectSearch.open) return;
    cancelProjectSearch(false);
    if (projectSearch.record && !projectSearch.record.message && !projectSearch.record.error) {
      projectSearch.record = null;
      renderProjectSearchRecord();
    }
    projectSearch.open = false;
    syncControls();
    $("history-scroll").scrollTop = current().scrollTop;
    if (takeFocus) focusWorkspace({ preventScroll: true });
  }

  const statisticsPageSize = 50;
  const statisticsPageLimit = 10;
  const statisticsSourceLabels = new Map([["", "historyAnySource"], ["recorded", "historyProxySource"], ["har", "historyHarSource"]]);

  function syncTrafficStatistics() {
    const { attempt, sample, notice } = trafficStatistics;
    const blocked = !state.project || workspaceLocked();
    for (const control of ["source", "scope", "run"]) $(`traffic-statistics-${control}`).disabled = blocked || Boolean(attempt);
    $("traffic-statistics-cancel").hidden = !attempt;
    const results = $("traffic-statistics-results");
    results.setAttribute("aria-busy", String(Boolean(attempt)));
    results.hidden = !sample?.summary.count;
    const status = $("traffic-statistics-notice");
    const sampleText = sample ? [
      sample.summary.count ? tr("trafficStatisticsSample", {
        count: humanNumber(sample.summary.count), source: tr(statisticsSourceLabels.get(sample.source)),
      }) : tr(sample.limited ? "trafficStatisticsNoUsable" : "trafficStatisticsEmpty"),
      sample.limited ? tr("trafficStatisticsCapped", { limit: humanNumber(statisticsPageSize * statisticsPageLimit) }) : "",
      sample.scopeOnly ? tr("trafficStatisticsScoped") : "",
    ].filter(Boolean).join(" ") : "";
    const key = !state.project ? "openPrompt" : captureLocked() ? "trafficStatisticsStopCapture"
      : attempt ? "trafficStatisticsRunning" : notice || "trafficStatisticsReady";
    const message = sampleText || tr(key);
    if (status.textContent !== message) status.textContent = message;
    status.dataset.error = String(notice === "trafficStatisticsFailed" || errorCodes.has(notice));
  }

  function renderTrafficStatistics() {
    const summary = trafficStatistics.sample?.summary;
    const percent = new Intl.NumberFormat(state.locale, { style: "percent", maximumFractionDigits: 1 });
    const missing = tr("inspectorUnavailableValue");
    const frequencyRow = (label, count) => {
      const row = node("tr");
      const heading = node("th", label);
      heading.scope = "row";
      row.append(heading);
      cell(row, humanNumber(count));
      const share = count / summary.count;
      const meter = node("meter", "", "traffic-statistics-meter");
      meter.value = share;
      meter.setAttribute("aria-hidden", "true");
      cell(row, percent.format(share)).append(meter);
      return row;
    };
    $("traffic-statistics-status-rows").replaceChildren(...(summary?.statuses ?? []).map(({ value, count }) =>
      frequencyRow(value ?? missing, count)));
    for (const [section, unit, decimals] of [["duration", "trafficStatisticsDurationValue", 2], ["size", "trafficStatisticsBytesValue", 0]]) {
      const distribution = summary?.[section];
      const format = value => tr(unit, { value: humanNumber(value, decimals) });
      const details = $(`traffic-statistics-${section}-summary`);
      const rows = [];
      details.textContent = distribution?.known ? tr("trafficStatisticsSummary", {
        known: humanNumber(distribution.known), missing: humanNumber(distribution.missing), min: format(distribution.min),
        p50: format(distribution.p50), p95: format(distribution.p95), max: format(distribution.max),
      }) : distribution ? tr("trafficStatisticsMissing", { count: humanNumber(distribution.missing) }) : "";
      if (distribution?.known) {
        for (const { min, max, count } of distribution.buckets) {
          const label = section === "size" && max === 1 ? format(0)
            : max === null ? tr("trafficStatisticsAtLeast", { min: format(min) })
              : tr("trafficStatisticsRange", { min: format(min), max: format(max) });
          rows.push(frequencyRow(label, count));
        }
      }
      if (distribution?.missing) rows.push(frequencyRow(missing, distribution.missing));
      $(`traffic-statistics-${section}-rows`).replaceChildren(...rows);
    }
    syncTrafficStatistics();
  }

  function readStatisticsPage(result, project, before) {
    if (!usablePage(result) || result.project !== project || result.rows.length > statisticsPageSize) return false;
    let previous = before;
    for (const row of result.rows) {
      if (!validProjectId(row?.id) || (previous !== null && BigInt(row.id) >= BigInt(previous))) return false;
      previous = row.id;
    }
    const next = result.nextBefore;
    return next === null || (validProjectId(next) && (before === null || BigInt(next) < BigInt(before))
      && (previous === null || BigInt(next) <= BigInt(previous)));
  }

  async function runTrafficStatistics() {
    const run = $("traffic-statistics-run");
    if (!trafficStatistics.open || run.disabled) return;
    const project = state.project;
    const source = $("traffic-statistics-source").value;
    const scopeOnly = $("traffic-statistics-scope").checked;
    const attempt = {};
    const restoreFocus = document.activeElement === run;
    Object.assign(trafficStatistics, { attempt, sample: null, notice: "" });
    syncTrafficStatistics();
    const cancel = $("traffic-statistics-cancel");
    if (restoreFocus) cancel.focus({ preventScroll: true });
    const currentAttempt = () => trafficStatistics.attempt === attempt;
    const canRead = () => currentAttempt() && state.project === project && !workspaceLocked();
    const rows = [];
    let before = null;
    for (let page = 0; page < statisticsPageLimit; page++) {
      const request = { action: "history", query: "", before };
      if (source) request.source = source;
      if (scopeOnly) request.scopeOnly = true;
      const result = await send(request, canRead, "traffic-statistics-history");
      if (!currentAttempt()) return;
      if (!canRead() || !readStatisticsPage(result, project, before)) {
        trafficStatistics.notice = reportedError(result, "trafficStatisticsFailed");
        break;
      }
      rows.push(...result.rows.map(({ status, durationMs, bodyBytes }) => ({ status, durationMs, bodyBytes })));
      before = result.nextBefore;
      if (before === null) break;
    }
    const returnFocus = document.activeElement === cancel;
    trafficStatistics.attempt = null;
    if (!trafficStatistics.notice) trafficStatistics.sample = {
      source, scopeOnly, limited: before !== null, summary: window.WireSiftTrafficStatistics.summarize(rows),
    };
    renderTrafficStatistics();
    if (returnFocus) {
      const result = $("traffic-statistics-results");
      (result.hidden ? (run.disabled ? $("traffic-statistics-back") : run) : result).focus({ preventScroll: true });
    }
  }

  function clearTrafficStatistics(notice = "") {
    Object.assign(trafficStatistics, { sample: null, attempt: null, notice });
    renderTrafficStatistics();
  }

  function closeTrafficStatistics(takeFocus = true) {
    if (!trafficStatistics.open) return;
    trafficStatistics.open = false;
    if (trafficStatistics.attempt) clearTrafficStatistics("trafficStatisticsCancelled");
    syncControls();
    $("history-scroll").scrollTop = current().scrollTop;
    if (takeFocus) focusWorkspace({ preventScroll: true });
  }

  function resourceAnalysisState(selection = null) {
    return { selection, pending: false, error: "", summary: null, parameter: null, record: null, report: null };
  }

  function resourceBranchState() {
    return { selecting: false, selected: new Map(), error: "" };
  }

  function resourceAnalysisBranch(item) {
    if (!item) return null;
    const { kind, origin } = item;
    const path = kind === "origin" ? "" : item.fullLabel;
    if (!/^https?:\/\/[\x21-\x7e]+$/.test(origin) || origin.length > 512 || /[?#\x00-\x20\x7f-\x9f]/.test(path)
        || utf8Encoder.encode(path).length > 8192) return null;
    return { kind, origin, path };
  }

  function resourceAnalysisSelection() {
    const selected = [...resourceBranches.selected.values()];
    const branch = selected[0] ?? (resourceBranches.selecting ? null : resourceAnalysisBranch(resources.items.get(resources.selected)));
    if (!branch) return null;
    const selection = { ...branch, scopeOnly: target.scopeOnly };
    if (selected.length > 1) selection.additionalBranches = selected.slice(1);
    return selection;
  }

  function resourceBranchLabel(branch) {
    return tr({ origin: "resourceBranchHost", directory: "resourceBranchDirectory", path: "resourceBranchPath" }[branch.kind],
      { branch: branch.origin + branch.path });
  }

  function renderResourceBranches() {
    const list = $("resource-branch-options");
    list.replaceChildren(...[...resourceBranches.selected].map(([key, branch]) => {
      const label = resourceBranchLabel(branch);
      const button = node("button");
      button.type = "button";
      button.title = label;
      button.dataset.removeBranch = key;
      button.setAttribute("aria-label", tr("resourceBranchRemove", { branch: label }));
      const close = node("span", "×");
      close.setAttribute("aria-hidden", "true");
      button.append(node("span", label), close);
      const item = node("li");
      item.append(button);
      return item;
    }));
    syncResourceAnalysisControls();
  }

  function toggleResourceBranch(item) {
    const branch = resourceAnalysisBranch(item);
    if (workspaceLocked() || !branch) return;
    const { selected } = resourceBranches;
    resourceBranches.error = "";
    if (selected.has(item.key)) selected.delete(item.key);
    else {
      const selectedPathBytes = [...selected.values()].reduce((total, entry) => total + utf8Encoder.encode(entry.path).length, 0);
      if (selected.size === 8) resourceBranches.error = "resourceBranchLimit";
      else if (selectedPathBytes + utf8Encoder.encode(branch.path).length > 8192) resourceBranches.error = "resourceBranchPathLimit";
      else selected.set(item.key, branch);
    }
    resources.focus = item.key;
    renderTree(true);
    renderResourceBranches();
  }

  function validResourceSummary(result, selection) {
    const within = (value, limit) => Number.isInteger(value) && value >= 0 && value <= limit;
    if (result.ok !== true || Object.keys(result).length !== 12 || !within(result.scanned, 1000)
        || !within(result.matched, result.scanned) || !within(result.incomplete, result.matched)
        || typeof result.limited !== "boolean" || (result.limited && result.scanned !== 1000)
        || !within(result.parametersOmitted, result.matched * 64)) return false;
    const totals = { with: result.urlsWithParameters, without: result.urlsWithoutParameters, unknown: result.urlsUnknown };
    if (!Object.values(totals).every(total => within(total, result.matched))) return false;
    const count = Object.values(totals).reduce((sum, total) => sum + total, 0);
    if (count > result.matched || !Array.isArray(result.urls) || result.urls.length !== Math.min(100, count)
        || result.urlsOmitted !== count - result.urls.length || !Array.isArray(result.parameters) || result.parameters.length > 64
        || (result.parametersOmitted > 0 && result.parameters.length !== 64)) return false;
    const additional = selection.additionalBranches ?? [];
    const multi = additional.length > 0;
    const origins = new Set([selection.origin, ...additional.map(branch => branch.origin)]);
    const usableLink = (row, fields) => row && Object.keys(row).length === fields + Number(multi)
      && validProjectId(row.id) && typeof row.path === "string" && row.path.startsWith("/")
      && !/[?#\x00-\x20\x7f-\x9f]/.test(row.path) && (multi ? origins.has(row.origin) : !Object.hasOwn(row, "origin"))
      && utf8Encoder.encode(row.path).length + (multi ? row.origin.length : 0) <= 512;
    const urlIds = new Set();
    for (const row of result.urls) {
      if (!usableLink(row, 3) || !Object.hasOwn(totals, row.state)
          || totals[row.state]-- < 1 || urlIds.has(row.id)) return false;
      urlIds.add(row.id);
    }
    const names = new Set();
    for (const row of result.parameters) {
      if (!row || Object.keys(row).length !== 4 || typeof row.name !== "string" || !row.name
          || [...row.name].length > 128 || /[\x00-\x1f\x7f-\x9f]/.test(row.name)
          || !["query", "form"].includes(row.source) || !within(row.count, result.urlsWithParameters)
          || !Array.isArray(row.witnesses) || row.count < 1 || row.witnesses.length !== Math.min(5, row.count)
          || !row.witnesses.every(item => usableLink(item, 2))
          || new Set(row.witnesses.map(item => item.id)).size !== row.witnesses.length) return false;
      const name = JSON.stringify([row.source, row.name]);
      if (names.has(name)) return false;
      names.add(name);
    }
    return true;
  }

  function syncResourceAnalysisControls() {
    const { selection, pending, summary, error } = resourceAnalysis;
    const { selecting, selected, error: branchError } = resourceBranches;
    const branchControls = state.view === "target" && siteMapOpen();
    const blocked = !state.project || !branchControls || mapReadBlocked();
    const analyze = $("resource-analyze");
    const analyzeLabel = selected.size ? tr("resourceBranchAnalyzeSelected", { count: humanNumber(selected.size) }) : tr("resourceAnalyzeBranch");
    analyze.disabled = blocked || !resourceAnalysisSelection();
    if (analyze.textContent !== analyzeLabel) analyze.textContent = analyzeLabel;
    const mode = $("resource-branch-mode");
    mode.hidden = !branchControls;
    mode.disabled = blocked || (!selecting && !selected.size && !resources.items.size);
    mode.setAttribute("aria-pressed", String(selecting));
    $("resource-branch-selection").hidden = !branchControls || (!selecting && !selected.size);
    $("resource-branch-clear").disabled = blocked;
    $("resource-branch-clear").hidden = !selected.size;
    for (const button of $("resource-branch-options").querySelectorAll("button")) button.disabled = blocked;
    const branchStatus = $("resource-branch-status");
    const instruction = branchError ? tr(branchError) : selecting ? tr("resourceBranchHint") : "";
    branchStatus.dataset.error = String(Boolean(branchError));
    if (branchStatus.textContent !== instruction) branchStatus.textContent = instruction;
    $("resource-analysis-view").disabled = !summary;
    $("resource-analysis-retry").hidden = !error;
    $("resource-analysis-retry").disabled = !selection || mapReadBlocked() || pending;
    for (const button of $("resource-analysis-results").querySelectorAll("button")) button.disabled = workspaceLocked();
    const status = $("resource-analysis-status");
    const details = summary ? [
      tr("resourceAnalysisCounts", {
        with: humanNumber(summary.urlsWithParameters), without: humanNumber(summary.urlsWithoutParameters),
        unknown: humanNumber(summary.urlsUnknown), parameters: humanNumber(summary.parameters.length + summary.parametersOmitted),
      }),
      tr("resourceAnalysisCoverage", { matched: humanNumber(summary.matched), scanned: humanNumber(summary.scanned) }),
      summary.incomplete ? tr("resourceAnalysisIncomplete", { count: humanNumber(summary.incomplete) }) : "",
      summary.limited ? tr("resourceAnalysisLimit") : "",
      summary.urlsOmitted || summary.parametersOmitted ? tr("resourceAnalysisOmitted") : "",
    ] : [];
    if (selection?.scopeOnly) details.push(tr("resourceAnalysisScoped"));
    const message = pending ? tr("resourceAnalysisRunning") : error ? tr(error) : details.filter(Boolean).join(" ");
    status.dataset.error = String(Boolean(error));
    if (status.textContent !== message) status.textContent = message;
    syncResourceReport();
  }

  function resourceAnalysisLink(row) {
    const label = (row.origin ?? "") + row.path;
    const button = node("button", label, "row-button");
    button.type = "button";
    button.title = label;
    button.dataset.resourceAnalysisExchange = row.id;
    button.setAttribute("aria-controls", "resource-analysis-record");
    return button;
  }

  function renderResourceAnalysisRecord() {
    const { record } = resourceAnalysis;
    renderSavedExchange("resource-analysis", record);
    $("resource-analysis-divider").hidden = !record;
    for (const button of $("resource-analysis-results").querySelectorAll("[data-resource-analysis-exchange]")) {
      button.setAttribute("aria-expanded", String(button.dataset.resourceAnalysisExchange === record?.id));
    }
  }

  function renderResourceAnalysis() {
    const { selection, summary, parameter } = resourceAnalysis;
    const view = $("resource-analysis-view").value;
    const parameters = view === "parameters";
    const additional = selection?.additionalBranches ?? [];
    $("resource-analysis-title").textContent = additional.length
      ? tr("resourceBranchAnalysisCount", { count: humanNumber(additional.length + 1) }) : selection ? selection.origin + selection.path : "";
    $("resource-analysis-branches").hidden = !additional.length;
    const urlHeading = $("resource-analysis-url-heading");
    urlHeading.dataset.i18n = additional.length ? "url" : "path";
    urlHeading.textContent = tr(urlHeading.dataset.i18n);
    $("resource-analysis-branch-list").replaceChildren(
      ...(additional.length ? [selection, ...additional].map(branch => node("li", resourceBranchLabel(branch))) : []),
    );
    $("resource-analysis-results").hidden = !summary;
    $("resource-analysis-parameters").hidden = !parameters;
    $("resource-analysis-urls").hidden = parameters;
    const rows = parameters ? summary?.parameters ?? [] : summary?.urls.filter(row => row.state === view) ?? [];
    const examples = parameters && parameter !== null ? summary?.parameters[parameter]?.witnesses ?? [] : [];
    const list = document.createDocumentFragment();
    rows.forEach((row, index) => {
      const entry = node("tr");
      if (parameters) {
        const label = node("button", row.name, "row-button");
        label.type = "button";
        label.title = row.name;
        label.dataset.resourceAnalysisParameter = index;
        label.setAttribute("aria-controls", "resource-analysis-examples");
        label.setAttribute("aria-expanded", String(index === parameter));
        entry.dataset.selected = String(index === parameter);
        cell(entry, "").append(label);
        cell(entry, tr(row.source === "query" ? "resourceAnalysisQuery" : "resourceAnalysisForm"));
        cell(entry, humanNumber(row.count));
      } else cell(entry, "").append(resourceAnalysisLink(row));
      list.append(entry);
    });
    $("resource-analysis-parameter-rows").replaceChildren();
    $("resource-analysis-url-rows").replaceChildren();
    $(parameters ? "resource-analysis-parameter-rows" : "resource-analysis-url-rows").append(list);
    $("resource-analysis-empty").hidden = rows.length > 0;
    $("resource-analysis-examples").hidden = examples.length === 0;
    $("resource-analysis-example-rows").replaceChildren(...examples.map(example => {
      const item = node("li");
      item.append(resourceAnalysisLink(example));
      return item;
    }));
    renderResourceAnalysisRecord();
    syncResourceAnalysisControls();
  }

  async function loadResourceAnalysis() {
    const session = resourceAnalysis;
    if (!session.selection || session.pending || mapReadBlocked()) return;
    session.pending = true;
    session.error = "";
    syncResourceAnalysisControls();
    const active = () => resourceAnalysis === session;
    const response = await send({ action: "resourceSummary", ...session.selection }, () => active() && !workspaceLocked());
    if (!active()) return;
    session.pending = false;
    if (validResourceSummary(response, session.selection)) session.summary = response;
    else session.error = reportedError(response, "resource_summary_failed");
    renderResourceAnalysis();
  }

  function openResourceAnalysis() {
    const selection = resourceAnalysisSelection();
    if (!selection || $("resource-analyze").disabled) return;
    resourceAnalysis = resourceAnalysisState(selection);
    $("resource-analysis-branches").open = false;
    $("resource-analysis-view").value = "parameters";
    $("resource-analysis-scroll").scrollTop = 0;
    renderResourceAnalysis();
    syncControls();
    $("resource-analysis-back").focus({ preventScroll: true });
    void loadResourceAnalysis();
  }

  function clearResourceAnalysis() {
    if (!resourceAnalysis.selection) return;
    resourceAnalysis = resourceAnalysisState();
    renderResourceAnalysis();
  }

  function closeResourceAnalysis() {
    switchTargetTab(false);
    const control = $("resource-analyze");
    (control.disabled ? $("target-site-map") : control).focus({ preventScroll: true });
  }

  async function openResourceAnalysisRecord(id, control) {
    if (workspaceLocked() || !resourceAnalysis.summary || control.disabled) return;
    const session = resourceAnalysis;
    const record = { id, origin: control, message: null, error: "" };
    session.record = record;
    renderResourceAnalysisRecord();
    $("resource-analysis-record-close").focus();
    const active = () => resourceAnalysis === session && session.record === record;
    await loadSavedExchange(record, active, renderResourceAnalysisRecord, () => active() && !workspaceLocked());
  }

  function closeResourceAnalysisRecord() {
    const origin = resourceAnalysis.record?.origin;
    resourceAnalysis.record = null;
    renderResourceAnalysisRecord();
    (origin?.isConnected && !origin.disabled ? origin : $("resource-analysis-view")).focus({ preventScroll: true });
  }

  function syncResourceReport() {
    const report = resourceAnalysis.report;
    const visible = Boolean(report);
    const trigger = $("resource-report-open");
    trigger.disabled = !resourceAnalysis.summary || workspaceLocked();
    trigger.setAttribute("aria-expanded", String(visible));
    $("resource-analysis-actions").hidden = $("resource-analysis-layout").hidden = visible;
    $("resource-analysis-panel").dataset.report = String(visible);
    const panel = $("resource-report-panel");
    panel.hidden = !visible;
    const preview = $("resource-report-document");
    const text = report?.preview?.document ?? "";
    preview.hidden = !text;
    if (preview.textContent !== text) preview.textContent = text;
    if (!report) return;
    const blocked = workspaceLocked() || report.loading;
    $("resource-report-format").value = report.format;
    $("resource-report-format").disabled = blocked;
    $("resource-report-back").disabled = report.saving;
    $("resource-report-save").disabled = blocked || !report.preview;
    const retry = $("resource-report-retry");
    retry.hidden = !report.error || Boolean(report.preview);
    retry.disabled = blocked;
    panel.setAttribute("aria-busy", String(report.loading || report.saving));
    const status = $("resource-report-status");
    status.dataset.error = String(Boolean(report.error));
    const message = tr(report.saving ? "reviewReportWriting" : report.loading ? "reviewReportPreparing"
      : report.error || (report.saved ? "reviewReportSaved" : "resourceReportReady"));
    if (status.textContent !== message) status.textContent = message;
  }

  async function prepareResourceReport() {
    const session = resourceAnalysis;
    const report = session.report;
    if (!report || report.loading || workspaceLocked()) return;
    const format = report.format;
    const restoreFocus = [$("resource-report-format"), $("resource-report-retry")].includes(document.activeElement);
    Object.assign(report, { loading: true, error: "", saved: false, preview: null });
    syncResourceReport();
    const active = () => resourceAnalysis === session && session.report === report;
    const reply = await send({ action: "resourceReportPreview", ...session.selection, format },
      () => active() && !workspaceLocked());
    if (!active()) return;
    report.loading = false;
    if (reply.ok === true && Object.keys(reply).length === 5 && reply.format === format
        && evidenceDigest.test(literal(reply.digest)) && evidenceDigest.test(literal(reply.receipt))
        && typeof reply.document === "string" && reply.document.endsWith("\n")
        && !reply.document.includes("\0") && utf8Encoder.encode(reply.document).length <= 256 * 1024) {
      report.preview = reply;
    } else report.error = reportedError(reply, "resource_report_failed");
    $("resource-report-document").scrollTop = 0;
    syncResourceReport();
    if (restoreFocus && document.activeElement === document.body && !$("resource-analysis-panel").hidden) {
      $("resource-report-format").focus({ preventScroll: true });
    }
  }

  function openResourceReport() {
    if ($("resource-report-open").disabled || resourceAnalysis.report) return;
    resourceAnalysis.report = { format: "html", loading: false, saving: false, saved: false, error: "", preview: null };
    syncResourceReport();
    $("resource-report-back").focus({ preventScroll: true });
    void prepareResourceReport();
  }

  function closeResourceReport() {
    if (!resourceAnalysis.report || resourceAnalysis.report.saving) return;
    resourceAnalysis.report = null;
    syncResourceReport();
    $("resource-report-open").focus({ preventScroll: true });
  }

  async function saveResourceReport() {
    if ($("resource-report-save").disabled) return;
    const session = resourceAnalysis;
    const report = session.report;
    const { format, digest, receipt } = report.preview;
    Object.assign(report, { saving: true, error: "", saved: false });
    syncControls();
    const active = () => resourceAnalysis === session && session.report === report;
    const reply = await send({ action: "resourceReportSave", ...session.selection, format, digest, receipt, locale: state.locale }, active);
    if (!active()) return;
    report.saving = false;
    if (reply.ok === true && Object.keys(reply).length === 3 && reply.digest === digest && reply.format === format) {
      report.saved = true;
    } else if (!(reply.ok === true && reply.cancelled === true && Object.keys(reply).length === 2)) {
      report.error = reportedError(reply, "evidence_save_unconfirmed");
      if (report.error === "evidence_changed") report.preview = null;
    }
    syncControls();
    if (document.activeElement === document.body && !$("resource-analysis-panel").hidden) {
      const save = $("resource-report-save");
      (save.disabled ? $("resource-report-retry") : save).focus({ preventScroll: true });
    }
  }

  function renderAPIRecord() {
    renderSavedExchange("api", api.record);
  }

  function renderAPI() {
    const sources = [...new Set(target.rows.map(row => row.origin))].sort();
    $("api-origins").replaceChildren(...sources.map(origin => {
      const option = node("option");
      option.value = origin;
      return option;
    }));
    const result = api.result;
    $("api-results").hidden = !result;
    $("api-empty").hidden = !result || result.rows.length > 0;
    $("api-file").textContent = result ? `${result.name} · ${result.version}` : "";
    $("api-file").title = result?.name ?? "";
    $("api-context").textContent = result?.origin ? result.origin + (result.prefix || "") : tr("apiDefinitionOnly");
    const list = document.createDocumentFragment();
    for (const row of result?.rows ?? []) {
      const entry = node("tr");
      cell(entry, row.method);
      cell(entry, row.path);
      cell(entry, tr(apiCoverageLabels.get(row.state)), row.state === "ambiguous" ? "status-warn" : "");
      cell(entry, humanNumber(row.count));
      const source = cell(entry, row.id ? "" : "—");
      if (row.id) {
        const button = node("button", `#${row.id}`, "row-button");
        button.type = "button";
        button.dataset.apiExchange = row.id;
        button.setAttribute("aria-label", tr("viewExchange", { id: row.id }));
        source.append(button);
      }
      list.append(entry);
    }
    $("api-rows").replaceChildren(list);
    renderAPIRecord();
  }

  function syncAPIControls() {
    const blocked = !state.project || workspaceLocked();
    for (const id of ["api-origin", "api-prefix", "api-choose"]) $(id).disabled = blocked;
    $("api-compare").disabled = blocked || !api.result;
    $("api-results").inert = api.pending;
    $("api-form").setAttribute("aria-busy", String(api.pending));
    const result = api.result;
    const status = $("api-status");
    const input = apiInputs();
    const key = api.pending ? "apiReading" : api.error
      || (result && (api.inputs.origin !== input.origin || api.inputs.prefix !== input.prefix) ? "apiInputsChanged" : "");
    const notices = key ? [tr(key)] : [];
    if (!key && result) {
      if (result.capped) notices.push(tr("apiSampleCapped"));
      if (result.observedOmitted || result.operationsOmitted) {
        notices.push(tr("apiOmitted", {
          observed: humanNumber(result.observedOmitted), declared: humanNumber(result.operationsOmitted),
        }));
      }
    }
    status.dataset.error = String(errorCodes.has(key));
    const text = notices.join(" ");
    if (status.textContent !== text) status.textContent = text;
  }

  async function compareAPI(choose) {
    if (workspaceLocked() || !state.project || (!choose && !api.result)) return;
    const active = api;
    const inputs = apiInputs();
    active.pending = true;
    active.error = "";
    syncControls();
    const result = await send({ action: "apiCompare", choose, ...inputs, locale: state.locale }, () => api === active);
    if (api !== active) return;
    active.pending = false;
    if (validAPIReply(result)) {
      active.result = result;
      active.inputs = inputs;
      active.record = null;
      renderAPI();
    } else if (!(result.ok === true && result.cancelled === true)) {
      active.error = reportedError(result, "api_compare_failed");
      if (!choose && active.error === "api_source_changed") {
        active.result = active.inputs = active.record = null;
        renderAPI();
      }
    }
    syncControls();
    if (document.activeElement === document.body || $("api-form").contains(document.activeElement)) {
      $(choose || !active.result ? "api-choose" : "api-compare").focus({ preventScroll: true });
    }
  }

  async function openAPIRecord(id) {
    if (workspaceLocked() || !api.result?.rows.some(row => row.id === id)) return;
    const record = { id, message: null, error: "" };
    api.record = record;
    renderAPIRecord();
    $("api-record-close").focus({ preventScroll: true });
    await loadSavedExchange(record, () => api.record === record, renderAPIRecord, () => api.record === record && api.open);
  }

  function closeAPIRecord() {
    const id = api.record?.id;
    api.record = null;
    renderAPIRecord();
    if (id) $("api-rows").querySelector(`[data-api-exchange="${id}"]`)?.focus({ preventScroll: true });
  }

  function invalidateAPIComparison() {
    if (!api.result) return;
    api.result = api.inputs = api.record = null;
    api.error = "api_source_changed";
    renderAPI();
    syncAPIControls();
  }

  function reviewState(open = false) {
    return { open, scopeOnly: false, filter: "", pending: false, error: "", outdated: false,
      result: null, selected: null, record: null, report: null, focus: null };
  }

  function openReview() {
    if (state.view !== "target" || api.pending || review.pending || mapCompare.pending || resourceAnalysis.report?.saving) return;
    clearResourceAnalysis();
    scope.open = api.open = mapCompare.open = false;
    review.open = true;
    syncControls();
  }

  const siteMapOpen = () => !scope.open && !api.open && !review.open && !mapCompare.open && !resourceAnalysis.selection;

  const mapReadBlocked = () => workspaceLocked() || Boolean(workbench.pending)
    || workbench.storage.saving || scope.saving || organizer.saving || target.readingPage;

  function openMapComparison() {
    if (state.view !== "target" || state.projectAction !== null || api.pending || review.pending || mapCompare.pending
        || resourceAnalysis.report?.saving) return;
    clearResourceAnalysis();
    scope.open = api.open = review.open = false;
    mapCompare.open = true;
    syncControls();
  }

  function closeMapComparison() {
    if (mapCompare.pending) return;
    switchTargetTab(false);
    $("target-site-map").focus({ preventScroll: true });
  }

  function clearCurrentMapComparison() {
    Object.assign(mapCompare, { current: null, rows: [], filter: "all", page: 0, selected: null, record: null, error: "" });
  }

  function resourceSnapshotPage(reply, project, before) {
    if (!usablePage(reply) || reply.project !== project || !Number.isInteger(reply.omittedCount) || reply.omittedCount < 0
        || reply.rows.length + reply.omittedCount > rowLimit) return null;
    let lastId = before === null ? null : BigInt(before);
    const rows = [];
    for (const row of reply.rows) {
      if (!validProjectId(row?.id) || typeof row.origin !== "string" || row.origin.length > 320 || !/^https?:\/\//.test(row.origin)
          || typeof row.path !== "string" || !row.path.startsWith("/") || /[?#]/.test(row.path)
          || (row.path.length > 8192 && Array.from(row.path).length > 8192)
          || typeof row.method !== "string" || !row.method || row.method.length > 256
          || !Number.isInteger(row.status) || row.status < 100 || row.status > 599) return null;
      const { id, origin, path, method, status } = row;
      const numericId = BigInt(id);
      if (lastId !== null && numericId >= lastId) return null;
      lastId = numericId;
      rows.push({ id, origin, path, method, status });
    }
    const { nextBefore, omittedCount } = reply;
    if (nextBefore !== null && (!validProjectId(nextBefore) || rows.length + omittedCount !== rowLimit
        || (before !== null && BigInt(nextBefore) >= BigInt(before))
        || (lastId !== null && BigInt(nextBefore) > lastId))) return null;
    return { rows, nextBefore, omittedCount };
  }

  async function readMapSnapshot(isCurrent) {
    const project = state.project;
    const temporary = state.projectTemporary;
    const rows = [];
    let before = null;
    let omitted = 0;
    for (let pageIndex = 0; pageIndex < mapSnapshotPages; pageIndex++) {
      const query = before === null ? { action: "resources" } : { action: "resources", before };
      const reply = await send(query, isCurrent);
      if (!isCurrent()) return null;
      const page = resourceSnapshotPage(reply, project, before);
      if (!page) return null;
      rows.push(...page.rows);
      omitted += page.omittedCount;
      before = page.nextBefore;
      if (before === null) break;
    }
    return { project, temporary, rows, count: rows.length, complete: before === null && omitted === 0 };
  }

  async function takeMapSnapshot(asBaseline) {
    if ($(asBaseline ? "map-compare-pin" : "map-compare-run").disabled) return;
    const button = $(asBaseline ? "map-compare-pin" : "map-compare-run");
    const generation = projectGeneration;
    const isCurrent = () => generation === projectGeneration && mapCompare.pending;
    mapCompare.pending = true;
    mapCompare.error = "";
    syncControls();
    const snapshot = await readMapSnapshot(isCurrent);
    if (!isCurrent()) return;
    mapCompare.pending = false;
    if (!snapshot) mapCompare.error = "mapCompareReadFailed";
    else {
      clearCurrentMapComparison();
      if (asBaseline) mapCompare.baseline = snapshot;
      else {
        const { rows, ...metadata } = snapshot;
        mapCompare.current = metadata;
        mapCompare.rows = window.wiresiftComparison.resourceMap(mapCompare.baseline, { rows, complete: snapshot.complete });
      }
      renderMapComparison();
    }
    syncControls();
    if (document.activeElement === document.body && !button.disabled && !button.closest("[hidden]")) button.focus();
  }

  function mapSourceLabel(snapshot) {
    if (!snapshot) return "—";
    return tr("mapCompareSource", {
      project: snapshot.temporary ? tr("temporaryProject") : snapshot.project,
      count: humanNumber(snapshot.count),
      coverage: tr(snapshot.complete ? "mapCompareComplete" : "mapCompareLimited"),
    });
  }

  function syncMapCompareControls() {
    const blocked = !state.project || mapReadBlocked();
    $("map-compare-pin").disabled = blocked;
    $("map-compare-run").disabled = blocked || !mapCompare.baseline;
    $("map-compare-clear").disabled = !mapCompare.baseline || mapCompare.pending;
    $("map-compare-back").disabled = mapCompare.pending || state.projectAction !== null;
    $("map-compare-baseline").textContent = mapSourceLabel(mapCompare.baseline);
    $("map-compare-current").textContent = mapSourceLabel(mapCompare.current);
    const openRecord = $("map-compare-open-record");
    openRecord.disabled = blocked || Boolean(mapCompare.record && !mapCompare.record.message && !mapCompare.record.error);
    const status = $("map-compare-status");
    const incomplete = mapCompare.current && (!mapCompare.current.complete || !mapCompare.baseline.complete);
    const text = mapCompare.pending ? tr("mapCompareLoading") : mapCompare.error ? tr(mapCompare.error)
      : mapCompare.current ? [tr("mapCompareResultCount", { count: humanNumber(mapCompare.rows.length) }),
        incomplete ? tr("mapCompareIncomplete") : ""].filter(Boolean).join(" ")
        : tr(!state.project ? "openPrompt" : mapCompare.baseline ? "mapCompareSet" : "mapCompareNoBaseline");
    if (status.textContent !== text) status.textContent = text;
    status.dataset.error = String(Boolean(mapCompare.error));
  }

  function filteredMapResults() {
    return mapCompare.filter === "all" ? mapCompare.rows : mapCompare.rows.filter(row => row.kind === mapCompare.filter);
  }

  function renderMapComparison() {
    const matches = filteredMapResults();
    const start = mapCompare.page * mapResultsPageSize;
    const pageRows = matches.slice(start, start + mapResultsPageSize);
    const list = document.createDocumentFragment();
    for (const [index, row] of pageRows.entries()) {
      const entry = node("tr");
      entry.dataset.kind = row.kind;
      entry.dataset.selected = String(row === mapCompare.selected);
      cell(entry, tr(mapCompareLabels.get(row.kind)));
      cell(entry, row.method);
      const resource = node("button", row.origin + row.path, "row-button");
      resource.type = "button";
      resource.dataset.mapResult = String(start + index);
      resource.setAttribute("aria-controls", "map-compare-record");
      resource.setAttribute("aria-expanded", entry.dataset.selected);
      resource.title = resource.textContent;
      cell(entry, "").append(resource);
      for (const side of [row.baseline, row.candidate]) cell(entry, side?.statuses.join(", ") ?? "—");
      list.append(entry);
    }
    $("map-compare-rows").replaceChildren(list);
    $("map-compare-filter").value = mapCompare.filter;
    $("map-compare-results").hidden = !mapCompare.current;
    $("map-compare-empty").hidden = !mapCompare.current || matches.length > 0;
    $("map-compare-empty").textContent = tr("mapCompareNoMatches");
    $("map-compare-page").textContent = matches.length > 0 ? tr("mapComparePage", {
      first: humanNumber(start + 1), last: humanNumber(start + pageRows.length), count: humanNumber(matches.length),
    }) : "";
    $("map-compare-prev").disabled = mapCompare.page === 0;
    $("map-compare-next").disabled = start + pageRows.length >= matches.length;
    renderMapCompareRecord();
  }

  function showMapComparePage(page) {
    const count = filteredMapResults().length;
    const maxPage = Math.max(0, Math.ceil(count / mapResultsPageSize) - 1);
    mapCompare.page = Math.min(maxPage, Math.max(0, page));
    mapCompare.selected = mapCompare.record = null;
    renderMapComparison();
    $("map-compare-scroll").scrollTop = 0;
    if (document.activeElement === document.body) $("map-compare-scroll").focus({ preventScroll: true });
  }

  function renderMapCompareRecord() {
    const { selected, record } = mapCompare;
    $("map-compare-record").hidden = !selected;
    const open = $("map-compare-open-record");
    open.hidden = !selected?.candidate || Boolean(record?.message);
    open.disabled = mapReadBlocked() || Boolean(record && !record.message && !record.error);
    const lines = [];
    if (selected) {
      for (const [key, side] of [["mapCompareBaseline", selected.baseline], ["mapCompareCurrent", selected.candidate]]) {
        const summary = side ? tr("mapCompareRecordSide", {
          count: humanNumber(side.count), statuses: side.statuses.join(", "), id: side.id,
        }) : tr("mapCompareNoObservation");
        lines.push(`${tr(key)} · ${summary}`);
      }
      if (!selected.candidate) lines.push(tr("mapCompareRecordUnavailable"));
    }
    if (record && !record.message) lines.push(tr(record.error || "messageInProgress"));
    $("map-compare-record-info").textContent = lines.join("\n");
    for (const side of sideNames) {
      const preview = $(`map-compare-record-${side}`);
      const message = record?.message?.[side];
      preview.hidden = !message;
      const notices = messagePreviewNotices(message, message?.archive);
      preview.textContent = message ? [...notices, literal(message.raw) || tr("emptyMessage")].join("\n") : "";
    }
  }

  function selectMapCompareResult(index, button) {
    const row = filteredMapResults()[index];
    if (!row) return;
    mapCompare.selected = row;
    mapCompare.record = null;
    const previous = $("map-compare-rows").querySelector('[data-selected="true"]');
    if (previous) {
      previous.dataset.selected = "false";
      previous.querySelector("button").setAttribute("aria-expanded", "false");
    }
    button.closest("tr").dataset.selected = "true";
    button.setAttribute("aria-expanded", "true");
    renderMapCompareRecord();
    const open = $("map-compare-open-record");
    (open.hidden || open.disabled ? $("map-compare-close-record") : open).focus({ preventScroll: true });
  }

  function closeMapCompareRecord() {
    mapCompare.selected = mapCompare.record = null;
    const row = $("map-compare-rows").querySelector('[data-selected="true"]');
    if (row) {
      row.dataset.selected = "false";
      const button = row.querySelector("button");
      button.setAttribute("aria-expanded", "false");
      button.focus({ preventScroll: true });
    }
    renderMapCompareRecord();
  }

  async function openMapCompareRecord() {
    const id = mapCompare.selected?.candidate?.id;
    if (!id || $("map-compare-open-record").disabled) return;
    const record = { id, message: null, error: "" };
    mapCompare.record = record;
    renderMapCompareRecord();
    $("map-compare-close-record").focus({ preventScroll: true });
    await loadSavedExchange(record, () => mapCompare.record === record, renderMapCompareRecord);
  }

  const reviewKey = row => `${row.exchangeId}|${row.rule}`;

  function validReviewReply(result) {
    const count = value => Number.isInteger(value) && value >= 0 && value <= reviewSampleLimit;
    if (!result || Object.keys(result).length !== 6 || result.ok !== true || result.version !== 1
        || !count(result.scanned) || !count(result.skipped) || result.scanned + result.skipped > reviewSampleLimit
        || typeof result.limited !== "boolean" || !Array.isArray(result.findings)
        || result.findings.length > result.scanned * reviewRules.size) return false;
    const references = new Map();
    for (const row of result.findings) {
      if (!row || Object.keys(row).length !== 4 || !validProjectId(row.exchangeId) || !reviewRules.has(row.rule)
          || !["recorded", "har"].includes(row.source) || !Number.isInteger(row.occurrences)
          || row.occurrences < 1 || row.occurrences > 8192
          || ((row.rule === "hsts_missing" || row.rule === "nosniff_missing") && row.occurrences !== 1)) return false;
      if (!references.has(row.exchangeId)) references.set(row.exchangeId, { source: row.source, rules: new Set() });
      const { source, rules } = references.get(row.exchangeId);
      if (source !== row.source || rules.has(row.rule)) return false;
      rules.add(row.rule);
    }
    return references.size <= result.scanned;
  }

  function currentReviewFinding() {
    return review.result?.findings.find(row => reviewKey(row) === review.selected);
  }

  function selectReviewFinding(key, takeFocus = false) {
    if (review.selected !== key && review.record) {
      review.record = null;
      renderSavedExchange("review", null);
    }
    review.selected = key;
    const list = $("review-rows");
    for (const button of list.querySelectorAll("button[data-review-key]")) {
      const selected = button.dataset.reviewKey === key;
      button.tabIndex = selected ? 0 : -1;
      button.setAttribute("aria-current", String(selected));
      button.closest("tr").dataset.selected = String(selected);
      if (selected && takeFocus) button.focus();
    }
    const finding = currentReviewFinding();
    const label = reviewRules.get(finding?.rule);
    $("review-detail-title").textContent = tr(label ?? "details");
    $("review-remediation").textContent = label ? tr(`${label}Tip`) : tr("reviewChoose");
    $("review-detail-facts").hidden = $("review-open-exchange").hidden = !finding;
    $("review-rule-code").textContent = finding?.rule ?? "";
    $("review-occurrences").textContent = finding ? humanNumber(finding.occurrences) : "";
    syncReviewControls();
  }

  function renderReview() {
    const list = $("review-rows");
    const restoreFocus = list.contains(document.activeElement);
    const rows = document.createDocumentFragment();
    let first = null;
    let retained = false;
    for (const finding of review.result?.findings ?? []) {
      if (review.filter && finding.rule !== review.filter) continue;
      const row = node("tr");
      const key = reviewKey(finding);
      const button = node("button", tr(reviewRules.get(finding.rule)), "row-button");
      button.type = "button";
      button.dataset.reviewKey = key;
      cell(row, "").append(button);
      cell(row, `#${finding.exchangeId}`);
      const imported = finding.source === "har";
      const source = cell(row, imported ? "HAR" : tr("historyProxySource"));
      if (imported) source.title = tr("historyHarSource");
      rows.append(row);
      first ??= key;
      retained ||= key === review.selected;
    }
    list.replaceChildren(rows);
    selectReviewFinding(retained ? review.selected : first, restoreFocus);
    if (restoreFocus && first === null) $("review-filter").focus();
    const empty = $("review-empty");
    empty.hidden = !review.result || first !== null;
    empty.textContent = tr(review.filter && review.result?.findings.length ? "reviewNoMatching" : "reviewNoFindings");
    renderSavedExchange("review", review.record);
  }

  function reviewProgress() {
    if (review.pending) return tr("reviewRunning");
    if (review.error) return tr(review.error);
    if (review.outdated) return tr("reviewOutdated");
    if (!review.result) return tr(state.project ? "reviewReady" : "openPrompt");
    return tr("reviewDone", { count: humanNumber(review.result.findings.length) });
  }

  function syncReviewControls() {
    const blocked = !state.project || workspaceLocked();
    const reporting = Boolean(review.report);
    $("review-scope-only").checked = review.scopeOnly;
    $("review-run").disabled = $("review-scope-only").disabled = blocked || reporting;
    $("review-filter").value = review.filter;
    $("review-filter").disabled = !review.result || review.pending || reporting;
    $("review-open-exchange").disabled = blocked || reporting || !currentReviewFinding();
    $("review-report-open").disabled = blocked || !review.result || reporting;
    $("review-report-open").setAttribute("aria-expanded", String(reporting));
    $("review-panel").setAttribute("aria-busy", String(review.pending));
    const status = $("review-status");
    status.dataset.error = String(Boolean(review.error));
    const progress = reviewProgress();
    if (status.textContent !== progress) status.textContent = progress;
    const coverage = $("review-coverage");
    const result = review.result;
    coverage.hidden = !result;
    coverage.textContent = result ? tr("reviewCoverage", {
      scanned: humanNumber(result.scanned), skipped: humanNumber(result.skipped),
    }) + (result.limited ? ` ${tr("reviewLimited")}` : "") : "";
    syncReviewReport(blocked);
  }

  async function runReview() {
    if ($("review-run").disabled) return;
    const active = review;
    const restoreFocus = document.activeElement === $("review-run");
    const selected = active.selected;
    Object.assign(active, { pending: true, error: "", outdated: false, result: null, record: null });
    renderReview();
    syncControls();
    const response = await send({ action: "passiveReview", scopeOnly: active.scopeOnly }, () => review === active);
    if (review !== active) return;
    active.pending = false;
    if (validReviewReply(response)) {
      active.result = response;
      active.selected = selected;
    }
    else active.error = reportedError(response, "passive_review_failed");
    renderReview();
    syncControls();
    if (restoreFocus && document.activeElement === document.body && !$("review-panel").hidden) {
      ($("review-rows").querySelector('[aria-current="true"]') ?? $("review-run")).focus({ preventScroll: true });
    }
  }

  function invalidateReview(outdated = false) {
    if (outdated && !review.result) return;
    Object.assign(review, { outdated, error: "", result: null, selected: null, record: null, report: null });
    renderReview();
    syncActivityControls();
  }

  async function openReviewRecord() {
    const finding = currentReviewFinding();
    if (!finding || $("review-open-exchange").disabled) return;
    const record = { id: finding.exchangeId, message: null, error: "" };
    review.record = record;
    const render = () => renderSavedExchange("review", review.record);
    render();
    $("review-record-close").focus({ preventScroll: true });
    await loadSavedExchange(record, () => review.record === record, render);
  }

  function closeReviewRecord() {
    review.record = null;
    renderSavedExchange("review", null);
    $("review-open-exchange").focus({ preventScroll: true });
  }

  function syncReviewReport(blocked) {
    const report = review.report;
    const showing = Boolean(report);
    $("review-split").hidden = showing;
    $("review-report-panel").hidden = !showing;
    const document = $("review-report-document");
    const text = report?.preview?.document ?? "";
    document.hidden = !text;
    if (document.textContent !== text) document.textContent = text;
    if (!report) return;
    const mode = $("review-report-mode");
    mode.value = report.mode;
    mode.options[1].disabled = !report.selected;
    mode.disabled = blocked || report.loading;
    $("review-report-close").disabled = report.saving;
    $("review-report-save").disabled = blocked || report.loading || !report.preview;
    const retry = $("review-report-retry");
    retry.hidden = !report.error || Boolean(report.preview);
    retry.disabled = blocked || report.loading;
    $("review-report-panel").setAttribute("aria-busy", String(report.loading || report.saving));
    const status = $("review-report-status");
    status.dataset.error = String(Boolean(report.error));
    const key = report.saving ? "reviewReportWriting" : report.loading ? "reviewReportPreparing"
      : report.error || (report.saved ? "reviewReportSaved" : "reviewReportCount");
    const message = tr(key, { count: humanNumber(report.preview?.count ?? 0) });
    if (status.textContent !== message) status.textContent = message;
  }

  function reviewReportSelection(report) {
    const selected = report.mode === "selected" ? report.selected : null;
    return { scopeOnly: report.scopeOnly, rule: selected?.rule ?? (report.filter || null), exchangeId: selected?.exchangeId ?? null };
  }

  function matchesReviewReport(reply, report, selection) {
    if (reply.ok !== true || Object.keys(reply).length !== 4 || !evidenceDigest.test(literal(reply.digest))) return false;
    const { scanned, skipped, limited } = report.result;
    const { scopeOnly, rule, exchangeId } = selection;
    const findings = report.result.findings.filter(row => (!rule || row.rule === rule) && (!exchangeId || row.exchangeId === exchangeId))
      .map(({ exchangeId, rule, occurrences, source }) => ({ exchangeId, rule, occurrences, source }));
    const document = { format: "wiresift-passive-review", version: 1, scopeOnly, coverage: { scanned, skipped, limited }, findings };
    // Display the preview only if its exact bytes contain the reviewed fields and rows.
    return reply.count === findings.length && reply.document === JSON.stringify(document, null, 2) + "\n";
  }

  function discardOutdatedReviewReport() {
    invalidateReview(true);
    syncControls();
    if (!$("review-panel").hidden) $("review-run").focus({ preventScroll: true });
  }

  async function prepareReviewReport() {
    const report = review.report;
    if (!report || report.loading || workspaceLocked()) return;
    const mode = $("review-report-mode");
    const restoreFocus = document.activeElement === mode || document.activeElement === $("review-report-retry");
    const selection = reviewReportSelection(report);
    Object.assign(report, { loading: true, error: "", saved: false, preview: null });
    syncReviewControls();
    const reply = await send({ action: "reviewReportPreview", ...selection }, () => review.report === report);
    if (review.report !== report) return;
    report.loading = false;
    if (reply.error === "evidence_changed") {
      discardOutdatedReviewReport();
      return;
    }
    if (matchesReviewReport(reply, report, selection)) report.preview = reply;
    else report.error = reportedError(reply, "review_report_failed");
    syncReviewControls();
    if (restoreFocus && document.activeElement === document.body && !$("review-panel").hidden) mode.focus({ preventScroll: true });
  }

  function openReviewReport() {
    if ($("review-report-open").disabled) return;
    review.report = { result: review.result, scopeOnly: review.scopeOnly, filter: review.filter, selected: currentReviewFinding(),
      mode: "visible", loading: false, saving: false, saved: false, preview: null, error: "" };
    review.record = null;
    renderSavedExchange("review", null);
    syncReviewControls();
    $("review-report-close").focus({ preventScroll: true });
    void prepareReviewReport();
  }

  function closeReviewReport() {
    if (!review.report || review.report.saving) return;
    review.report = null;
    syncReviewControls();
    $("review-report-open").focus({ preventScroll: true });
  }

  async function saveReviewReport() {
    if ($("review-report-save").disabled) return;
    const report = review.report;
    const digest = report.preview.digest;
    Object.assign(report, { saving: true, error: "", saved: false });
    syncControls();
    const reply = await send({ action: "reviewReportSave", ...reviewReportSelection(report), digest, locale: state.locale },
      () => review.report === report);
    if (review.report !== report) return;
    report.saving = false;
    if (reply.ok === true && Object.keys(reply).length === 2 && reply.digest === digest) report.saved = true;
    else if (!(reply.ok === true && reply.cancelled === true)) {
      report.error = reportedError(reply, "evidence_save_unconfirmed");
      if (report.error === "evidence_changed") {
        discardOutdatedReviewReport();
        return;
      }
    }
    syncControls();
    if (document.activeElement === document.body && !$("review-panel").hidden) $("review-report-save").focus({ preventScroll: true });
  }

  function usableActivityDetail(detail) {
    if (detail === null) return true;
    if (!detail || typeof detail !== "object" || Array.isArray(detail)
        || Object.keys(detail).length !== 4) return false;
    const identifier = (value, limit) => value === null || (typeof value === "string" && value.length <= limit
      && /^[a-z][a-z0-9_]*$/.test(value));
    return identifier(detail.code, 64) && identifier(detail.stage, 64) && identifier(detail.reason, 256)
      && (detail.host === null || (typeof detail.host === "string" && detail.host.length <= 255
        && /^[a-z0-9.:[\]_-]+$/i.test(detail.host)));
  }

  function usableActivityEvent(row) {
    return row && (Object.keys(row).length === 6 || (Object.keys(row).length === 7
      && Object.hasOwn(row, "detail") && usableActivityDetail(row.detail)))
      && typeof row.module === "string" && typeof row.severity === "string"
      && activityEvents.get(row.event) === `${row.module}/${row.severity}`
      && typeof row.timeUtc === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(row.timeUtc)
      && (row.session === null || (typeof row.session === "string"
        && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(row.session))) && validProjectId(row.count);
  }

  function activityEventTitle(row) {
    if (row.detail?.reason) return tr(`diag_reason_${row.detail.reason}`) || row.detail.reason;
    return tr(`diag_event_${row.event}`);
  }

  function activityModule(row) {
    return row.module === "tls" ? "TLS" : tr(activityModules[row.module]);
  }

  function activityDetailLabel(kind, value) {
    if (!value) return "";
    const translated = tr(`diag_${kind}_${value}`);
    return translated ? `${translated} (${value})` : value;
  }

  function renderActivityDetails() {
    const row = activity.events.find(entry => entry.key === activity.selected);
    const panel = $("activity-event-details");
    if (!row) {
      panel.replaceChildren(node("p", tr(state.project ? "activityChooseEvent" : "activityOpenProject"), "empty"));
      return;
    }
    const number = new Intl.NumberFormat(state.locale);
    const fields = [
      ["activityRecordedAt", row.timeUtc], ["activitySeverity", tr(activitySeverities[row.severity])],
      ["activityModule", activityModule(row)],
    ];
    if (row.detail?.code) fields.push(["activityFailureCode", activityDetailLabel("event", row.detail.code)]);
    if (row.detail?.stage) fields.push(["activityFailureStage", activityDetailLabel("stage", row.detail.stage)]);
    if (row.detail?.host) fields.push(["activityFailureHost", row.detail.host]);
    if (row.detail?.reason) fields.push(["activityFailureReason", activityDetailLabel("reason", row.detail.reason)]);
    fields.push(["activityEventCode", row.event], ["activitySession", row.session ?? "—"],
      ["activityCount", number.format(BigInt(row.count))]);
    const session = row.session ? activity.events.filter(entry => entry.session === row.session) : [];
    const start = session.find(entry => entry.event === "proxy_started" || entry.event === "relay_started");
    const stop = session.find(entry => entry.event === "capture_stopped");
    if (start && start !== row) fields.push(["activitySessionStarted", start.timeUtc]);
    if (stop && stop !== row) fields.push(["activitySessionStopped", stop.timeUtc]);

    const failureContext = row.detail ? [row.detail.host, row.detail.stage
      ? tr(`diag_stage_${row.detail.stage}`) || row.detail.stage : ""].filter(Boolean).join(" · ") : "";
    panel.replaceChildren(
      node("h3", activityEventTitle(row), "activity-detail-summary"),
      node("p", failureContext || tr(`diag_detail_${row.event}`), "activity-detail-description"),
    );
    const check = (row.detail?.reason && tr(`diag_check_reason_${row.detail.reason}`))
      || tr(`diag_check_${row.event}`);
    if (check) {
      const next = node("section", "", "activity-next-check");
      next.append(node("h4", tr("activityNextCheck")), node("p", check));
      panel.append(next);
    }
    panel.append(valuesList(fields.map(([key, value]) => ({ name: tr(key), value }))));
    if (!row.session) return;

    const related = session.filter(entry => entry !== row);
    const context = node("section", "", "activity-related");
    context.append(node("h4", tr("activityRelatedEvents")));
    if (related.length) {
      const entries = related.slice(0, 6);
      if (related.length > entries.length) {
        context.append(node("p", tr("activityRelatedShown", { shown: number.format(entries.length), total: number.format(related.length) }), "muted"));
      }
      const list = node("ol");
      list.setAttribute("role", "list");
      for (const entry of entries) {
        const item = node("li");
        const time = node("time", entry.timeUtc, "muted");
        time.dateTime = entry.timeUtc;
        const count = tr("activityRelatedCount", { count: number.format(BigInt(entry.count)) });
        item.append(node("span", activityEventTitle(entry)), time, node("span", count, "muted"));
        list.append(item);
      }
      context.append(list);
    } else context.append(node("p", tr("activityNoRelatedEvents"), "muted"));
    panel.append(context);
  }

  function selectActivityEvent(key, takeFocus = false) {
    const changed = activity.selected !== key;
    activity.selected = key;
    const buttons = $("activity-rows").querySelectorAll("button");
    for (const [index, button] of buttons.entries()) {
      const selected = key !== null && button.dataset.activityKey === key;
      button.tabIndex = selected || (key === null && index === 0) ? 0 : -1;
      button.setAttribute("aria-current", String(selected));
      button.closest("tr").dataset.selected = String(selected);
      if (selected && takeFocus) button.focus();
    }
    renderActivityDetails();
    if (changed) $("activity-event-details").scrollTop = 0;
  }

  function renderActivityRows() {
    const query = $("activity-search").value.trim().toLocaleLowerCase(state.locale);
    const severity = $("activity-severity").value;
    const list = $("activity-rows");
    const restoreFocus = list.contains(document.activeElement);
    const fragment = document.createDocumentFragment();
    let visible = 0;
    let retained = false;
    for (const row of activity.events) {
      if (severity && severity !== row.severity) continue;
      const title = activityEventTitle(row);
      const level = tr(activitySeverities[row.severity]);
      if (query && ![title, level, activityModule(row), row.event, row.module, row.session ?? "", row.timeUtc,
        row.detail?.code ?? "", row.detail?.stage ?? "", row.detail?.host ?? "", row.detail?.reason ?? "",
        activityDetailLabel("stage", row.detail?.stage), activityDetailLabel("reason", row.detail?.reason)]
        .some(value => value.toLocaleLowerCase(state.locale).includes(query))) continue;
      const trNode = node("tr");
      cell(trNode, row.timeUtc.replace("T", " ").slice(0, -1));
      cell(trNode, level, row.severity === "error" ? "status-error" : row.severity === "warning" ? "status-warn" : "muted");
      const button = node("button", title, "row-button");
      button.type = "button";
      button.dataset.activityKey = row.key;
      const context = [row.detail?.host, activityDetailLabel("stage", row.detail?.stage),
        activityDetailLabel("reason", row.detail?.reason)].filter(Boolean);
      if (context.length) button.append(node("small", context.join(" · "), "activity-event-context"));
      cell(trNode, "").append(button);
      fragment.append(trNode);
      retained ||= row.key === activity.selected;
      ++visible;
    }
    list.replaceChildren(fragment);
    const first = list.querySelector("button");
    selectActivityEvent(retained ? activity.selected : first?.dataset.activityKey ?? null, restoreFocus);
    if (restoreFocus && !first) $("activity-search").focus();
    const empty = $("activity-empty");
    empty.hidden = visible > 0 || activity.loading || Boolean(activity.error);
    empty.textContent = tr(!state.project ? "activityOpenProject" : query || severity ? "activityNoMatches" : "activityEmpty");
    const status = $("activity-status");
    status.dataset.error = String(Boolean(activity.error));
    status.textContent = !state.project ? "" : activity.error ? tr(activity.error) : activity.loading ? tr("activityLoading")
      : tr("activityShown", { count: humanNumber(visible) });
  }

  async function loadActivity() {
    if (!state.project) {
      activity.events = [];
      activity.selected = null;
      activity.loading = false;
      activity.request = null;
      activity.error = "";
      syncActivityControls();
      renderActivityRows();
      return;
    }
    if (activity.loading) return;
    const request = { generation: projectGeneration, project: state.project };
    activity.request = request;
    activity.loading = true;
    activity.error = "";
    syncActivityControls();
    renderActivityRows();
    const isCurrent = () => activity.request === request && projectGeneration === request.generation
      && state.project === request.project;
    const result = await send({ action: "diagnostics" }, isCurrent);
    if (!isCurrent()) return;
    activity.request = null;
    activity.loading = false;
    if (result.ok === true && Array.isArray(result.events) && result.events.length <= 1024 && result.events.every(usableActivityEvent)) {
      const occurrences = new Map();
      activity.events = result.events.map(row => {
        const signature = JSON.stringify([row.timeUtc, row.event, row.session, row.count, row.detail ?? null]);
        const occurrence = (occurrences.get(signature) ?? 0) + 1;
        occurrences.set(signature, occurrence);
        return { ...row, key: `${signature}|${occurrence}` };
      });
    } else activity.error = result.error === "busy" ? "busy" : "diagnostics_unavailable";
    syncActivityControls();
    renderActivityRows();
  }

  function syncActivityControls() {
    const recent = activity.tab === "recent";
    $("activity-recent").hidden = !recent;
    $("activity-diagnostics").hidden = recent;
    for (const [id, active] of [["activity-recent-tab", recent], ["activity-diagnostics-tab", !recent]]) {
      const tab = $(id);
      if (active) tab.setAttribute("aria-current", "page");
      else tab.removeAttribute("aria-current");
    }
    $("activity-project").textContent = state.project ? tr("activityForProject", { project: state.project }) : "";
    $("activity-refresh").disabled = !state.project || activity.loading;
    $("activity-search").disabled = $("activity-severity").disabled = !state.project;
    $("activity-events").setAttribute("aria-busy", String(activity.loading));
    $("activity-capture").hidden = !captureAvailable;
    const phase = capturePhase();
    const stateLabel = $("activity-capture-state");
    stateLabel.dataset.state = phase;
    stateLabel.textContent = tr(captureLabels[phase]);
    $("activity-capture-counts").hidden = !capture.snapshot;
    $("activity-capture-counts").textContent = captureCounts(capture.snapshot);
    const warning = $("activity-capture-warning");
    const warnKey = capture.error || (capture.snapshot?.writerFailed ? "captureWriterFailed" : "")
      || (capture.snapshot?.diagnosticDrops ? "captureDiagnosticDropsWarning" : "");
    warning.hidden = !warnKey;
    warning.textContent = warnKey ? tr(warnKey) : "";
    const previous = activity.lastImport;
    const key = har?.pending === "harImporting" ? har.pending : previous?.status ?? (state.project ? "activityNoImport" : "openPrompt");
    const importState = $("activity-import-state");
    const text = tr(key, previous?.status === "harImported" ? {
      imported: humanNumber(previous.imported), duplicates: humanNumber(previous.duplicates),
    } : {});
    if (importState.textContent !== text) importState.textContent = text;
    const reviewState = $("activity-review-state");
    const progress = reviewProgress();
    if (reviewState.textContent !== progress) reviewState.textContent = progress;
  }

  function openActivity() {
    if (activity.open || $("workspace-activity").disabled) return;
    closeStandaloneTools();
    closeProjectSearch(false);
    closeDecoder(false);
    closeWorkbench(false);
    closeOrganizer(false);
    closeComparison(false);
    closeSettings(false);
    current().scrollTop = $("history-scroll").scrollTop;
    activity.open = true;
    syncControls();
    $(`activity-${activity.tab}-tab`).focus({ preventScroll: true });
    if (activity.tab === "diagnostics") void loadActivity();
  }

  function selectActivityTab(tab) {
    if (activity.tab === tab) return;
    activity.tab = tab;
    syncActivityControls();
    if (tab === "diagnostics") void loadActivity();
  }

  function closeActivity(takeFocus = true) {
    if (!activity.open) return;
    activity.open = false;
    syncControls();
    $("history-scroll").scrollTop = current().scrollTop;
    if (takeFocus) focusWorkspace({ preventScroll: true });
  }

  function closeStandaloneTools() {
    if (variants.open) closeVariants(false);
    if (comparisonInput.open) closeComparisonInput(false);
    closeTrafficStatistics(false);
  }

  function openStandaloneTool(tool) {
    if ($(`workspace-${tool}`).disabled) return;
    const alreadyOpen = { variants: variants.open, comparer: comparisonInput.open, statistics: trafficStatistics.open };
    if (alreadyOpen[tool]) {
      if (comparison) closeComparison();
      else focusWorkspace({ preventScroll: true });
      return;
    }
    closeStandaloneTools();
    closeProjectSearch(false);
    closeActivity(false);
    closeDecoder(false);
    closeWorkbench(false);
    closeOrganizer(false);
    closeComparison(false);
    closeSettings(false);
    current().scrollTop = $("history-scroll").scrollTop;
    if (tool === "variants") openVariants();
    else if (tool === "comparer") openComparisonInput();
    else {
      trafficStatistics.open = true;
      syncControls();
      focusWorkspace({ preventScroll: true });
    }
  }

  function ensureProxyTabVisible() {
    const nav = $("proxy-tabs");
    if (nav.hidden) return;
    const scroll = nav.querySelector(".proxy-tab-scroll");
    const selected = scroll.querySelector('[aria-current="page"]');
    if (!selected) return;
    const bounds = scroll.getBoundingClientRect();
    const tab = selected.getBoundingClientRect();
    if (tab.left < bounds.left) scroll.scrollLeft -= bounds.left - tab.left;
    else if (tab.right > bounds.right) scroll.scrollLeft += tab.right - bounds.right;
  }

  function syncSubview() {
    const open = settings.source !== null;
    const fromProxy = settings.source === "proxy";
    const comparing = Boolean(comparison);
    const comparingDraft = comparison?.origin === "workbench";
    const comparingVariant = comparison?.origin === "variants";
    const comparingInputs = comparison?.origin === "input";
    const editingComparison = comparisonInput.open && !comparingInputs;
    const decoding = decoder.open;
    const editing = workbench.open && !comparingDraft;
    const organizing = organizer.open;
    const searching = projectSearch.open;
    const statistics = trafficStatistics.open;
    const standalone = variants.open || comparisonInput.open || statistics;
    const overWorkspace = open || comparing || decoding || editing || organizing || activity.open || searching || standalone;
    const targetNav = state.view === "target" && !overWorkspace;
    const proxyNav = state.view === "proxy" && (!overWorkspace || fromProxy);
    const scopeOpen = targetNav && scope.open;
    const apiOpen = targetNav && api.open;
    const reviewOpen = targetNav && review.open;
    const mapCompareOpen = targetNav && mapCompare.open;
    const analysisOpen = targetNav && Boolean(resourceAnalysis.selection);
    const savingReport = review.report?.saving === true || resourceAnalysis.report?.saving === true;
    const workspace = document.querySelector(".workspace");
    workspace.dataset.settingsOpen = String(open);
    workspace.dataset.comparing = String(comparing);
    workspace.dataset.comparer = String(comparisonInput.open);
    workspace.dataset.variants = String(variants.open);
    workspace.dataset.decoding = String(decoding);
    workspace.dataset.workbench = String(editing);
    workspace.dataset.organizer = String(organizing);
    workspace.dataset.activity = String(activity.open);
    workspace.dataset.projectSearch = String(searching);
    workspace.dataset.statistics = String(statistics);
    workspace.dataset.scope = String(scopeOpen);
    workspace.dataset.api = String(apiOpen);
    workspace.dataset.review = String(reviewOpen);
    workspace.dataset.mapCompare = String(mapCompareOpen);
    workspace.dataset.resourceAnalysis = String(analysisOpen);
    $("target-tabs").hidden = !targetNav;
    $("proxy-tabs").hidden = !proxyNav;
    for (const [id, active] of [["proxy-history-tab", proxyNav && !fromProxy], ["proxy-settings-toggle", proxyNav && fromProxy]]) {
      if (active) $(id).setAttribute("aria-current", "page");
      else $(id).removeAttribute("aria-current");
    }
    document.querySelector(".subbar-row").hidden = fromProxy;
    for (const [id, active] of [["target-site-map", siteMapOpen()], ["target-scope", scope.open],
      ["target-api", api.open], ["target-review", review.open], ["target-map-compare", mapCompare.open],
      ["target-resource-analysis", analysisOpen]]) {
      const tab = $(id);
      tab.disabled = api.pending || review.pending || savingReport || mapCompare.pending;
      if (active) tab.setAttribute("aria-current", "page");
      else tab.removeAttribute("aria-current");
    }
    $("scope-panel").hidden = !scopeOpen;
    $("api-panel").hidden = !apiOpen;
    $("review-panel").hidden = !reviewOpen;
    $("map-compare-panel").hidden = !mapCompareOpen;
    $("target-resource-analysis").hidden = $("resource-analysis-panel").hidden = !analysisOpen;
    $("proxy-settings-panel").hidden = !open;
    $("comparison-panel").hidden = $("compare-back").hidden = !comparing;
    $("comparison-input-panel").hidden = !editingComparison;
    $("variants-panel").hidden = !variants.open || comparingVariant;
    const compareBack = $("compare-back");
    const compareBackKey = comparingInputs ? "comparerBackInputs" : comparingVariant ? "backToVariants"
      : comparingDraft ? "backToWorkbench" : "backToHistory";
    if (compareBack.dataset.i18n !== compareBackKey) {
      compareBack.dataset.i18n = compareBackKey;
      compareBack.textContent = tr(compareBackKey);
    }
    $("decoder-panel").hidden = !decoding;
    $("workbench-panel").hidden = !editing;
    $("organizer-panel").hidden = !organizing;
    $("activity-panel").hidden = !activity.open;
    $("project-search-panel").hidden = $("project-search-back").hidden = !searching;
    $("traffic-statistics-panel").hidden = $("traffic-statistics-back").hidden = !statistics;
    $("history-controls").hidden = $("workspace-body").hidden = overWorkspace
      || scopeOpen || apiOpen || reviewOpen || mapCompareOpen || analysisOpen;
    if ($("workspace-body").hidden && !evidence?.saving) evidence = null;
    if (($("workspace-body").hidden || state.view !== "proxy") && har && !harBusy() && !activity.open) {
      har = null;
      renderHARRows();
    }
    const activeWorkspace = statistics ? "statistics" : searching ? "search" : activity.open ? "activity" : organizing ? "organizer"
      : variants.open ? "variants" : comparisonInput.open ? "comparer"
      : editing || comparingDraft ? "workbench"
      : decoding ? "decoder" : open ? (fromProxy ? "proxy" : "settings") : state.view;
    for (const name of ["proxy", "search", "target", "workbench", "variants", "organizer", "decoder", "comparer", "statistics", "activity", "settings"]) {
      const button = $(`workspace-${name}`);
      if (activeWorkspace === name) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }

    const blocked = state.projectAction !== null || pendingAnnotation !== null || evidence?.saving === true
      || harBusy() || api.pending || review.pending || savingReport || mapCompare.pending || historyDisplay.saving || listenerSettings.saving;
    $("workspace-settings").disabled = $("workspace-decoder").disabled = $("workspace-workbench").disabled = $("workspace-organizer").disabled
      = $("workspace-search").disabled = $("workspace-variants").disabled = $("workspace-comparer").disabled
      = $("workspace-statistics").disabled = blocked;
    $("workspace-activity").disabled = state.projectAction !== null || pendingAnnotation !== null || evidence?.saving === true || savingReport;
    $("proxy-history-tab").disabled = fromProxy && blocked;
    const toggle = $("proxy-settings-toggle");
    toggle.disabled = blocked || !captureAvailable;
    toggle.setAttribute("aria-expanded", String(fromProxy));

    const backKey = state.view === "target" ? (resourceAnalysis.selection ? "resourceAnalysisReturn"
      : scope.open ? "settingsBackScope" : api.open ? "apiBack" : review.open ? "reviewBack"
      : mapCompare.open ? "mapCompareReturn" : "settingsBackTarget")
      : "settingsBackHistory";
    for (const [id, hidden, key = backKey] of [["settings-back", settings.source !== "global"], ["decoder-back", !decoding],
      ["workbench-back", !editing, workbench.fromVariants ? "backToVariants" : backKey],
      ["organizer-back", !organizing], ["activity-back", !activity.open]]) {
      const back = $(id);
      back.hidden = hidden;
      if (back.dataset.i18n !== key) {
        back.dataset.i18n = key;
        back.textContent = tr(key);
      }
    }

    const title = $("workspace-title");
    title.classList.toggle("sr-only", targetNav || proxyNav);
    const key = statistics ? "trafficStatisticsTitle" : searching ? "projectSearchTitle" : activity.open ? "activity" : organizing ? "organizer"
      : variants.open ? "variantsTitle" : comparisonInput.open ? "comparerTitle"
      : comparingDraft ? "compareDraftTitle" : editing ? "workbench"
      : decoding ? "decoder" : comparing ? "compareTitle" : open ? (fromProxy ? "proxySettings" : "settings")
      : scopeOpen ? "scope" : apiOpen ? "apiTitle" : reviewOpen ? "reviewTitle" : mapCompareOpen ? "mapCompareTitle"
        : analysisOpen ? "resourceAnalysisTitle"
        : state.view === "target" ? "siteMap" : "history";
    if (title.dataset.i18n !== key) {
      title.dataset.i18n = key;
      title.textContent = tr(key);
    }
    const selectedProxyTab = proxyNav ? fromProxy ? "settings" : "history" : null;
    if (visibleProxyTab !== selectedProxyTab) {
      visibleProxyTab = selectedProxyTab;
      ensureProxyTabVisible();
    }
  }

  function normalizeListenerHost(host) {
    if (typeof host !== "string" || !host.length || host.length > 45) return null;
    if (host.includes(":")) {
      if (/[^0-9a-f:.]/i.test(host)) return null;
      try {
        const address = new URL(`http://[${host}]/`).hostname.slice(1, -1);
        if (address !== "::" && !address.startsWith("ff") && !address.startsWith("::ffff:")) return address;
      } catch {
        return null;
      }
      return null;
    }
    if (!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(host) || /[^0-9.]/.test(host)) return null;
    const octets = host.split(".").map(Number);
    return octets.some(value => value > 255) || (octets[0] >= 224 && octets[0] <= 239) || host === "255.255.255.255"
      ? null : host;
  }

  function listenerHost() {
    const preset = $("capture-host").value;
    if (preset === "custom") return normalizeListenerHost($("capture-custom-host").value.trim());
    return captureHostPresets.has(preset) ? preset : null;
  }

  function listenerConfig() {
    const input = $("capture-port");
    const port = input.value === "" ? 0 : input.valueAsNumber;
    const bindHost = listenerHost();
    return input.validity.valid && Number.isInteger(port) && port >= 0 && port <= 65535 && bindHost
      ? { bindHost, port } : null;
  }

  function listenerConfigError(config, index) {
    if (!config) return listenerHost() === null ? "captureInvalidHost" : "captureInvalidPort";
    return config.port && settings.listeners.some((listener, other) => other !== index && listener.port === config.port)
      ? "captureDuplicatePort" : "";
  }

  function normalizeUpstreamHost(host) {
    if (typeof host !== "string" || !host.length || host.length > 254) return null;
    const bracketed = host.startsWith("[");
    if (bracketed && (!host.endsWith("]") || !host.includes(":"))) return null;
    const literal = bracketed ? host.slice(1, -1) : host;
    const address = normalizeListenerHost(literal);
    if (address) return address === "0.0.0.0" ? null : address;
    if (/[^a-z0-9.-]/i.test(host)) return null;
    const labels = host.replace(/\.$/, "").split(".");
    if (labels.join(".").length > 253 || /^\d+$/.test(labels.at(-1))
        || labels.every(label => /^(?:\d+|0x[0-9a-f]+)$/i.test(label))
        || labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) return null;
    return host.toLowerCase();
  }

  function normalizeDnsHostname(value) {
    if (typeof value !== "string") return null;
    const host = normalizeUpstreamHost(value.trim());
    return host && !normalizeListenerHost(host) ? host.replace(/\.$/, "") : null;
  }

  function normalizeDnsAddress(value) {
    if (typeof value !== "string") return null;
    const input = value.trim().replace(/^\[([0-9a-f:.]+)\]$/i, "$1");
    const address = normalizeListenerHost(input);
    if (!address || address === "0.0.0.0"
        || (address.includes(".") && (Number(address.split(".")[0]) < 1
          || Number(address.split(".")[0]) >= 240))) return null;
    return address;
  }

  function normalizeRoutePattern(value) {
    if (typeof value !== "string" || !value.length || value.length > 253 || /[^\x00-\x7f]/.test(value)) return null;
    const pattern = value.toLowerCase().replace(/\.$/, "");
    const literal = pattern.startsWith("[") && pattern.endsWith("]") ? pattern.slice(1, -1) : pattern;
    const address = normalizeListenerHost(literal);
    if (address) return address;
    return pattern && !pattern.startsWith(".") && !pattern.endsWith(".") && !pattern.includes("..")
      && /^[a-z0-9.*?-]+$/.test(pattern) ? pattern : null;
  }

  function effectiveUpstreamRules(network) {
    return network.upstreamRules?.length ? network.upstreamRules
      : network.upstream ? [{ destinationHost: "*", proxy: network.upstream, description: "" }] : [];
  }

  function parseNetworkSettings(network) {
    if (!network || !Object.hasOwn(network, "upstream") || !Object.hasOwn(network, "dnsPreference")
        || Object.keys(network).some(key => !["dnsPreference", "upstream", "upstreamRules", "tlsInspection", "dnsOverrides"].includes(key))
        || (Object.hasOwn(network, "tlsInspection") && typeof network.tlsInspection !== "boolean")
        || !networkDnsLabels.has(network.dnsPreference)) return null;
    const tlsInspection = network.tlsInspection === true;
    const raw = Object.hasOwn(network, "dnsOverrides") ? network.dnsOverrides : [];
    if (!Array.isArray(raw) || raw.length > dnsOverrideLimit) return null;
    const dnsOverrides = [];
    const names = new Set();
    for (const rule of raw) {
      const hostname = normalizeDnsHostname(rule?.hostname ?? "");
      const address = normalizeDnsAddress(rule?.address ?? "");
      if (!hostname || !address || typeof rule.enabled !== "boolean" || Object.keys(rule).length !== 3
          || names.has(hostname)) return null;
      names.add(hostname);
      dnsOverrides.push({ hostname, address, enabled: rule.enabled });
    }
    let upstream = null;
    if (network.upstream !== null) {
      const host = normalizeUpstreamHost(network.upstream?.host);
      const port = network.upstream?.port;
      if (!host || Object.keys(network.upstream).length !== 2 || !Number.isInteger(port)
          || port < 1 || port > 65535) return null;
      upstream = { host, port };
    }
    const rawRules = network.upstreamRules ?? [];
    if (!Array.isArray(rawRules) || rawRules.length > upstreamRuleLimit
        || (Object.hasOwn(network, "upstreamRules") && upstream)) return null;
    const upstreamRules = [];
    for (const rawRule of rawRules) {
      if (!rawRule || Object.keys(rawRule).length !== 3 || !Object.hasOwn(rawRule, "description")
          || !Object.hasOwn(rawRule, "destinationHost") || !Object.hasOwn(rawRule, "proxy")) return null;
      const destinationHost = normalizeRoutePattern(rawRule.destinationHost);
      const description = rawRule.description;
      if (!destinationHost || typeof description !== "string" || utf8Encoder.encode(description).length > 160
          || /[\x00-\x1f\x7f]/.test(description)) return null;
      let proxy = null;
      if (rawRule.proxy !== null) {
        const host = normalizeUpstreamHost(rawRule.proxy?.host);
        const port = rawRule.proxy?.port;
        if (!host || Object.keys(rawRule.proxy).length !== 2 || !Number.isInteger(port)
            || port < 1 || port > 65535) return null;
        proxy = { host, port };
      }
      upstreamRules.push({ destinationHost, proxy, description: description.trim() });
    }
    return { dnsPreference: network.dnsPreference, upstream,
      ...(upstream ? {} : { upstreamRules }), tlsInspection, dnsOverrides };
  }

  function sameNetwork(left, right) {
    const leftRules = effectiveUpstreamRules(left);
    const rightRules = effectiveUpstreamRules(right);
    return left.dnsPreference === right.dnsPreference && left.tlsInspection === right.tlsInspection
      && leftRules.length === rightRules.length
      && leftRules.every((rule, index) => rule.destinationHost === rightRules[index].destinationHost
        && rule.proxy?.host === rightRules[index].proxy?.host && rule.proxy?.port === rightRules[index].proxy?.port
        && rule.description === rightRules[index].description)
      && left.dnsOverrides.length === right.dnsOverrides.length
      && left.dnsOverrides.every((rule, index) => rule.hostname === right.dnsOverrides[index].hostname
        && rule.address === right.dnsOverrides[index].address && rule.enabled === right.dnsOverrides[index].enabled);
  }

  function listenerDocument(listeners, autoStart, network = listenerSettings.network) {
    const document = { version: 1, listeners, autoStart };
    if (!sameNetwork(network, defaultNetwork)) document.network = network;
    return JSON.stringify(document);
  }

  function listenerSettingsState() {
    return { baseline: "", autoStart: false, autoPending: false, autoScheduled: false,
      loading: false, saving: false, saved: false, error: "", network: defaultNetwork, networkSaved: false,
      dnsDrafts: [], dnsEditorIndex: null, upstreamDrafts: [], upstreamEditorIndex: null };
  }

  function parseListenerDocument(document) {
    if (typeof document !== "string" || utf8Encoder.encode(document).length > listenerDocumentLimit) return null;
    let data;
    try { data = JSON.parse(document); } catch { return null; }
    const hasNetwork = data && Object.hasOwn(data, "network");
    if (!data || !Object.hasOwn(data, "listeners") || Object.keys(data).length !== (hasNetwork ? 4 : 3) || data.version !== 1
        || typeof data.autoStart !== "boolean" || !Array.isArray(data.listeners)
        || !data.listeners.length || data.listeners.length > captureListenerLimit) return null;
    const network = hasNetwork ? parseNetworkSettings(data.network) : defaultNetwork;
    if (!network) return null;
    const fixedPorts = new Set();
    const listeners = [];
    for (const config of data.listeners) {
      const bindHost = normalizeListenerHost(config?.bindHost);
      if (!bindHost || Object.keys(config).length !== 2
          || !Number.isInteger(config.port) || config.port < 0 || config.port > 65535
          || (config.port !== 0 && fixedPorts.has(config.port))) return null;
      if (config.port) fixedPorts.add(config.port);
      listeners.push({ bindHost, port: config.port });
    }
    return { listeners, autoStart: data.autoStart, network };
  }

  async function loadListenerSettings() {
    const session = listenerSettings;
    if (!captureAvailable || !state.project || state.projectAction !== null || session.loading || session.baseline) return;
    const isCurrent = () => listenerSettings === session;
    session.loading = true;
    session.error = "";
    syncControls();
    const reply = await send({ action: "listenerSettingsLoad" }, isCurrent);
    if (!isCurrent()) return;
    session.loading = false;
    const result = reply.ok === true && Object.keys(reply).length === 2 ? parseListenerDocument(reply.settings) : null;
    if (result) {
      settings.listeners = result.listeners;
      session.autoStart = result.autoStart;
      session.autoPending = result.autoStart;
      session.network = result.network;
      session.baseline = listenerDocument(result.listeners, result.autoStart, result.network);
      editListener(0);
      setNetworkForm(session.network);
      if (settings.source && settings.category === "network") loadCaStatus();
    } else session.error = reportedError(reply, "listener_settings_load_failed");
    syncControls();
  }

  function scheduleListenerAutoStart() {
    const session = listenerSettings;
    const canStart = () => listenerSettings === session && session.autoPending && state.project && !workspaceLocked()
      && !state.pendingQuery && !proxy.readingPage && !annotationReadingPage()
      && !workbench.pending && !workbench.storage.saving && !organizer.saving;
    if (session.autoScheduled || !canStart()) return;
    session.autoScheduled = true;
    queueMicrotask(() => {
      if (canStart()) {
        switchWorkspace("proxy");
        const start = $("capture-start");
        if (!start.disabled && !start.closest("[hidden]")) {
          session.autoPending = false;
          void changeCapture("captureStart", start);
        }
      }
      session.autoScheduled = false;
    });
  }

  async function persistListenerSettings(document, network = listenerSettings.network) {
    const session = listenerSettings;
    if (!session.baseline || workspaceLocked() || !state.project) return false;
    if (document === session.baseline) return true;
    const isCurrent = () => listenerSettings === session;
    session.saving = true;
    session.saved = false;
    session.error = "";
    syncControls();
    const reply = await send({ action: "listenerSettingsSave", settings: document }, isCurrent);
    if (!isCurrent()) return false;
    session.saving = false;
    if (reply.ok === true) {
      if (Object.keys(reply).length !== 2 || reply.settings !== document) {
        dropChangedProject("listener_settings_save_unconfirmed");
        return false;
      }
      session.baseline = document;
      session.network = network;
      session.saved = true;
    } else session.error = reportedError(reply, "listener_settings_save_failed");
    syncControls();
    return reply.ok === true;
  }

  function syncListenerPreferences(locked) {
    const { baseline, autoStart, loading, saving, saved, error } = listenerSettings;
    const control = $("listener-auto-start");
    control.checked = autoStart;
    control.disabled = locked;
    const index = settings.editorIndex;
    const draft = index === null ? null : listenerConfig();
    const listeners = settings.listeners.map((stored, row) => row === index ? draft : stored);
    const dirty = listenerDocument(listeners, autoStart) !== baseline;
    $("listener-save").disabled = locked || !dirty;
    const retry = $("listener-retry");
    retry.hidden = Boolean(baseline) || !error;
    retry.disabled = loading || state.projectAction !== null || !state.project;
    const notice = $("listener-preferences-status");
    const text = error ? tr(error) : !state.project ? tr("openPrompt") : loading ? tr("listenerSettingsLoading")
      : saving ? tr("listenerSettingsSaving") : saved && !dirty ? tr("listenerSettingsSaved") : "";
    if (notice.textContent !== text) notice.textContent = text;
    notice.dataset.error = String(Boolean(error));
  }

  function setNetworkForm(network) {
    const { dnsPreference, tlsInspection, dnsOverrides } = network;
    listenerSettings.upstreamDrafts = effectiveUpstreamRules(network).map(rule => ({
      destinationHost: rule.destinationHost, proxy: rule.proxy ? { ...rule.proxy } : null,
      description: rule.description,
    }));
    listenerSettings.upstreamEditorIndex = null;
    clearUpstreamEditor();
    $("network-upstream-rules").dataset.signature = "";
    $("network-dns-preference").value = dnsPreference;
    $("network-tls-inspection").checked = tlsInspection === true;
    listenerSettings.dnsDrafts = dnsOverrides.map(rule => ({ ...rule }));
    listenerSettings.dnsEditorIndex = null;
    $("network-dns-hostname").value = $("network-dns-address").value = "";
    $("network-dns-overrides").dataset.signature = "";
  }

  function networkDraft() {
    const dnsPreference = $("network-dns-preference").value;
    const tlsInspection = $("network-tls-inspection").checked;
    const dnsOverrides = listenerSettings.dnsDrafts.map(rule => ({ ...rule }));
    const upstreamRules = listenerSettings.upstreamDrafts.map(rule => ({ ...rule,
      proxy: rule.proxy ? { ...rule.proxy } : null }));
    return { dnsPreference, upstream: null, upstreamRules, tlsInspection, dnsOverrides };
  }

  function clearUpstreamEditor() {
    $("network-rule-pattern").value = "";
    $("network-rule-route").value = "upstream";
    $("network-rule-host").value = "";
    $("network-rule-port").value = "";
    $("network-rule-description").value = "";
  }

  function upstreamEditorPending() {
    return listenerSettings.upstreamEditorIndex !== null
      || Boolean($("network-rule-pattern").value.trim() || $("network-rule-host").value.trim()
        || $("network-rule-port").value.trim() || $("network-rule-description").value.trim());
  }

  function upstreamEditorError() {
    if (!upstreamEditorPending()) return "";
    if (!normalizeRoutePattern($("network-rule-pattern").value.trim())) return "networkRuleInvalidPattern";
    if ($("network-rule-route").value === "upstream") {
      if (!normalizeUpstreamHost($("network-rule-host").value.trim())) return "networkInvalidHost";
      const port = $("network-rule-port");
      if (!port.validity.valid || !Number.isInteger(port.valueAsNumber)
          || port.valueAsNumber < 1 || port.valueAsNumber > 65535) return "networkInvalidPort";
    }
    const description = $("network-rule-description").value;
    if (utf8Encoder.encode(description).length > 160 || /[\x00-\x1f\x7f]/.test(description))
      return "networkRuleInvalidDescription";
    if (listenerSettings.upstreamEditorIndex === null && listenerSettings.upstreamDrafts.length >= upstreamRuleLimit)
      return "networkRuleLimit";
    return "";
  }

  function renderUpstreamRules(locked) {
    const list = $("network-upstream-rules");
    const rules = listenerSettings.upstreamDrafts;
    const signature = JSON.stringify([state.locale, rules]);
    if (list.dataset.signature !== signature) {
      const rows = rules.map((rule, index) => {
        const row = document.createElement("div");
        row.className = "network-rule-row";
        row.dataset.index = String(index);
        row.setAttribute("role", "listitem");
        const destination = document.createElement("span");
        destination.className = "network-rule-destination";
        destination.textContent = rule.destinationHost;
        const proxy = document.createElement("span");
        proxy.className = "network-rule-proxy";
        proxy.textContent = rule.proxy ? `${rule.proxy.host.includes(":") ? `[${rule.proxy.host}]` : rule.proxy.host}:${rule.proxy.port}` : tr("networkDirect");
        if (rule.description) {
          const description = document.createElement("span");
          description.className = "network-rule-description";
          description.textContent = rule.description;
          row.append(destination, proxy, description);
        } else row.append(destination, proxy);
        for (const [action, key] of [["edit", "networkDnsEdit"], ["remove", "networkDnsRemove"],
          ["up", "networkRuleUp"], ["down", "networkRuleDown"]]) {
          const button = document.createElement("button");
          button.type = "button";
          button.dataset.upstreamAction = action;
          button.textContent = tr(key);
          row.append(button);
        }
        return row;
      });
      if (!rows.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = tr("networkRuleEmpty");
        rows.push(empty);
      }
      list.replaceChildren(...rows);
      list.dataset.signature = signature;
    }
    for (const row of list.querySelectorAll(".network-rule-row")) {
      const index = Number(row.dataset.index);
      for (const button of row.querySelectorAll("button")) {
        button.disabled = locked || button.dataset.upstreamAction === "up" && index === 0
          || button.dataset.upstreamAction === "down" && index === rules.length - 1;
      }
    }
  }

  function addUpstreamRule() {
    if ($("network-rule-add").disabled) return;
    const proxy = $("network-rule-route").value === "direct" ? null : {
      host: normalizeUpstreamHost($("network-rule-host").value.trim()),
      port: $("network-rule-port").valueAsNumber,
    };
    const rule = { destinationHost: normalizeRoutePattern($("network-rule-pattern").value.trim()),
      proxy, description: $("network-rule-description").value.trim() };
    const index = listenerSettings.upstreamEditorIndex;
    if (index === null) listenerSettings.upstreamDrafts.push(rule);
    else listenerSettings.upstreamDrafts[index] = rule;
    listenerSettings.upstreamEditorIndex = null;
    clearUpstreamEditor();
    listenerSettings.networkSaved = false;
    listenerSettings.autoPending = false;
    syncControls();
    $("network-rule-pattern").focus();
  }

  function dnsEditorError() {
    const hostname = $("network-dns-hostname").value.trim();
    const address = $("network-dns-address").value.trim();
    if (!hostname && !address && listenerSettings.dnsEditorIndex === null) return "";
    const normalized = normalizeDnsHostname(hostname);
    if (!normalized) return "networkDnsInvalidHostname";
    if (!normalizeDnsAddress(address)) return "networkDnsInvalidAddress";
    if (listenerSettings.dnsDrafts.some((rule, index) => index !== listenerSettings.dnsEditorIndex
        && rule.hostname === normalized)) return "networkDnsDuplicate";
    if (listenerSettings.dnsEditorIndex === null && listenerSettings.dnsDrafts.length >= dnsOverrideLimit)
      return "networkDnsLimit";
    return "";
  }

  function renderDnsOverrides(locked) {
    const session = listenerSettings;
    const list = $("network-dns-overrides");
    const signature = JSON.stringify([state.locale, ...session.dnsDrafts.map(rule => [rule.hostname, rule.address])]);
    if (list.dataset.signature !== signature) {
      const rows = session.dnsDrafts.map((rule, index) => {
        const row = document.createElement("div");
        row.className = "network-dns-row";
        row.dataset.index = String(index);
        row.setAttribute("role", "listitem");
        const label = document.createElement("label");
        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.dataset.dnsToggle = "";
        checkbox.setAttribute("aria-label", tr("networkDnsRuleEnabled", { hostname: rule.hostname }));
        const host = document.createElement("span");
        host.className = "network-dns-row-host";
        host.textContent = rule.hostname;
        const address = document.createElement("span");
        address.className = "network-dns-row-address";
        address.textContent = `→ ${rule.address}`;
        label.append(checkbox, host, address);
        const edit = document.createElement("button");
        edit.type = "button";
        edit.dataset.dnsAction = "edit";
        edit.textContent = tr("networkDnsEdit");
        const remove = document.createElement("button");
        remove.type = "button";
        remove.dataset.dnsAction = "remove";
        remove.textContent = tr("networkDnsRemove");
        row.append(label, edit, remove);
        return row;
      });
      if (!rows.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = tr("networkDnsEmpty");
        rows.push(empty);
      }
      list.replaceChildren(...rows);
      list.dataset.signature = signature;
    }
    for (const row of list.querySelectorAll(".network-dns-row")) {
      const rule = session.dnsDrafts[Number(row.dataset.index)];
      const checkbox = row.querySelector("input");
      checkbox.checked = rule.enabled;
      checkbox.disabled = locked;
      for (const button of row.querySelectorAll("button")) button.disabled = locked;
    }
  }

  function addDnsOverride() {
    if ($("network-dns-add").disabled) return;
    const rule = { hostname: normalizeDnsHostname($("network-dns-hostname").value),
      address: normalizeDnsAddress($("network-dns-address").value), enabled: true };
    const index = listenerSettings.dnsEditorIndex;
    if (index === null) listenerSettings.dnsDrafts.push(rule);
    else listenerSettings.dnsDrafts[index] = { ...rule, enabled: listenerSettings.dnsDrafts[index].enabled };
    listenerSettings.dnsEditorIndex = null;
    $("network-dns-hostname").value = $("network-dns-address").value = "";
    listenerSettings.networkSaved = false;
    listenerSettings.autoPending = false;
    syncControls();
    $("network-dns-hostname").focus();
  }

  function syncNetworkSettings(locked) {
    const { baseline, network, loading, saving, networkSaved, error } = listenerSettings;
    const draft = networkDraft();
    const dirty = !sameNetwork(draft, network);
    const pendingUpstreamEditor = upstreamEditorPending();
    const upstreamError = upstreamEditorError();
    const pendingDnsEditor = listenerSettings.dnsEditorIndex !== null
      || Boolean($("network-dns-hostname").value.trim() || $("network-dns-address").value.trim());
    const ruleError = dnsEditorError();
    $("network-dns-preference").disabled = locked;
    renderUpstreamRules(locked);
    const proxyFields = $("network-rule-route").value === "upstream";
    for (const field of document.querySelectorAll(".network-rule-gateway")) field.hidden = !proxyFields;
    for (const id of ["network-rule-pattern", "network-rule-route", "network-rule-description"])
      $(id).disabled = locked;
    $("network-rule-host").disabled = $("network-rule-port").disabled = locked || !proxyFields;
    const addUpstream = $("network-rule-add");
    addUpstream.disabled = locked || !pendingUpstreamEditor || Boolean(upstreamError);
    addUpstream.textContent = tr(listenerSettings.upstreamEditorIndex === null ? "networkRuleAdd" : "networkRuleUpdate");
    $("network-rule-cancel").hidden = !pendingUpstreamEditor;
    $("network-rule-cancel").disabled = locked;
    $("network-rule-error").textContent = upstreamError ? tr(upstreamError) : "";
    $("network-rule-pattern").setAttribute("aria-invalid", String(upstreamError === "networkRuleInvalidPattern"));
    $("network-rule-host").setAttribute("aria-invalid", String(upstreamError === "networkInvalidHost"));
    $("network-rule-port").setAttribute("aria-invalid", String(upstreamError === "networkInvalidPort"));
    $("network-rule-description").setAttribute("aria-invalid", String(upstreamError === "networkRuleInvalidDescription"));
    $("network-dns-hostname").disabled = $("network-dns-address").disabled = locked;
    renderDnsOverrides(locked);
    const addRule = $("network-dns-add");
    addRule.disabled = locked || !pendingDnsEditor || Boolean(ruleError);
    const addLabel = tr(listenerSettings.dnsEditorIndex === null ? "networkDnsAdd" : "networkDnsSaveEdit");
    if (addRule.textContent !== addLabel) addRule.textContent = addLabel;
    const cancelRule = $("network-dns-cancel");
    cancelRule.hidden = !pendingDnsEditor;
    cancelRule.disabled = locked;
    $("network-dns-hostname").setAttribute("aria-invalid", String(ruleError === "networkDnsInvalidHostname"));
    $("network-dns-address").setAttribute("aria-invalid", String(ruleError === "networkDnsInvalidAddress"));
    $("network-dns-error").textContent = ruleError ? tr(ruleError) : "";
    $("network-tls-inspection").disabled = locked;
    $("network-save").disabled = locked || !dirty || pendingUpstreamEditor || pendingDnsEditor;
    const retry = $("network-retry");
    retry.hidden = Boolean(baseline) || !error;
    retry.disabled = loading || state.projectAction !== null || !state.project;
    const status = $("network-settings-status");
    const text = error ? tr(error) : !state.project ? tr("openPrompt") : loading ? tr("networkLoading")
      : saving ? tr("networkSaving") : captureLocked() ? tr("networkCaptureLocked")
        : pendingUpstreamEditor ? tr("networkRuleFinishEdit") : pendingDnsEditor ? tr("networkDnsFinishEdit")
          : dirty ? tr("networkUnsaved") : networkSaved ? tr("networkSaved") : "";
    if (status.textContent !== text) status.textContent = text;
    status.dataset.error = String(Boolean(error));

    const applied = $("network-settings-applied");
    applied.hidden = !baseline || !dirty;
    if (!applied.hidden) {
      const count = effectiveUpstreamRules(network).length;
      const route = count ? tr("networkRuleCount", { count }) : tr("networkDirect");
      applied.textContent = tr("networkSavedRoute", { route, dns: tr(networkDnsLabels.get(network.dnsPreference)) });
    }
    syncCaControls(locked);
  }

  function validCaStatus(reply) {
    return reply?.ok === true && typeof reply.present === "boolean"
      && (reply.present
        ? Object.keys(reply).length === 3 && /^[0-9a-f]{64}$/.test(reply.sha256)
        : Object.keys(reply).length === 2);
  }

  function syncCaControls(locked = workspaceLocked() || !listenerSettings.baseline) {
    const ca = caState;
    const unavailable = locked || !state.project || Boolean(ca.pending);
    $("network-ca-create").disabled = unavailable || !ca.loaded || ca.present;
    $("network-ca-export").disabled = unavailable || !ca.loaded || !ca.present;
    $("network-ca-refresh").disabled = unavailable;
    const status = $("network-ca-status");
    const key = ca.error || (ca.pending ? {
      status: "networkCaChecking", ensure: "networkCaCreating", export: "networkCaExporting",
    }[ca.pending] : !state.project ? "openPrompt" : captureLocked() ? "networkCaCaptureLocked"
      : !ca.loaded ? "networkCaNotChecked" : !ca.present ? "networkCaAbsent"
        : ca.exported ? "networkCaExported" : "networkCaReady");
    const text = tr(key, { sha256: ca.sha256 });
    if (status.textContent !== text) status.textContent = text;
    status.dataset.error = String(Boolean(ca.error));
  }

  async function manageCa(action) {
    const ca = caState;
    if (!state.project || workspaceLocked() || ca.pending) return;
    if (action === "caEnsure" && (ca.present || !ca.loaded)) return;
    if (action === "caExport" && !ca.present) return;
    const isCurrent = () => caState === ca;
    ca.pending = { caStatus: "status", caEnsure: "ensure", caExport: "export" }[action];
    ca.error = "";
    ca.exported = false;
    syncCaControls();
    const reply = await send({ action }, isCurrent);
    if (!isCurrent()) return;
    ca.pending = "";
    if (action === "caExport") {
      if (reply.ok === true && reply.cancelled === true && Object.keys(reply).length === 2) {
        syncCaControls();
        return;
      }
      if (reply.ok === true && Object.keys(reply).length === 2 && reply.sha256 === ca.sha256) ca.exported = true;
      else ca.error = reportedError(reply, "ca_export_failed");
    } else if (validCaStatus(reply) && (action !== "caEnsure" || reply.present)) {
      Object.assign(ca, { loaded: true, present: reply.present, sha256: reply.sha256 ?? "" });
    } else ca.error = reportedError(reply, "ca_unavailable");
    syncCaControls();
  }

  function loadCaStatus() {
    if (!caState.loaded && !caState.pending && state.project && !workspaceLocked()) void manageCa("caStatus");
  }

  async function saveNetworkSettings(event) {
    event.preventDefault();
    const control = $("network-save");
    if (control.disabled) return;
    const session = listenerSettings;
    const saved = parseListenerDocument(session.baseline);
    if (!saved) return;
    const network = networkDraft();
    const success = await persistListenerSettings(listenerDocument(saved.listeners, saved.autoStart, network), network);
    if (listenerSettings !== session) return;
    if (success) {
      session.networkSaved = true;
      setNetworkForm(network);
    }
    syncControls();
    if (document.activeElement === document.body && settings.source && settings.category === "network") {
      (control.disabled ? $("network-settings-status") : control).focus();
    }
  }

  function saveListenerEditor() {
    if (settings.editorIndex === null) return true;
    const config = listenerConfig();
    const error = listenerConfigError(config, settings.editorIndex);
    if (error) {
      capture.error = error;
      if (!settings.source) openSettings("proxy", false);
      syncCaptureControls();
      if (error === "captureInvalidHost") {
        ($("capture-custom-host-field").hidden ? $("capture-host") : $("capture-custom-host")).focus();
      } else $("capture-port").focus();
      return false;
    }
    if (listenerFieldErrors.has(capture.error)) capture.error = "";
    settings.listeners[settings.editorIndex] = config;
    return true;
  }

  function editListener(index) {
    settings.editorIndex = index;
    if (index === null) return;
    const { bindHost, port } = settings.listeners[index];
    const preset = captureHostPresets.has(bindHost);
    $("capture-host").value = preset ? bindHost : "custom";
    $("capture-custom-host").value = preset ? "" : bindHost;
    $("capture-port").value = String(port);
  }

  function listenerName(index) {
    return index === 0 ? tr("localProxy") : tr("listenerNumber", { number: humanNumber(index + 1) });
  }

  function listenerRows() {
    const body = $("proxy-listener-rows");
    if (body.children.length !== settings.listeners.length) {
      const prototype = $("proxy-listener-row").content.firstElementChild;
      const rows = settings.listeners.map((_, index) => {
        const row = prototype.cloneNode(true);
        row.dataset.listenerIndex = String(index);
        if (index === 0) {
          for (const [field, id] of Object.entries({
            host: "listener-host", port: "listener-port", endpoint: "listener-endpoint", state: "listener-state", edit: "capture-edit",
          })) row.querySelector(`[data-listener="${field}"]`).id = id;
        }
        return row;
      });
      body.replaceChildren(...rows);
    }
    return Array.from(body.children);
  }

  const captureEndpoints = snapshot => snapshot?.addresses ?? (snapshot?.address ? [snapshot.address] : []);

  function syncListenerSettings(locked, phase, snapshot) {
    const addresses = !capture.uncertain && snapshot?.state === "running" ? captureEndpoints(snapshot) : [];
    const label = capture.pending || capture.uncertain || phase === "running" ? phase : "stopped";
    const status = tr(label === "stopped" ? "listenerStopped" : captureLabels[label]);
    const rows = listenerRows();
    rows.forEach((row, index) => {
      const field = name => row.querySelector(`[data-listener="${name}"]`);
      const editing = settings.editorIndex === index;
      const config = editing ? listenerConfig() : settings.listeners[index];
      const name = listenerName(index);
      field("name").textContent = name;
      const host = field("host");
      host.textContent = host.title = config?.bindHost ?? (editing ? listenerHost() ?? "—" : "—");
      field("port").textContent = !config ? "—" : config.port === 0 ? tr("listenerAutomatic") : String(config.port);
      field("endpoint").textContent = addresses[index] ?? "—";
      const badge = field("state");
      badge.dataset.state = label;
      badge.textContent = status;
      const edit = field("edit");
      edit.disabled = locked;
      edit.setAttribute("aria-expanded", String(editing));
      edit.textContent = tr(editing ? "listenerDone" : "listenerEdit");
      edit.setAttribute("aria-label", editing ? edit.textContent : tr("listenerEditNamed", { listener: name }));
      const remove = field("remove");
      remove.hidden = rows.length === 1;
      remove.disabled = locked;
      remove.textContent = tr("listenerRemove");
      remove.setAttribute("aria-label", tr("listenerRemoveNamed", { listener: name }));
    });
    $("capture-editor").hidden = settings.editorIndex === null;
    if (settings.editorIndex !== null) {
      $("capture-title").textContent = tr("listenerEditNamed", { listener: listenerName(settings.editorIndex) });
    }
    $("listener-add").disabled = locked || rows.length >= captureListenerLimit;
    syncListenerPreferences(locked);
  }

  function capturePhase() {
    if (capture.pending) return capture.pending === "captureStart" ? "starting" : "stopping";
    if (capture.uncertain) return "error";
    return capture.snapshot?.state ?? (capture.error ? "error" : "idle");
  }

  function captureCounts(snapshot) {
    if (!snapshot) return "";
    const counts = tr("captureCounts", {
      saved: humanNumber(snapshot.saved), skipped: humanNumber(snapshot.skipped), failed: humanNumber(snapshot.failed),
    });
    return snapshot.diagnosticDrops > 0 ? `${counts} · ${tr("captureDiagnosticDrops", {
      count: humanNumber(snapshot.diagnosticDrops),
    })}` : counts;
  }

  function browserListenerAddresses() {
    return state.project && state.projectAction === null && capture.snapshot?.state === "running"
      && !capture.pending && !capture.uncertain ? captureEndpoints(capture.snapshot) : [];
  }

  function syncBrowserControls() {
    $("browser-controls").hidden = !browserAvailable;
    if (!browserAvailable) return;
    const newSession = browserLauncher.version !== captureVersion;
    if (newSession) Object.assign(browserLauncher, { version: captureVersion, pending: false, outcome: "" });
    const addresses = browserListenerAddresses();
    const picker = $("browser-listener");
    const labels = addresses.map((address, index) => `${listenerName(index)} · ${address}`);
    const signature = JSON.stringify(labels);
    if (picker.dataset.signature !== signature) {
      const selected = picker.selectedIndex;
      picker.dataset.signature = signature;
      picker.replaceChildren(...labels.map((label, index) => {
        const option = node("option", label);
        option.value = String(index);
        return option;
      }));
      if (selected > 0 && selected < labels.length) picker.selectedIndex = selected;
    }
    if (newSession && addresses.length) picker.selectedIndex = 0;
    $("browser-listener-field").hidden = addresses.length < 2;
    picker.disabled = addresses.length < 2 || browserLauncher.pending;
    const button = $("browser-open");
    button.disabled = !addresses.length || browserLauncher.pending;
    const waiting = Boolean(capture.pending) || capture.uncertain;
    const outcome = browserLauncher.outcome;
    const phase = !addresses.length ? (waiting ? "waiting" : "stopped")
      : browserLauncher.pending ? "opening"
        : outcome === "browserOpened" ? "opened" : outcome ? "error" : "ready";
    const tunnelOnly = listenerSettings.network.tlsInspection !== true;
    const label = { opening: "browserOpening",
      opened: tunnelOnly ? "browserHttpsTunnelOnly" : "browserOpened",
      stopped: "browser_requires_capture", error: outcome }[phase];
    const status = $("browser-status");
    const text = label ? tr(label)
      : phase === "ready" ? tr(tunnelOnly ? "browserHttpsTunnelOnly" : "browserCaAutomatic") : "";
    if (status.textContent !== text) status.textContent = text;
    status.hidden = !text;
    status.dataset.state = phase;
    if (text) button.setAttribute("aria-describedby", status.id);
    else button.removeAttribute("aria-describedby");
  }

  async function openBrowser(event) {
    const button = event.currentTarget;
    if (!browserAvailable || button.disabled || button.closest("[hidden]")) return;
    const listenerIndex = $("browser-listener").selectedIndex;
    const address = browserListenerAddresses()[listenerIndex];
    if (!address) return;
    const version = captureVersion;
    const restoreFocus = document.activeElement === button;
    const isCurrent = () => version === captureVersion && browserListenerAddresses()[listenerIndex] === address;
    browserLauncher.pending = "open";
    browserLauncher.outcome = "";
    syncBrowserControls();
    const result = await send({ action: "browserOpen", listenerIndex }, isCurrent);
    if (version !== captureVersion) return;
    browserLauncher.pending = false;
    if (isCurrent()) {
      browserLauncher.outcome = result.ok === true && Object.keys(result).length === 1
        ? "browserOpened" : browserErrors.has(result.error) ? result.error : "browser_launch_failed";
    }
    syncBrowserControls();
    if (restoreFocus && document.activeElement === document.body && !button.disabled && !button.closest("[hidden]")) {
      button.focus({ preventScroll: true });
    }
  }

  function syncCaptureControls() {
    if (!captureAvailable) return;
    const active = captureActive();
    const locked = workspaceLocked() || !listenerSettings.baseline;
    const inProxy = state.view === "proxy";
    const inSettings = settings.source !== null;
    const comparing = Boolean(comparison);
    $("capture-controls").hidden = !inProxy || inSettings || comparing || decoder.open || workbench.open || organizer.open
      || activity.open || projectSearch.open || comparisonInput.open || variants.open || trafficStatistics.open;
    syncBrowserControls();
    const hostPreset = $("capture-host");
    const hostInput = $("capture-custom-host");
    const customHost = hostPreset.value === "custom";
    const allIPv4 = listenerHost() === "0.0.0.0";
    $("capture-custom-host-field").hidden = !customHost;
    $("capture-bind-hint").hidden = !allIPv4;
    for (const control of [hostPreset, hostInput]) {
      control.disabled = locked;
      if (allIPv4) control.setAttribute("aria-describedby", "capture-bind-hint");
      else control.removeAttribute("aria-describedby");
    }
    $("capture-port").disabled = locked;
    const cannotStart = !state.project || locked || comparing || Boolean(workbench.pending)
      || workbench.storage.saving || organizer.saving || annotationReadingPage();
    $("capture-start").disabled = cannotStart || inSettings || projectSearch.open || trafficStatistics.open;
    $("listener-start-capture").disabled = cannotStart || !inProxy;
    $("capture-stop").disabled = $("listener-stop-capture").disabled = !active || Boolean(capture.pending);
    const { snapshot, error } = capture;
    const invalidHost = error === "captureInvalidHost";
    const invalidPort = !invalidHost && listenerFieldErrors.has(error);
    hostPreset.setAttribute("aria-invalid", String(invalidHost && !customHost));
    hostInput.setAttribute("aria-invalid", String(invalidHost && customHost));
    $("capture-host-error").hidden = !invalidHost;
    $("capture-port").setAttribute("aria-invalid", String(invalidPort));
    $("capture-port-error").hidden = !invalidPort;
    if (invalidPort) $("capture-port-error").textContent = tr(error);
    $("capture-settings-locked").hidden = !captureLocked();
    const phase = capturePhase();
    $("capture-status").dataset.state = phase;
    const label = tr(captureLabels[phase]);
    if ($("capture-state-label").textContent !== label) $("capture-state-label").textContent = label;
    const addresses = captureEndpoints(snapshot);
    const address = $("capture-address");
    address.hidden = addresses.length === 0;
    address.dataset.group = String(addresses.length > 1);
    address.textContent = addresses.length > 1 ? tr("listenerCount", { count: humanNumber(addresses.length) }) : addresses[0] ?? "";
    address.title = addresses.length > 1 ? addresses.join("\n") : "";
    $("capture-counts").hidden = !snapshot;
    $("capture-counts").textContent = captureCounts(snapshot);
    const warning = (listenerFieldErrors.has(error) ? "" : error) || (snapshot?.writerFailed ? "captureWriterFailed" : "")
      || (snapshot?.diagnosticDrops ? "captureDiagnosticDropsWarning" : "")
      || (inSettings ? "" : listenerSettings.error);
    $("capture-feedback").hidden = !inProxy || activity.open || projectSearch.open || comparisonInput.open || variants.open || trafficStatistics.open
      || !(capture.pending || capture.uncertain || snapshot || warning);
    const alert = $("capture-error");
    alert.hidden = !warning;
    const message = warning ? tr(warning) : "";
    if (alert.textContent !== message) alert.textContent = message;
    syncListenerSettings(locked, phase, snapshot);
    syncNetworkSettings(locked);
  }

  function syncControls() {
    if (recordContext && !recordContextValid()) closeRecordContextMenu();
    const active = current();
    const error = state.error || active.error || (active === proxy && capture.searchDeferred ? "captureSearchBusy" : "");
    const changingProject = state.projectAction !== null;
    const locked = workspaceLocked();
    const rowsLocked = readLocked();
    const pagingBlocked = rowsLocked || annotationReadingPage() || (active === proxy && capture.searchDeferred);
    const newest = $("show-latest-resources");
    newest.hidden = active !== target || !target.heldLive;
    newest.disabled = pagingBlocked;
    const projectBusy = locked || Boolean(workbench.pending) || variants.running || workbench.storage.saving || scope.saving || organizer.saving;
    $("new-project").disabled = $("open-project").disabled = projectBusy;
    $("temporary-project").disabled = projectBusy || state.projectTemporary;
    const copy = $("copy-project");
    copy.disabled = !state.project || projectBusy || state.pendingQuery || proxy.readingPage || target.readingPage;
    copy.title = captureLocked() ? tr("projectCopyStopCapture") : "";
    $("resource-search").disabled = !target.loaded || rowsLocked;
    for (const view of ["proxy", "target"]) {
      $(`workspace-${view}`).disabled = workspaceBusy() && !((decoder.open || workbench.open || organizer.open || activity.open || trafficStatistics.open
        || projectSearch.open || variants.open || comparisonInput.open) && view === state.view);
    }
    $("details-toggle").disabled = $("close-details").disabled = Boolean(pendingAnnotation);
    $("request-workbench").disabled = changingProject || pendingAnnotation !== null || !active.message?.request;
    $("request-variants").disabled = changingProject || pendingAnnotation !== null || !active.message?.request || variants.running;
    for (const side of sideNames) {
      $(`${side}-decoder`).disabled = changingProject || pendingAnnotation !== null || !active.message?.[side];
      const sourceMenu = $(`${side}-compare-source`);
      sourceMenu.hidden = locked || !active.message?.[side];
      if (sourceMenu.hidden || comparisonInput.open) sourceMenu.open = false;
    }
    for (const button of rowButtons.values()) button.disabled = rowsLocked;
    for (const entry of resources.visible) entry.button.disabled = Boolean(pendingAnnotation);
    $("newer").hidden = $("older").hidden = active === proxy;
    $("newer").disabled = pagingBlocked || active.pages.length < 2;
    $("older").disabled = pagingBlocked || active.nextBefore === null;
    const historyRetry = $("history-load-retry");
    historyRetry.hidden = active !== proxy || !proxy.historyWindow.failed;
    historyRetry.disabled = pagingBlocked || Boolean(proxy.historyWindow.loading);
    const projectName = state.projectTemporary ? tr("temporaryProject") : state.project;
    $("project-name").textContent = projectName || tr("noProject");
    $("project-name").title = projectName;
    let status;
    if (changingProject) status = tr(state.projectAction === "projectEncryptedCopy" ? "projectCopyInProgress"
      : projectOpening[state.projectAction].status);
    else if (error) status = tr(error);
    else if (active.readingPage) status = tr(active === proxy ? "historyInProgress" : "resourceLoading");
    else if (active.readingMessage) status = tr("messageInProgress");
    else status = projectName ? tr("selectedProject", { project: projectName }) : tr("noProject");
    $("status-indicator").dataset.state = !changingProject && error ? "error" : state.project ? "open" : "idle";
    $("status-text").textContent = status;
    const copyNotice = $("project-copy-notice");
    copyNotice.hidden = !state.copySaved;
    const copyText = state.copySaved ? tr("projectCopySaved") : "";
    if (copyNotice.textContent !== copyText) copyNotice.textContent = copyText;
    syncAnnotationControls();
    syncComparisonActions();
    syncSubview();
    renderEvidence();
    syncHARControls();
    syncAPIControls();
    syncReviewControls();
    syncMapCompareControls();
    syncResourceAnalysisControls();
    syncHistoryFilterControls();
    if (projectSearch.open) syncProjectSearchControls();
    if (trafficStatistics.open) syncTrafficStatistics();
    syncCaptureControls();
    if (activity.open) syncActivityControls();
    syncScopeControls();
    syncOrganizerControls();
    if (organizer.open && organizer.phase === "idle" && state.project && !locked) {
      queueMicrotask(() => { if (organizer.open) void loadOrganizer(); });
    }
    renderWorkbench();
    if (variants.open) renderVariants();
    renderVariationsGlobalStatus();
    if ($("command-palette").open) renderCommandPalette();
    scheduleListenerAutoStart();
  }

  function setLocale(locale, persist = false) {
    closeRecordContextMenu();
    state.locale = supportedLocale(locale) ?? "en";
    document.documentElement.lang = state.locale;
    $("locale").value = state.locale;
    if (persist) preference("locale", state.locale);
    void callNative({ action: "setLocale", locale: state.locale });
    for (const item of document.querySelectorAll("[data-i18n]")) item.textContent = tr(item.dataset.i18n);
    for (const item of document.querySelectorAll("[data-placeholder]")) item.placeholder = tr(item.dataset.placeholder);
    for (const item of document.querySelectorAll("[data-aria]")) item.setAttribute("aria-label", tr(item.dataset.aria));
    syncSettingsNavSearch();
    if (state.view === "target") renderTree();
    renderResourceBranches();
    renderRows();
    renderMessages();
    renderHARRows();
    renderAPI();
    renderReview();
    renderMapComparison();
    renderResourceAnalysis();
    renderHistoryPresets();
    renderProjectSearch();
    renderTrafficStatistics();
    renderActivityRows();
    renderComparison();
    renderDecoder();
    renderScopeRules();
    renderOrganizer();
    syncControls();
    ensureProxyTabVisible();
  }

  function setTheme(theme, persist = true) {
    const current = supportedThemes.has(theme) ? theme : "dark";
    document.body.dataset.theme = current;
    $("theme").value = $("settings-theme").value = current;
    if (persist) preference("theme", current);
  }

  function setReadingAppearance(textSize, tableDensity) {
    const size = editorTextSizes.has(textSize) ? textSize : "default";
    const density = tableDensities.has(tableDensity) ? tableDensity : "compact";
    document.body.dataset.editorTextSize = $("settings-editor-text-size").value = size;
    document.body.dataset.tableDensity = $("settings-table-density").value = density;
  }

  async function callNative(data) {
    const bridge = window.webkit?.messageHandlers?.wiresift;
    if (!bridge || typeof bridge.postMessage !== "function") return { ok: false, error: "bridgeUnavailable" };
    const unconfirmed = data.action === "annotate" ? "annotation_save_unconfirmed"
      : data.action === "workbenchSave" ? "workbench_save_unconfirmed" : data.action === "scopeSave" ? "scope_save_unconfirmed"
      : data.action === "organizerSave" ? "organizer_save_unconfirmed"
      : ["evidenceSave", "reviewReportSave", "resourceReportSave"].includes(data.action) ? "evidence_save_unconfirmed"
      : data.action === "projectEncryptedCopy" ? "project_copy_unconfirmed"
      : data.action === "listenerSettingsSave" ? "listener_settings_save_unconfirmed"
      : data.action === "harImport" ? "har_import_unconfirmed"
      : ["historyFilterSave", "historyFilterDelete"].includes(data.action) ? "history_filter_save_unconfirmed" : null;
    const transportFailure = captureActions.has(data.action) ? { ok: false, transport: true } : null;
    try {
      const response = await bridge.postMessage(data);
      return response && typeof response === "object" ? response
        : transportFailure ?? { ok: false, error: unconfirmed ?? "invalid_request" };
    } catch {
      const fallback = unconfirmed ?? projectOpening[data.action]?.error ?? "project_read_failed";
      return transportFailure ?? { ok: false, error: fallback };
    }
  }

  async function readNext() {
    if (nativeReading || bridgeQueue.size === 0) return;
    const [queueKey, job] = bridgeQueue.entries().next().value;
    bridgeQueue.delete(queueKey);
    nativeReading = true;
    // Keep at most one waiting request of each kind; the native bridge admits one active operation.
    const result = job.isCurrent() ? await callNative(job.data) : { ok: false, error: "busy" };
    const liveReadLost = captureActive() && ["history", "resources", "message", "messageHead", "messageChunk"].includes(job.data.action)
      && ["capture_unconfirmed", "no_project"].includes(result.error);
    if (!captureActions.has(job.data.action) && !Object.hasOwn(projectOpening, job.data.action)
        && (job.data.action !== "diagnostics" || job.isCurrent())
        && (result.error === "project_changed" || liveReadLost)) dropChangedProject(result.error, {
      importFailed: job.data.action === "harImport", reviewFailed: job.data.action === "passiveReview",
    });
    else if (job.data.action === "annotate" && result.error === "annotation_save_unconfirmed") dropChangedProject(result.error);
    else if (job.data.action === "harImport" && result.error === "har_import_unconfirmed") dropChangedProject(result.error, { importFailed: true });
    else if (["historyFilterSave", "historyFilterDelete"].includes(job.data.action)
        && result.error === "history_filter_save_unconfirmed") dropChangedProject(result.error);
    else if (job.data.action === "listenerSettingsSave" && result.error === "listener_settings_save_unconfirmed") {
      dropChangedProject(result.error);
    }
    if (result.ok === true && apiInvalidatingActions.has(job.data.action)) invalidateAPIComparison();
    if (result.ok === true && ((job.data.action === "scopeSave" && review.scopeOnly)
        || (job.data.action === "harImport" && result.imported > 0))) invalidateReview(true);
    if (result.ok === true && (["annotate", "scopeSave", "captureStart"].includes(job.data.action)
        || (job.data.action === "harImport" && result.imported > 0))) invalidateProjectSearch();
    if (result.ok === true && (trafficStatistics.sample || trafficStatistics.attempt)
        && (["scopeSave", "captureStart"].includes(job.data.action) || (job.data.action === "harImport" && result.imported > 0))) {
      clearTrafficStatistics("trafficStatisticsChanged");
    }
    if (result.ok === true && resourceAnalysis.selection && (["scopeSave", "captureStart"].includes(job.data.action)
        || (job.data.action === "harImport" && result.imported > 0))) {
      clearResourceAnalysis();
      syncControls();
    }
    job.resolve(result);
    nativeReading = false;
    queueMicrotask(readNext);
  }

  function send(data, isCurrent = () => true, queueKey = data.action) {
    return new Promise(resolve => {
      bridgeQueue.get(queueKey)?.resolve({ ok: false, error: "busy" });
      bridgeQueue.set(queueKey, { data, isCurrent, resolve });
      void readNext();
    });
  }

  function reportedError(response, fallback = "project_read_failed") {
    return errorCodes.has(response.error) ? response.error : fallback;
  }

  function usableCapture(snapshot) {
    if (!snapshot || !["running", "stopped"].includes(snapshot.state) || typeof snapshot.address !== "string"
        || typeof snapshot.writerFailed !== "boolean") return false;
    if (snapshot.address) {
      const requested = capture.requested;
      const multiple = requested.length > 1;
      if (Object.hasOwn(snapshot, "addresses") !== multiple
          || (multiple && !Array.isArray(snapshot.addresses))) return false;
      const addresses = captureEndpoints(snapshot);
      if (addresses.length !== requested.length || addresses[0] !== snapshot.address || new Set(addresses).size !== addresses.length) return false;
      const previous = captureEndpoints(capture.snapshot);
      if (!addresses.every((value, index) => {
        const address = typeof value === "string" ? captureAddress.exec(value) : null;
        const { bindHost, port } = requested[index];
        const host = bindHost.includes(":") ? `[${bindHost}]` : bindHost;
        return address && address[1] === host && Number(address[2]) <= 65535
          && (!port || Number(address[2]) === port) && (!previous.length || previous[index] === value);
      })) return false;
    } else if (snapshot.state !== "stopped" || Object.hasOwn(snapshot, "addresses")) {
      return false;
    }
    return [snapshot.saved, snapshot.skipped, snapshot.failed, snapshot.diagnosticDrops]
      .every(value => Number.isSafeInteger(value) && value >= 0);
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
    if (action === "captureStart" && capture.snapshot?.state === "running") {
      caState.loaded = false;
      caState.exported = false;
    }
    syncControls();
    const query = desiredHistoryQuery();
    const sameFilter = query === proxy.query && desiredHistoryCriteria() === historyDisplay.criteria
      && (proxy.scopePending ?? proxy.scopeOnly) === proxy.scopeOnly;
    if (refresh) {
      target.loaded = false;
      invalidateReview(true);
      if (sameFilter && historyScrolledAway() && proxy.historyWindow.pages.length) {
        deferProxyLiveRows();
      } else await readPage(proxy, [null], query, { preserveSelection: sameFilter });
      if (state.view === "target" && siteMapOpen()) await readPage(target, [null], target.query, { preserveSelection: true });
    } else if (action === "captureStop" && !sameFilter && !readLocked(proxy)) {
      await readPage(proxy, [null], query);
    } else {
      await refreshLiveWorkspace();
    }
    if (refresh && settings.source && settings.category === "network") loadCaStatus();
    if (restoreFocus && (document.activeElement === document.body || document.activeElement === control)) {
      const next = captureControl(captureActive() ? "stop" : "start");
      if (!next.disabled) next.focus({ preventScroll: true });
      else focusWorkspace();
    }
    scheduleCaptureStatus();
  }

  async function refreshLiveWorkspace() {
    const space = current();
    if (capture.snapshot?.state !== "running" || readLocked() || settings.source || activity.open
        || projectSearch.open || space.readingPage || space.readingMessage || state.pendingQuery || capture.searchDeferred
        || capture.snapshot.saved <= space.shownSaved) return;
    if (space === target && (scope.open || api.open || review.open || mapCompare.open)) return;
    if (space === proxy && historyDisplay.criteria.enabled && historyDisplay.criteria.source === "har") {
      // The active writer records proxy exchanges. HAR import requires a closed project.
      space.shownSaved = capture.snapshot.saved;
      return;
    }
    if (space === proxy && historyScrolledAway() && space.historyWindow.pages.length) {
      deferProxyLiveRows(capture.snapshot.saved);
      return;
    }
    if (space === target && (space.pages.length > 1 || $("history-scroll").scrollTop > 0)) {
      space.heldLive = true;
      syncControls();
      return;
    }
    await readPage(space, space === proxy ? [null] : space.pages, space.query, { incoming: true });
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
    const stop = captureControl("stop");
    // Preserve focus if polling observes an externally terminated capture.
    await updateCapture(result, "captureStatus", stop, document.activeElement === stop);
  }

  function captureControl(action) {
    const inListenerSettings = settings.source && settings.category === "listeners";
    return $(inListenerSettings ? `listener-${action}-capture` : `capture-${action}`);
  }

  async function changeCapture(action, control) {
    if (!captureAvailable || control.disabled || !state.project) return;
    const restoreFocus = document.activeElement === control;
    const data = { action };
    if (action === "captureStart") {
      if (!saveListenerEditor()) return;
      const session = listenerSettings;
      const document = listenerDocument(settings.listeners, session.autoStart, session.network);
      if (document !== session.baseline) {
        const saved = await persistListenerSettings(document);
        if (listenerSettings !== session) return;
        if (!saved) {
          if (settings.source && settings.category === "listeners" && session.error) {
            const notice = $("listener-preferences-status");
            notice.scrollIntoView({ block: "nearest" });
            if (restoreFocus || document.activeElement === document.body) notice.focus({ preventScroll: true });
          } else if (restoreFocus && document.activeElement === document.body && !control.disabled) control.focus();
          return;
        }
        if (control.disabled) return;
      }
      session.autoPending = false;
      const [first, ...additional] = settings.listeners;
      Object.assign(data, first);
      if (additional.length) data.additionalListeners = additional;
      Object.assign(capture, { requested: [...settings.listeners], snapshot: null, searchDeferred: false });
      for (const space of [proxy, target]) Object.assign(space, { shownSaved: 0, heldLive: false });
      // Queue the saved drafts before the capture helper takes the project lock.
      void loadWorkbench();
      void loadHistoryPresets();
    } else {
      clearTimeout(queryTimer);
      state.pendingQuery = false;
      proxy.readingPage = false;
      ++proxy.version;
    }
    clearTimeout(captureTimer);
    const version = ++captureVersion;
    capture.error = "";
    capture.pending = action;
    syncControls();
    const result = await send(data, () => version === captureVersion);
    if (version !== captureVersion) return;
    capture.pending = "";
    await updateCapture(result, action, control, restoreFocus);
  }

  function usablePage(response) {
    return response.ok === true && typeof response.project === "string" && response.project !== ""
      && Array.isArray(response.rows);
  }

  function historyRequest({ before = null, after = null, through = null, query = proxy.query,
    scopeOnly = proxy.scopeOnly, criteria = historyDisplay.criteria } = {}) {
    const request = { action: "history", query: criteria.enabled ? query : "" };
    if (before !== null) request.before = before;
    if (after !== null) request.after = after;
    if (through !== null) request.through = through;
    if (scopeOnly && criteria.enabled) request.scopeOnly = true;
    if (criteria.enabled) {
      if (criteria.statusClass !== null) request.statusClass = criteria.statusClass;
      if (criteria.bookmarkedOnly) request.bookmarkedOnly = true;
      if (criteria.source) request.source = criteria.source;
    }
    return request;
  }

  function validHistorySlice(reply, direction, cursor, anchor) {
    if (!usablePage(reply) || reply.rows.length > historyPageSize || !Array.isArray(reply.rows)
      || (reply.nextBefore !== null && !validProjectId(reply.nextBefore))) return false;
    if (direction === "newer" && reply.nextBefore !== null) return false;
    let previous = null;
    for (const row of reply.rows) {
      if (!validProjectId(row?.id)) return false;
      const id = BigInt(row.id);
      if (previous !== null && id >= previous) return false;
      if (direction === "older" && id >= BigInt(cursor)) return false;
      if (direction === "newer" && id <= BigInt(cursor)) return false;
      if (anchor !== null && id > BigInt(anchor)) return false;
      previous = id;
    }
    if (reply.nextBefore !== null && (direction !== "older" || BigInt(reply.nextBefore) >= BigInt(cursor)
      || (previous !== null && BigInt(reply.nextBefore) > previous))) return false;
    return true;
  }

  function historyScrolledAway() {
    const scrollTop = state.view === "proxy" ? $("history-scroll").scrollTop : proxy.scrollTop;
    return scrollTop > historyEdge;
  }

  function deferProxyLiveRows(saved = null) {
    // Keep an older viewport stable. The newer cursor catches up automatically at the top.
    proxy.historyWindow.newerEnd = false;
    proxy.historyWindow.anchor = null;
    if (saved !== null) proxy.shownSaved = saved;
  }

  function historyRowHeight() {
    return $("history-rows").querySelector("tr")?.getBoundingClientRect().height || 28;
  }

  async function loadHistorySlice(direction, { focusBoundary = false } = {}) {
    const window = proxy.historyWindow;
    if (state.view !== "proxy" || !state.project || !proxy.loaded || !window.pages.length || window.loading
      || proxy.readingPage || readLocked(proxy) || state.pendingQuery || historyDisplay.pendingCriteria
      || window.failed === direction) return false;
    const first = window.pages[0];
    const last = window.pages[window.pages.length - 1];
    const cursor = direction === "older" ? last.nextBefore : first.rows[0]?.id;
    if (direction === "older" && (window.olderEnd || cursor === null)) return false;
    if (direction === "newer" && (window.newerEnd || !cursor)) return false;
    const version = proxy.version;
    const generation = projectGeneration;
    const isCurrent = () => proxy.historyWindow === window && proxy.version === version
      && projectGeneration === generation && state.view === "proxy";
    window.loading = direction;
    proxy.error = "";
    syncControls();
    const request = historyRequest({
      before: direction === "older" ? cursor : null,
      after: direction === "newer" ? cursor : null,
      through: window.anchor,
    });
    const reply = await send(request, isCurrent);
    window.loading = null;
    if (!isCurrent()) return false;
    if (!validHistorySlice(reply, direction, cursor, window.anchor)) {
      window.failed = direction;
      proxy.error = reportedError(reply);
      syncControls();
      return false;
    }
    window.failed = null;
    proxy.error = "";
    const rows = reply.rows;
    if (direction === "older") {
      window.olderEnd = reply.nextBefore === null;
      if (rows.length) window.pages.push({ rows, nextBefore: reply.nextBefore });
      else if (reply.nextBefore !== null) last.nextBefore = reply.nextBefore;
    } else {
      window.newerEnd = rows.length < historyPageSize || rows[0]?.id === window.anchor;
      if (rows.length) window.pages.unshift({ rows, nextBefore: null });
    }
    const rowHeight = historyRowHeight();
    const scroll = $("history-scroll");
    const priorTop = scroll.scrollTop;
    let shifted = 0;
    if (window.pages.length > historyWindowLimit) {
      const removed = direction === "older" ? window.pages.shift() : window.pages.pop();
      if (direction === "older") {
        shifted -= removed.rows.length * rowHeight;
        window.newerEnd = false;
      } else window.olderEnd = false;
    }
    if (direction === "newer") shifted += rows.length * rowHeight;
    proxy.rows = window.pages.flatMap(page => page.rows);
    proxy.nextBefore = window.pages.at(-1)?.nextBefore ?? null;
    proxy.retainedSelection = Boolean(proxy.selected && !proxy.rows.some(row => row.id === proxy.selected)
      && (proxy.message || proxy.readingMessage));
    renderRows();
    scroll.scrollTop = direction === "newer" && priorTop === 0 && !focusBoundary
      ? 0 : Math.max(0, priorTop + shifted);
    if (focusBoundary && rows.length) {
      const id = direction === "older" ? rows[0].id : rows.at(-1).id;
      void selectExchange(id);
      rowButtons.get(id)?.focus({ preventScroll: true });
      rowButtons.get(id)?.scrollIntoView({ block: "nearest" });
    }
    syncControls();
    if (rows.length || reply.nextBefore !== null) setTimeout(maybeLoadHistory, 0);
    return rows.length > 0;
  }

  function maybeLoadHistory() {
    if (state.view !== "proxy" || !proxy.historyWindow.pages.length || proxy.historyWindow.loading
      || readLocked(proxy)) return;
    const scroll = $("history-scroll");
    if (!proxy.historyWindow.newerEnd && proxy.historyWindow.failed !== "newer" && scroll.scrollTop <= historyEdge) {
      void loadHistorySlice("newer");
    } else if (!proxy.historyWindow.olderEnd && proxy.historyWindow.failed !== "older"
        && scroll.scrollHeight - scroll.clientHeight - scroll.scrollTop <= historyEdge) {
      void loadHistorySlice("older");
    }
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
    if (space === proxy) {
      space.retainedSelection = false;
      space.historyWindow = {
        pages: space.rows.length || space.nextBefore !== null ? [{ rows: space.rows, nextBefore: space.nextBefore }] : [],
        anchor: space.rows[0]?.id ?? space.nextBefore,
        newerEnd: true, olderEnd: space.nextBefore === null, loading: null, failed: null,
      };
    }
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
    if (readLocked(space) || !rowButtons.has(id)) return;
    if (id === space.selected && space.message) {
      if (sideNames.some(side => space.fullMessage[side]?.failed || space.fullMessage[side]?.streamError)) {
        space.fullMessage = { request: null, response: null };
        renderMessages();
      }
      return;
    }
    if (id === space.selected && space.readingMessage) return;
    const version = ++messageVersion;
    space.selected = id;
    space.retainedSelection = false;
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

  function recordContextValid(context = recordContext) {
    return Boolean(context && state.project && context.projectGeneration === projectGeneration
      && current() === context.space && current().selected === context.id
      && current().message?.id === context.id && context.origin.isConnected && !readLocked());
  }

  function closeRecordContextMenu(restoreFocus = false) {
    if (!recordContext) return;
    const origin = recordContext.origin;
    recordContext = null;
    const menu = $("record-context-menu");
    menu.hidden = true;
    menu.replaceChildren();
    if (restoreFocus && origin.isConnected && !origin.closest("[hidden]")) origin.focus({ preventScroll: true });
  }

  function compareRecordedMessage(side, slot) {
    const exchange = current().message;
    const sourceMenu = $(`${side}-compare-source`);
    if (!comparisonInputSides.includes(slot) || sourceMenu.hidden || $("workspace-comparer").disabled
        || !validProjectId(exchange?.id) || !exchange[side]) return;
    const row = shownRows().find(candidate => candidate.id === exchange.id);
    sourceMenu.open = false;
    openStandaloneTool("comparer");
    setComparerRecordedInput(slot, exchange, side, row?.durationMs);
  }

  function recordContextActions(context) {
    const actions = [];
    const addControl = (key, label, control, run) => {
      if (!$(control).disabled) actions.push({ key, label: tr(label), run: run ?? (() => $(control).click()) });
    };
    addControl("workbench", "workbenchOpen", "request-workbench",
      () => openWorkbench(current().message, context.origin));
    addControl("variants", "variationsSendTo", "request-variants");
    addControl("organizer", "organizerAdd", "request-organizer",
      () => openOrganizer(current().message, context.origin));
    for (const side of context.side === "history" ? sideNames : [context.side]) {
      addControl(`decode-${side}`, side === "request" ? "paletteDecodeRequest" : "paletteDecodeResponse",
        `${side}-decoder`, () => decodeMessageBody(side, context.origin));
      if (!$(`${side}-compare-source`).hidden && !$("workspace-comparer").disabled) {
        for (const slot of comparisonInputSides) {
          actions.push({ key: `compare-${side}-${slot}`,
            label: `${tr(side)} · ${tr(slot === "left" ? "compareInputUseLeft" : "compareInputUseRight")}`,
            run: () => compareRecordedMessage(side, slot) });
        }
      }
    }
    if (state.view === "proxy") {
      addControl("baseline", "compareSetBaseline", "compare-set-baseline");
      addControl("compare", "compareOpen", "compare-open");
    }
    if (usableAnnotation(current().message?.annotation)) {
      const openAnnotation = control => {
        revealDetails(true);
        showDetailView("notes");
        $("annotation-editor").open = true;
        $(control).focus({ preventScroll: true });
      };
      actions.push({ key: "notes", label: tr("inspectorNotes"), run: () => openAnnotation("annotation-note") });
      if (!$("annotation-bookmarked").disabled) {
        actions.push({ key: "bookmark", label: tr("recordEditBookmark"),
          run: () => openAnnotation("annotation-bookmarked") });
      }
    }
    addControl("export", "evidenceOpen", "evidence-open");
    return actions;
  }

  function openRecordContextMenu(side, origin, x, y) {
    closeRecordContextMenu();
    const context = { side, origin, id: current().selected, space: current(), projectGeneration, actions: new Map() };
    if (!recordContextValid(context)) return;
    const actions = recordContextActions(context);
    if (!actions.length) return;
    const menu = $("record-context-menu");
    menu.replaceChildren(...actions.map(action => {
      const button = node("button", action.label);
      button.type = "button";
      button.dataset.recordAction = action.key;
      button.setAttribute("role", "menuitem");
      context.actions.set(action.key, action.run);
      return button;
    }));
    recordContext = context;
    menu.hidden = false;
    const rect = menu.getBoundingClientRect();
    menu.style.left = `${Math.max(8, Math.min(x, window.innerWidth - rect.width - 8))}px`;
    menu.style.top = `${Math.max(8, Math.min(y, window.innerHeight - rect.height - 8))}px`;
    menu.querySelector("button")?.focus({ preventScroll: true });
  }

  async function openHistoryContextMenu(id, x, y) {
    const space = current();
    const generation = projectGeneration;
    await selectExchange(id);
    const activeOrigin = rowButtons.get(id);
    if (generation === projectGeneration && current() === space && space.message?.id === id && activeOrigin?.isConnected) {
      openRecordContextMenu("history", activeOrigin, x, y);
    }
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
    let refilter = false;
    if (result.ok === true) {
      const saved = result.annotation;
      refilter = historyDisplay.criteria.enabled && historyDisplay.criteria.bookmarkedOnly
        && saved.bookmarked !== draft.saved.bookmarked;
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
    if (refilter) void readPage(proxy, [null]);
  }

  function showPage(retryMessage = false) {
    const space = current();
    if (!shownRows().some(row => row.id === space.selected)
      && !(space === proxy && space.retainedSelection && (space.message || space.readingMessage))) {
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
    if (space === proxy) setTimeout(maybeLoadHistory, 0);
  }

  function resetWorkspaces() {
    ++projectGeneration;
    Object.assign(activity, { events: [], selected: null, loading: false, request: null, error: "", lastImport: null });
    $("activity-search").value = $("activity-severity").value = "";
    resourceBranches = resourceBranchState();
    renderResourceBranches();
    clearResourceAnalysis();
    listenerSettings = listenerSettingsState();
    caState = { loaded: false, pending: "", present: false, sha256: "", exported: false, error: "" };
    settings.listeners = [defaultListener];
    editListener(0);
    setNetworkForm(listenerSettings.network);
    mapCompare.pending = false;
    clearCurrentMapComparison();
    renderMapComparison();
    state.copySaved = false;
    evidence = null;
    har = null;
    historyDisplay = historyDisplayState();
    projectSearch = projectSearchState(projectSearch.open);
    $("project-search-query").value = "";
    $("project-search-location").value = "all";
    $("project-search-case").checked = $("project-search-scope").checked = false;
    renderProjectSearch();
    $("traffic-statistics-source").value = "";
    $("traffic-statistics-scope").checked = false;
    clearTrafficStatistics();
    $("history-filter-name").value = "";
    renderHistoryPresets();
    renderHARRows();
    api = apiState(api.open);
    $("api-origin").value = $("api-prefix").value = "";
    renderAPI();
    review = reviewState(review.open);
    renderReview();
    closeComparison(false);
    resetComparisonInput();
    const scopeOpen = scope.open;
    scope = scopeState();
    scope.open = scopeOpen;
    resetScopeEditor();
    renderScopeRules();
    organizer = organizerState(organizer.open);
    $("organizer-collection-name").value = "";
    renderOrganizer();
    workbench.drafts.clear();
    workbench.active = workbench.pending = workbench.originControl = null;
    workbench.fromVariants = false;
    workbench.notice = "";
    workbench.storage = newWorkbenchStorage();
    $("workbench-tabs").replaceChildren();
    delete $("workbench-tabs").dataset.signature;
    clearWorkbenchFields();
    resetVariants();
    clearDecoderHistory();
    decoder.originControl = null;
    if (decoder.source) {
      decoder.source = null;
      setDecoderInput("", "text");
    } else renderDecoder();
    comparisonBaseline = null;
    clearTimeout(queryTimer);
    clearTimeout(captureTimer);
    ++captureVersion;
    Object.assign(capture, {
      pending: "", snapshot: null, requested: [], error: "", uncertain: false, searchDeferred: false,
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

  function dropChangedProject(error = "project_changed", { importFailed = false, reviewFailed = false } = {}) {
    const draft = reopenDraft ?? (visibleDraft && draftChanged(visibleDraft) ? visibleDraft : null);
    resetWorkspaces();
    if (importFailed) activity.lastImport = { status: error };
    if (reviewFailed) review.error = error;
    reopenDraft = draft;
    state.project = "";
    state.projectTemporary = false;
    state.error = error;
    renderActivityRows();
    showPage();
    if (document.activeElement === document.body) {
      (draft && !$("details").hidden ? $("annotation-note") : $("project-menu-toggle")).focus({ preventScroll: true });
    }
  }

  async function selectProject(action) {
    if (workspaceLocked() || workbench.pending || variants.running || workbench.storage.saving || scope.saving || organizer.saving) return;
    const temporary = action === "createTemporary";
    if (temporary && state.projectTemporary) return;
    closeComparison(false);
    const control = $("project-menu-toggle");
    $("project-menu").open = false;
    const previousError = state.error;
    clearTimeout(queryTimer);
    state.pendingQuery = false;
    state.projectAction = action;
    historyDisplay.pendingCriteria = null;
    state.error = "";
    for (const space of [proxy, target]) {
      space.readingPage = false;
      space.scopePending = null;
      ++space.version;
    }
    syncControls();
    const result = await send({ action, locale: state.locale });
    state.projectAction = null;
    if (result.ok === true && result.cancelled === true) {
      showHistoryQuery(proxy.query);
      if (reopenDraft && !state.error) state.error = previousError;
      syncControls();
      if (document.activeElement === document.body) control.focus();
      if (current().selected && !current().message) void selectExchange(current().selected);
      if (state.project && current() === target && siteMapOpen() && !target.loaded) void readPage(target, [null]);
      return;
    }
    if (!usablePage(result) || (temporary && result.temporary !== true)) {
      showHistoryQuery(proxy.query);
      const fallback = projectOpening[action].error;
      state.error = temporary && result.error === "project_create_failed" ? fallback : reportedError(result, fallback);
      if (current() === target) renderTree();
      syncControls();
      control.focus();
      return;
    }
    resetWorkspaces();
    state.project = result.project;
    state.projectTemporary = result.temporary === true;
    state.error = "";
    renderActivityRows();
    setPage(proxy, result);
    showPage();
    if (activity.open && activity.tab === "diagnostics") void loadActivity();
    if (current() === target) {
      if (scope.open) void loadScope();
      else if (siteMapOpen()) void readPage(target, [null]);
    }
    if (organizer.open) {
      void loadOrganizer();
      $("organizer-back").focus();
    } else if (workbench.open) {
      void loadWorkbench();
      $("workbench-back").focus();
    } else if (variants.open) {
      void loadWorkbench();
      focusVariants();
    } else focusWorkspace();
    void loadListenerSettings();
  }

  async function copyEncryptedProject() {
    if ($("copy-project").disabled) return;
    const action = "projectEncryptedCopy";
    const previousError = state.error;
    $("project-menu").open = false;
    state.projectAction = action;
    state.copySaved = false;
    state.error = "";
    $("project-menu-toggle").focus({ preventScroll: true });
    syncControls();
    const result = await send({ action, locale: state.locale });
    state.projectAction = null;
    if (result.ok === true && result.cancelled === true && Object.keys(result).length === 2) state.error = previousError;
    else if (result.ok === true && Object.keys(result).length === 1) state.copySaved = true;
    else state.error = reportedError(result, "project_copy_unconfirmed");
    syncControls();
    if (document.activeElement === document.body) $("project-menu-toggle").focus({ preventScroll: true });
  }

  async function readPage(space, pages, query = space.query, { control, incoming = false, preserveSelection = false,
    scopeOnly = incoming ? space.scopeOnly : (space.scopePending ?? space.scopeOnly),
    criteria = incoming ? historyDisplay.criteria : desiredHistoryCriteria() } = {}) {
    if (!state.project || readLocked()) return;
    const restoreFocus = document.activeElement === control;
    const version = ++space.version;
    const captureAtRead = captureVersion;
    const isCurrent = () => (space === proxy || space === target) && space.version === version
      && (!incoming || captureAtRead === captureVersion);
    const history = space === proxy;
    const before = pages[pages.length - 1];
    const saved = capture.snapshot?.state === "running" ? capture.snapshot.saved : null;
    if (!incoming) {
      space.readingPage = true;
      space.scopePending = scopeOnly;
      if (history) historyDisplay.pendingCriteria = criteria;
      state.error = space.error = "";
      if (!history && space === current()) renderTree();
      syncControls();
    }
    const request = history ? historyRequest({ before, query, scopeOnly, criteria }) : { action: "resources", before };
    if (!history && scopeOnly) request.scopeOnly = true;
    const result = await send(request, isCurrent);
    if (!isCurrent()) return;
    if (!incoming) {
      space.readingPage = false;
      space.scopePending = null;
      if (history) historyDisplay.pendingCriteria = null;
    }
    if (!usablePage(result)) {
      if (incoming) return;
      const deferredSearch = saved !== null && query !== proxy.query && result.error === "busy"
        && criteria === historyDisplay.criteria && scopeOnly === proxy.scopeOnly;
      if (history) {
        capture.searchDeferred = deferredSearch;
        if (!deferredSearch) showHistoryQuery(proxy.query);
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
    if (incoming && !history && ((updated && $("history-scroll").scrollTop > 0)
        || (updated && losesSelection))) {
      space.heldLive = true;
      syncControls();
      return;
    }
    const retainMessage = history && (incoming || preserveSelection) && losesSelection
      && (space.message || space.readingMessage);
    if (before === null) {
      if (saved !== null) space.shownSaved = saved;
      space.heldLive = false;
    }
    if (incoming) {
      if (updated) {
        setPage(space, result);
        if (retainMessage) space.retainedSelection = true;
        if (space === current()) {
          if (history) {
            space.scrollTop = 0;
            showPage();
            $("history-scroll").scrollTop = 0;
          } else if (space.selected) {
            renderTree();
            renderRows();
          } else showPage();
        }
      }
      syncControls();
      return;
    }
    if (history) {
      proxy.query = query;
      historyDisplay.criteria = criteria;
      capture.searchDeferred = false;
    }
    space.scopeOnly = scopeOnly;
    space.pages = pages;
    space.scrollTop = 0;
    setPage(space, result);
    if (retainMessage) space.retainedSelection = true;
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
    if (!state.project || readLocked(proxy) || !desiredHistoryCriteria().enabled) return;
    ++proxy.version;
    capture.searchDeferred = false;
    state.pendingQuery = true;
    syncControls();
    const submit = () => {
      state.pendingQuery = false;
      void readPage(proxy, [null], desiredHistoryQuery());
    };
    if (immediate) submit();
    else queryTimer = setTimeout(submit, 160);
  }

  function focusSettings() {
    const control = settings.category === "appearance" ? $("settings-theme")
      : settings.category === "network" ? ($("network-rule-pattern").disabled ? $("settings-network-nav") : $("network-rule-pattern"))
      : $("capture-host").disabled || settings.editorIndex === null ? $("settings-listeners-nav") : $("capture-host");
    (control.hidden ? $("settings-nav-search") : control).focus();
  }

  function syncSettingsNavSearch() {
    const normalize = value => value.toLocaleLowerCase(state.locale).normalize("NFD").replace(/\p{M}/gu, "");
    const query = normalize($("settings-nav-search").value.trim());
    let matches = 0;
    for (const [name, key] of [["listeners", "proxyListeners"], ["network", "settingsNetwork"], ["appearance", "appearance"]]) {
      const button = $(`settings-${name}-nav`);
      const terms = [tr(key), name === "network" ? "DNS" : "", ...$(`settings-${name}`).querySelectorAll("[data-i18n]")].map(item =>
        typeof item === "string" ? item : tr(item.dataset.i18n));
      button.hidden = (name !== "appearance" && !captureAvailable) || !normalize(terms.join(" ")).includes(query);
      if (!button.hidden) matches++;
    }
    $("settings-nav-empty").hidden = matches !== 0;
  }

  function showSettingsCategory(category) {
    settings.category = captureAvailable ? category : "appearance";
    for (const name of ["listeners", "network", "appearance"]) {
      const current = name === settings.category;
      $(`settings-${name}`).hidden = !current;
      const button = $(`settings-${name}-nav`);
      if (current) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
    syncSettingsNavSearch();
    if (settings.category === "network") {
      syncCaControls();
      loadCaStatus();
    }
  }

  function openSettings(source, takeFocus = true) {
    if (settings.source || (source === "proxy" && (!captureAvailable || state.view !== "proxy"))) return;
    closeStandaloneTools();
    closeProjectSearch(false);
    closeActivity(false);
    closeDecoder(false);
    closeWorkbench(false);
    closeOrganizer(false);
    closeComparison(false);
    current().scrollTop = $("history-scroll").scrollTop;
    settings.source = source;
    $("settings-nav-search").value = "";
    if (source === "proxy" && settings.editorIndex === null) editListener(0);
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
    if (comparison) {
      $("compare-back").focus(options);
      return;
    }
    if (variants.open) {
      focusVariants(options);
      return;
    }
    if (comparisonInput.open) {
      focusComparisonInput(options);
      return;
    }
    if (trafficStatistics.open) {
      const source = $("traffic-statistics-source");
      (source.disabled ? $("traffic-statistics-back") : source).focus(options);
      return;
    }
    if (projectSearch.open) {
      const query = $("project-search-query");
      (query.disabled ? $("project-search-back") : query).focus(options);
      return;
    }
    if (activity.open) {
      $(`activity-${activity.tab}-tab`).focus(options);
      return;
    }
    if (settings.source) {
      focusSettings();
      return;
    }
    const space = current();
    if (space === target && resourceAnalysis.selection) {
      if (resourceAnalysis.report) {
        $("resource-report-back").focus(options);
        return;
      }
      const chooser = $("resource-analysis-view");
      (chooser.disabled ? $("resource-analysis-back") : chooser).focus(options);
      return;
    }
    if (space === target && scope.open) {
      $("target-scope").focus(options);
      return;
    }
    if (space === target && api.open) {
      $("target-api").focus(options);
      return;
    }
    if (space === target && review.open) {
      const tab = $("target-review");
      const control = review.focus === "row" ? $("review-rows").querySelector('[aria-current="true"]') : review.focus;
      const fallback = tab.disabled ? $("workspace-title") : tab;
      (control?.isConnected && !control.disabled && !control.closest("[hidden]") ? control : fallback).focus(options);
      return;
    }
    if (space === target && mapCompare.open) {
      const selected = $("map-compare-rows").querySelector('[data-selected="true"] button');
      (selected ?? ($("map-compare-pin").disabled ? $("target-map-compare") : $("map-compare-pin"))).focus(options);
      return;
    }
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
    (control.disabled ? $("workspace-title") : control).focus(options);
  }

  function switchWorkspace(view) {
    if ((variants.open || comparisonInput.open || trafficStatistics.open) && view === state.view) {
      closeStandaloneTools();
      focusWorkspace({ preventScroll: true });
      return;
    }
    if (projectSearch.open && view === state.view) {
      closeProjectSearch();
      return;
    }
    if (activity.open && view === state.view) {
      closeActivity();
      return;
    }
    if (organizer.open && view === state.view) {
      closeOrganizer();
      return;
    }
    if (workbench.open && view === state.view) {
      if (workbench.fromVariants) {
        closeWorkbench(false);
        focusWorkspace({ preventScroll: true });
      } else closeWorkbench();
      return;
    }
    if (decoder.open && view === state.view) {
      closeDecoder();
      return;
    }
    if (readLocked()) return;
    closeStandaloneTools();
    closeProjectSearch(false);
    closeActivity(false);
    closeDecoder(false);
    closeWorkbench(false);
    closeOrganizer(false);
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
    $("history-scope-filter").hidden = isTarget;
    for (const id of ["resource-search-label", "resource-scope-filter", "scope-include-resource", "resource-analyze",
      "resources-panel", "resource-divider", "resource-exchanges"]) {
      $(id).hidden = !isTarget;
    }
    showPage(true);
    $("history-scroll").scrollTop = current().scrollTop;
    if (isTarget && state.project) {
      if (scope.open && scope.phase === "idle") void loadScope();
      else if (siteMapOpen() && !target.loaded && !target.readingPage) void readPage(target, [null]);
    }
    focusWorkspace({ preventScroll: true });
    void refreshLiveWorkspace();
  }

  function chooseResource(item) {
    resources.selected = resources.focus = item.key;
    state.error = target.error = "";
    $("history-scroll").scrollTop = 0;
    showPage();
    focusResource(resources.visible.find(entry => entry.item === item));
  }

  function filterResources() {
    if (!target.loaded || readLocked()) return;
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

  const commandPalette = { origin: null, active: null, visible: [], recent: [], signature: "" };
  const canUseCommandControl = id => !$(id).disabled && !$(id).closest("[hidden]");
  const controlCommand = (id, label, category = "workspace", shortcut) => ({
    id, label, category, shortcut,
    available: () => canUseCommandControl(id),
    run: () => $(id).click(),
  });
  const targetCommand = (id, label) => ({
    id, label, category: "workspace",
    available: () => !$("workspace-target").disabled && !$(id).disabled,
    run: () => {
      switchWorkspace("target");
      $(id).click();
      $(id).focus({ preventScroll: true });
    },
  });
  const settingsCommand = (id, label, category) => ({
    id, label, category: "settings",
    available: () => !$("workspace-settings").disabled && (category !== "listeners" || captureAvailable),
    run: () => {
      openSettings("global", false);
      if (category) showSettingsCategory(category);
      focusSettings();
    },
  });
  const detailCommand = (view, label, focus) => ({
    id: view, label, category: "paletteRecordCategory",
    available: () => Boolean(current().message) && canUseCommandControl("details-toggle")
      && (view !== "notes" || (!$("annotation-editor").hidden && !$("annotation-note").readOnly)),
    run: () => {
      revealDetails(true);
      showDetailView(view);
      if (view === "notes") $("annotation-editor").open = true;
      $(focus).focus({ preventScroll: true });
    },
  });
  const paletteCommands = [
    { ...controlCommand("workspace-proxy", "history"), alias: "proxy" },
    controlCommand("workspace-search", "projectSearchTitle"),
    controlCommand("workspace-statistics", "trafficStatisticsTitle"),
    targetCommand("target-site-map", "siteMap"),
    controlCommand("workspace-workbench", "workbench"),
    controlCommand("workspace-variants", "variantsTitle"),
    controlCommand("workspace-organizer", "organizer"),
    controlCommand("workspace-decoder", "decoder"),
    controlCommand("workspace-comparer", "comparerTitle"),
    controlCommand("workspace-activity", "activity"),
    settingsCommand("settings", "settings"),
    settingsCommand("appearance", "paletteAppearance", "appearance"),
    settingsCommand("listeners", "paletteCaptureSettings", "listeners"),
    targetCommand("target-scope", "paletteScope"),
    targetCommand("target-api", "apiTitle"),
    targetCommand("target-review", "paletteReview"),
    targetCommand("target-map-compare", "mapCompareTitle"),
    {
      ...controlCommand("workspace-activity", "paletteActivityDiagnostics"),
      id: "diagnostics",
      run: () => {
        openActivity();
        selectActivityTab("diagnostics");
        $("activity-diagnostics-tab").focus({ preventScroll: true });
      },
    },
    {
      id: "history-search", label: "paletteFindHistory", category: "workspace",
      available: () => !$("search").disabled
        && (canUseCommandControl("search") || !$("workspace-proxy").disabled),
      run: () => {
        if (!canUseCommandControl("search")) switchWorkspace("proxy");
        $("search").focus();
        $("search").select();
      },
    },
    controlCommand("open-project", "open", "paletteProjectCategory", "O"),
    controlCommand("new-project", "newProject", "paletteProjectCategory"),
    controlCommand("temporary-project", "openTemporaryProject", "paletteProjectCategory"),
    controlCommand("copy-project", "projectEncryptedCopy", "paletteProjectCategory"),
    ...[["dark", "paletteThemeDark"], ["light", "paletteThemeLight"], ["graphite", "paletteThemeGraphite"]]
      .map(([theme, label]) => ({
        id: theme, label, category: "appearance",
        available: () => document.body.dataset.theme !== theme,
        run: () => setTheme(theme),
      })),
    detailCommand("inspector", "paletteInspectExchange", "details-inspector-view"),
    detailCommand("notes", "paletteEditNotes", "annotation-note"),
    controlCommand("request-workbench", "workbenchOpen", "paletteRecordCategory"),
    controlCommand("request-organizer", "organizerAdd", "paletteRecordCategory"),
    controlCommand("request-decoder", "paletteDecodeRequest", "paletteRecordCategory"),
    controlCommand("response-decoder", "paletteDecodeResponse", "paletteRecordCategory"),
    controlCommand("compare-set-baseline", "compareSetBaseline", "paletteRecordCategory"),
    controlCommand("compare-open", "compareOpen", "paletteRecordCategory"),
    controlCommand("evidence-open", "evidenceOpen", "paletteRecordCategory"),
  ];

  function commandSearchText(text) {
    return text.toLocaleLowerCase(state.locale).normalize("NFD").replace(/\p{M}/gu, "").replaceAll("ł", "l").replaceAll("ß", "ss");
  }

  function selectPaletteOption(id, scroll = false) {
    commandPalette.active = id;
    const results = $("command-palette-results");
    const activeId = id === null ? "" : `command-option-${id}`;
    const query = $("command-palette-query");
    if (activeId) {
      if (query.getAttribute("aria-activedescendant") !== activeId) query.setAttribute("aria-activedescendant", activeId);
    }
    else query.removeAttribute("aria-activedescendant");
    for (const option of results.children) {
      const selected = option.id === activeId;
      if (option.getAttribute("aria-selected") !== String(selected)) option.setAttribute("aria-selected", String(selected));
      if (selected && scroll) option.scrollIntoView({ block: "nearest" });
    }
  }

  function renderCommandPalette() {
    const query = $("command-palette-query");
    const results = $("command-palette-results");
    const words = commandSearchText(query.value).trim().split(/\s+/).filter(Boolean);
    const matches = paletteCommands.filter(command => {
      if (!command.available()) return false;
      if (!words.length) return true;
      const name = commandSearchText([tr(command.label), tr(command.category), command.alias ? tr(command.alias) : ""].join(" "));
      return words.every(word => name.includes(word));
    });
    if (!words.length) {
      const recent = new Map(commandPalette.recent.map((id, index) => [id, index]));
      matches.sort((first, second) => (recent.get(first.id) ?? recent.size) - (recent.get(second.id) ?? recent.size));
    }
    commandPalette.visible = matches;
    const signature = JSON.stringify([state.locale, ...matches.map(command => command.id)]);
    if (commandPalette.signature !== signature) {
      commandPalette.signature = signature;
      results.replaceChildren(...matches.map(command => {
        const item = node("div", "", "command-option");
        item.id = `command-option-${command.id}`;
        item.dataset.command = command.id;
        item.setAttribute("role", "option");
        item.append(node("span", tr(command.label), "command-option-label"),
          node("span", tr(command.category), "command-option-category"));
        if (command.shortcut) {
          const modifier = navigator.platform.startsWith("Mac") ? "⌘" : "Ctrl+";
          item.append(node("kbd", modifier + command.shortcut, "command-option-shortcut"));
        }
        return item;
      }));
    }
    results.hidden = !matches.length;
    query.setAttribute("aria-expanded", String(matches.length > 0));
    const active = matches.some(command => command.id === commandPalette.active)
      ? commandPalette.active : matches[0]?.id ?? null;
    selectPaletteOption(active);
    const status = $("command-palette-status");
    const text = matches.length ? tr("paletteResultCount", { count: humanNumber(matches.length) }) : tr("paletteNoResults");
    if (status.textContent !== text) status.textContent = text;
  }

  function openCommandPalette(event) {
    const dialog = $("command-palette");
    if (dialog.open) return;
    commandPalette.origin = event?.currentTarget ?? document.activeElement;
    commandPalette.active = null;
    const query = $("command-palette-query");
    query.value = "";
    $("command-palette-results").scrollTop = 0;
    renderCommandPalette();
    dialog.showModal();
    query.focus();
  }

  function closeCommandPalette() {
    const dialog = $("command-palette");
    if (!dialog.open) return;
    dialog.close();
    $("command-palette-query").setAttribute("aria-expanded", "false");
    $("command-palette-query").removeAttribute("aria-activedescendant");
    const origin = commandPalette.origin;
    commandPalette.origin = null;
    if (origin instanceof HTMLElement && origin !== document.body && origin.isConnected && !origin.matches(":disabled")) {
      origin.focus({ preventScroll: true });
      if (document.activeElement === origin) return;
    }
    $("command-palette-toggle").focus({ preventScroll: true });
  }

  function runPaletteCommand(id) {
    if (!$("command-palette").open) return;
    const command = commandPalette.visible.find(entry => entry.id === id);
    if (!command?.available()) {
      renderCommandPalette();
      return;
    }
    commandPalette.recent = [id, ...commandPalette.recent.filter(item => item !== id)].slice(0, 6);
    closeCommandPalette();
    command.run();
  }

  $("command-palette-toggle").addEventListener("click", openCommandPalette);
  $("command-palette-close").addEventListener("click", closeCommandPalette);
  $("command-palette").addEventListener("cancel", event => {
    event.preventDefault();
    closeCommandPalette();
  });
  $("command-palette-query").addEventListener("input", () => {
    commandPalette.active = null;
    $("command-palette-results").scrollTop = 0;
    renderCommandPalette();
  });
  $("command-palette-query").addEventListener("keydown", event => {
    if (event.isComposing || event.shiftKey || event.altKey || event.metaKey || event.ctrlKey) return;
    if (event.key === "Enter") {
      event.preventDefault();
      if (!event.repeat && commandPalette.active !== null) runPaletteCommand(commandPalette.active);
      return;
    }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    const entries = commandPalette.visible;
    if (!entries.length) return;
    const index = entries.findIndex(command => command.id === commandPalette.active);
    const delta = event.key === "ArrowDown" ? 1 : -1;
    const next = Math.max(0, Math.min(index + delta, entries.length - 1));
    selectPaletteOption(entries[next].id, true);
  });
  $("command-palette-results").addEventListener("click", event => {
    const option = event.target.closest("[data-command]");
    if (option) runPaletteCommand(option.dataset.command);
  });

  function bindSplitter(panel, initialValue, minimum, maximum) {
    const handle = Array.from(panel.children).find(child => child.classList.contains("splitter"));
    const dividesRows = handle.getAttribute("aria-orientation") === "horizontal";
    const key = `split-${panel.id}`;
    const saved = preference(key);
    const savedValue = Number(saved);
    let value = initialValue;
    let drag = null;
    const set = next => {
      value = Math.max(minimum, Math.min(maximum, Math.round(next)));
      panel.style.setProperty("--split", `${value}%`);
      handle.setAttribute("aria-valuenow", String(value));
    };
    const save = () => preference(key, String(value));
    handle.setAttribute("aria-valuemin", String(minimum));
    handle.setAttribute("aria-valuemax", String(maximum));
    set(String(savedValue) === saved && Number.isInteger(savedValue) && savedValue >= minimum && savedValue <= maximum
      ? savedValue : initialValue);
    handle.addEventListener("pointerdown", event => {
      if (event.button !== 0 || drag) return;
      drag = { id: event.pointerId, initialValue: value };
      handle.setPointerCapture(drag.id);
    });
    handle.addEventListener("pointermove", event => {
      if (event.pointerId !== drag?.id) return;
      const box = panel.getBoundingClientRect();
      const extent = dividesRows ? box.height : box.width;
      if (extent > 0) set((dividesRows ? event.clientY - box.top : event.clientX - box.left) * 100 / extent);
    });
    const release = event => {
      if (event.pointerId !== drag?.id) return;
      const moved = value !== drag.initialValue;
      drag = null;
      if (moved) save();
    };
    handle.addEventListener("pointerup", release);
    handle.addEventListener("pointercancel", release);
    handle.addEventListener("lostpointercapture", release);
    handle.addEventListener("keydown", event => {
      const previous = dividesRows ? "ArrowUp" : "ArrowLeft";
      const next = dividesRows ? "ArrowDown" : "ArrowRight";
      const requested = { [previous]: value - 3, [next]: value + 3, Home: minimum, End: maximum }[event.key];
      if (typeof requested === "number") {
        event.preventDefault();
        set(requested);
        save();
      }
    });
    const reset = () => {
      set(initialValue);
      preference(key, String(value), true);
    };
    handle.addEventListener("dblclick", reset);
    return reset;
  }

  $("temporary-project").addEventListener("click", () => void selectProject("createTemporary"));
  $("new-project").addEventListener("click", () => void selectProject("create"));
  $("copy-project").addEventListener("click", () => void copyEncryptedProject());
  $("open-project").addEventListener("click", () => void selectProject("open"));
  $("workspace-settings").addEventListener("click", () => {
    if (settings.source) closeSettings();
    else openSettings("global");
  });
  $("settings-back").addEventListener("click", () => closeSettings());
  $("settings-nav-search").addEventListener("input", syncSettingsNavSearch);
  $("settings-nav-search").addEventListener("keydown", event => {
    if (event.key !== "Escape" || !event.currentTarget.value) return;
    event.preventDefault();
    event.stopPropagation();
    event.currentTarget.value = "";
    syncSettingsNavSearch();
  });
  for (const category of ["listeners", "network", "appearance"]) {
    $(`settings-${category}-nav`).addEventListener("click", () => showSettingsCategory(category));
  }
  if (captureAvailable) {
    $("browser-open").addEventListener("click", openBrowser);
    $("proxy-settings-toggle").addEventListener("click", () => {
      if (settings.source) closeSettings();
      else openSettings("proxy");
    });
    $("listener-add").addEventListener("click", event => {
      if (event.currentTarget.disabled || !saveListenerEditor()) return;
      listenerSettings.autoPending = false;
      settings.listeners.push({ bindHost: "127.0.0.1", port: 0 });
      editListener(settings.listeners.length - 1);
      syncCaptureControls();
      focusSettings();
    });
    $("listener-auto-start").addEventListener("change", event => {
      listenerSettings.autoStart = event.currentTarget.checked;
      listenerSettings.autoPending = false;
      syncCaptureControls();
    });
    $("listener-save").addEventListener("click", async event => {
      const control = event.currentTarget;
      if (control.disabled || !saveListenerEditor()) return;
      await persistListenerSettings(listenerDocument(settings.listeners, listenerSettings.autoStart));
      if (document.activeElement === document.body && settings.source && settings.category === "listeners" && state.project) {
        (control.disabled ? $("listener-auto-start") : control).focus();
      }
    });
    $("listener-retry").addEventListener("click", () => void loadListenerSettings());
    $("network-settings-form").addEventListener("submit", event => void saveNetworkSettings(event));
    $("network-settings-form").addEventListener("input", () => {
      listenerSettings.networkSaved = false;
      listenerSettings.autoPending = false;
      if (listenerSettings.baseline) listenerSettings.error = "";
      syncCaptureControls();
    });
    $("network-rule-route").addEventListener("change", () => syncControls());
    $("network-rule-add").addEventListener("click", addUpstreamRule);
    $("network-rule-cancel").addEventListener("click", () => {
      listenerSettings.upstreamEditorIndex = null;
      clearUpstreamEditor();
      syncControls();
      $("network-rule-pattern").focus();
    });
    for (const id of ["network-rule-pattern", "network-rule-host", "network-rule-port", "network-rule-description"]) {
      $(id).addEventListener("keydown", event => {
        if (event.key === "Enter") {
          event.preventDefault();
          addUpstreamRule();
        }
      });
    }
    $("network-upstream-rules").addEventListener("click", event => {
      const button = event.target.closest("button[data-upstream-action]");
      if (!button || button.disabled) return;
      const index = Number(button.closest(".network-rule-row").dataset.index);
      const rules = listenerSettings.upstreamDrafts;
      const rule = rules[index];
      if (!rule) return;
      const action = button.dataset.upstreamAction;
      if (action === "edit") {
        listenerSettings.upstreamEditorIndex = index;
        $("network-rule-pattern").value = rule.destinationHost;
        $("network-rule-route").value = rule.proxy ? "upstream" : "direct";
        $("network-rule-host").value = rule.proxy?.host ?? "";
        $("network-rule-port").value = rule.proxy?.port ?? "";
        $("network-rule-description").value = rule.description;
        syncControls();
        $("network-rule-pattern").focus();
        return;
      }
      if (action === "remove") {
        rules.splice(index, 1);
        if (listenerSettings.upstreamEditorIndex === index) {
          listenerSettings.upstreamEditorIndex = null;
          clearUpstreamEditor();
        } else if (listenerSettings.upstreamEditorIndex > index) listenerSettings.upstreamEditorIndex--;
      } else {
        const other = index + (action === "up" ? -1 : 1);
        if (other < 0 || other >= rules.length) return;
        [rules[index], rules[other]] = [rules[other], rules[index]];
        if (listenerSettings.upstreamEditorIndex === index) listenerSettings.upstreamEditorIndex = other;
        else if (listenerSettings.upstreamEditorIndex === other) listenerSettings.upstreamEditorIndex = index;
      }
      listenerSettings.networkSaved = false;
      listenerSettings.autoPending = false;
      syncControls();
      $("network-upstream-rules").querySelector("button[data-upstream-action]")?.focus();
    });
    $("network-dns-add").addEventListener("click", addDnsOverride);
    $("network-dns-cancel").addEventListener("click", () => {
      listenerSettings.dnsEditorIndex = null;
      $("network-dns-hostname").value = $("network-dns-address").value = "";
      syncControls();
      $("network-dns-hostname").focus();
    });
    for (const id of ["network-dns-hostname", "network-dns-address"]) {
      $(id).addEventListener("keydown", event => {
        if (event.key === "Enter") {
          event.preventDefault();
          addDnsOverride();
        }
      });
    }
    $("network-dns-overrides").addEventListener("change", event => {
      const checkbox = event.target.closest("input[data-dns-toggle]");
      if (!checkbox || checkbox.disabled) return;
      const index = Number(checkbox.closest(".network-dns-row").dataset.index);
      if (!listenerSettings.dnsDrafts[index]) return;
      listenerSettings.dnsDrafts[index].enabled = checkbox.checked;
      listenerSettings.networkSaved = false;
      listenerSettings.autoPending = false;
      syncControls();
    });
    $("network-dns-overrides").addEventListener("click", event => {
      const button = event.target.closest("button[data-dns-action]");
      if (!button || button.disabled) return;
      const index = Number(button.closest(".network-dns-row").dataset.index);
      const rule = listenerSettings.dnsDrafts[index];
      if (!rule) return;
      if (button.dataset.dnsAction === "edit") {
        listenerSettings.dnsEditorIndex = index;
        $("network-dns-hostname").value = rule.hostname;
        $("network-dns-address").value = rule.address;
        syncControls();
        $("network-dns-hostname").focus();
      } else if (button.dataset.dnsAction === "remove") {
        listenerSettings.dnsDrafts.splice(index, 1);
        if (listenerSettings.dnsEditorIndex === index) {
          listenerSettings.dnsEditorIndex = null;
          $("network-dns-hostname").value = $("network-dns-address").value = "";
        } else if (listenerSettings.dnsEditorIndex > index) listenerSettings.dnsEditorIndex--;
        listenerSettings.networkSaved = false;
        listenerSettings.autoPending = false;
        syncControls();
        $("network-dns-overrides").querySelector("button[data-dns-action]")?.focus();
      }
    });
    $("network-retry").addEventListener("click", () => void loadListenerSettings());
    $("network-ca-create").addEventListener("click", () => void manageCa("caEnsure"));
    $("network-ca-export").addEventListener("click", () => void manageCa("caExport"));
    $("network-ca-refresh").addEventListener("click", () => void manageCa("caStatus"));
    $("proxy-listener-rows").addEventListener("click", event => {
      const button = event.target.closest("button[data-listener]");
      if (!button || button.disabled) return;
      const index = Number(button.closest("tr").dataset.listenerIndex);
      if (button.dataset.listener === "edit") {
        if (!saveListenerEditor()) return;
        editListener(settings.editorIndex === index ? null : index);
        syncCaptureControls();
        if (settings.editorIndex !== null) focusSettings();
      } else if (button.dataset.listener === "remove" && settings.listeners.length > 1) {
        listenerSettings.autoPending = false;
        settings.listeners.splice(index, 1);
        const remaining = Math.min(index, settings.listeners.length - 1);
        if (settings.editorIndex === index) editListener(remaining);
        else if (settings.editorIndex !== null && settings.editorIndex > index) settings.editorIndex--;
        if (listenerFieldErrors.has(capture.error) && !listenerConfigError(listenerConfig(), settings.editorIndex)) capture.error = "";
        syncCaptureControls();
        listenerRows()[remaining].querySelector('[data-listener="edit"]').focus({ preventScroll: true });
      }
    });
    const listenerEdited = () => {
      listenerSettings.autoPending = false;
      if (listenerFieldErrors.has(capture.error)) capture.error = listenerConfigError(listenerConfig(), settings.editorIndex);
      syncCaptureControls();
    };
    $("capture-host").addEventListener("change", listenerEdited);
    $("capture-custom-host").addEventListener("input", listenerEdited);
    $("capture-port").addEventListener("input", listenerEdited);
    for (const [id, action] of [
      ["capture-start", "captureStart"], ["capture-stop", "captureStop"],
      ["listener-start-capture", "captureStart"], ["listener-stop-capture", "captureStop"],
    ]) {
      $(id).addEventListener("click", event => void changeCapture(action, event.currentTarget));
    }
  }
  $("search").maxLength = 2 * historyQueryLimit;
  $("search").addEventListener("input", event => {
    const characters = [...event.currentTarget.value];
    if (characters.length > historyQueryLimit) event.currentTarget.value = characters.slice(0, historyQueryLimit).join("");
    historyDisplay.exactQuery = null;
    scheduleSearch();
  });
  $("search").addEventListener("keydown", event => {
    if (!event.isComposing && event.key === "Enter") scheduleSearch(true);
  });
  const historyColumns = $("history-columns");
  const historyColumnChoices = [...historyColumns.querySelectorAll('input[type="checkbox"]')];

  function restoreHistoryColumns() {
    const saved = preference("history-hidden-columns") ?? "";
    const hidden = new Set(saved.length <= 64 ? saved.split(" ") : []);
    for (const choice of historyColumnChoices) choice.checked = !hidden.has(choice.value);
    syncHistoryColumns();
  }

  function syncHistoryColumns(save = false) {
    const hidden = historyColumnChoices.filter(choice => !choice.checked).map(choice => choice.value);
    const stored = hidden.join(" ");
    const history = $("history");
    history.dataset.hiddenColumns = stored;
    history.style.setProperty("--history-hidden-count", hidden.length);
    if (save) preference("history-hidden-columns", stored);
  }

  historyColumns.addEventListener("change", () => syncHistoryColumns(true));
  $("history-columns-reset").addEventListener("click", () => {
    for (const choice of historyColumnChoices) choice.checked = true;
    syncHistoryColumns();
    preference("history-hidden-columns", "", true);
  });
  historyColumns.addEventListener("keydown", event => {
    if (event.key !== "Escape" || !historyColumns.open || event.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    historyColumns.open = false;
    $("history-columns-toggle").focus({ preventScroll: true });
  });
  historyColumns.addEventListener("focusout", event => {
    if (!historyColumns.contains(event.relatedTarget)) historyColumns.open = false;
  });
  document.addEventListener("pointerdown", event => {
    if (!historyColumns.contains(event.target)) historyColumns.open = false;
  });
  $("history-filters-toggle").addEventListener("click", () => {
    historyDisplay.open = !historyDisplay.open;
    syncControls();
    if (historyDisplay.open) void loadHistoryPresets();
  });
  $("history-filters-enabled").addEventListener("click", event => {
    changeHistoryCriteria(event.currentTarget, { enabled: !desiredHistoryCriteria().enabled });
  });
  $("history-status-class").addEventListener("change", event => {
    changeHistoryCriteria(event.currentTarget, { statusClass: Number(event.currentTarget.value) || null });
  });
  $("history-source").addEventListener("change", event => {
    changeHistoryCriteria(event.currentTarget, { source: event.currentTarget.value });
  });
  $("history-bookmarked-only").addEventListener("change", event => {
    changeHistoryCriteria(event.currentTarget, { bookmarkedOnly: event.currentTarget.checked });
  });
  $("history-filter-reset").addEventListener("click", event => {
    changeHistoryCriteria(event.currentTarget, { enabled: true, statusClass: null, bookmarkedOnly: false, source: "" }, "", false);
  });
  $("history-saved-filter").addEventListener("change", event => {
    historyDisplay.selection = event.currentTarget.value;
    historyDisplay.notice = historyDisplay.error = "";
    syncHistoryFilterControls();
  });
  $("history-filter-apply").addEventListener("click", event => {
    const preset = selectedHistoryPreset();
    if (!preset) return;
    changeHistoryCriteria(event.currentTarget, {
      enabled: true, statusClass: preset.statusClass, bookmarkedOnly: preset.bookmarkedOnly,
    }, preset.query);
  });
  $("history-filter-name").addEventListener("input", () => {
    historyDisplay.notice = historyDisplay.error = "";
    syncHistoryFilterControls();
  });
  $("history-filter-save-form").addEventListener("submit", event => {
    event.preventDefault();
    void writeHistoryPreset("historyFilterSave", $("history-filter-save"));
  });
  $("history-filter-delete").addEventListener("click", event => {
    void writeHistoryPreset("historyFilterDelete", event.currentTarget);
  });
  $("history-filter-retry").addEventListener("click", () => void loadHistoryPresets());
  $("workspace-proxy").addEventListener("click", () => switchWorkspace("proxy"));
  $("proxy-history-tab").addEventListener("click", () => {
    if (settings.source === "proxy") closeSettings(false);
  });
  $("workspace-target").addEventListener("click", () => switchWorkspace("target"));
  $("workspace-search").addEventListener("click", openProjectSearch);
  $("project-search-back").addEventListener("click", () => closeProjectSearch());
  $("project-search-form").addEventListener("submit", event => {
    event.preventDefault();
    void runProjectSearch(projectSearchOptions(), [null], $("project-search-run"));
  });
  $("project-search-form").addEventListener("input", () => {
    cancelProjectSearch(false);
    projectSearch.page = projectSearch.record = null;
    projectSearch.cursors = [null];
    projectSearch.notice = "";
    renderProjectSearch();
  });
  $("project-search-cancel").addEventListener("click", () => cancelProjectSearch());
  $("project-search-prev").addEventListener("click", event => {
    void runProjectSearch(projectSearch.page.options, projectSearch.cursors.slice(0, -1), event.currentTarget);
  });
  $("project-search-next").addEventListener("click", event => {
    const { page, cursors } = projectSearch;
    void runProjectSearch(page.options, [...cursors, page.nextBefore], event.currentTarget);
  });
  $("project-search-rows").addEventListener("click", event => {
    const button = event.target.closest("button[data-project-search-exchange]");
    if (button) void selectProjectSearchRecord(button.dataset.projectSearchExchange);
  });
  $("project-search-rows").addEventListener("keydown", event => {
    reportRowNeighbor(event, "data-project-search-exchange")?.focus();
  });
  $("project-search-record-close").addEventListener("click", closeProjectSearchRecord);
  $("workspace-statistics").addEventListener("click", () => openStandaloneTool("statistics"));
  $("traffic-statistics-back").addEventListener("click", () => closeTrafficStatistics());
  $("traffic-statistics-form").addEventListener("submit", event => {
    event.preventDefault();
    void runTrafficStatistics();
  });
  $("traffic-statistics-form").addEventListener("change", () => clearTrafficStatistics("trafficStatisticsChanged"));
  $("traffic-statistics-cancel").addEventListener("click", () => {
    clearTrafficStatistics("trafficStatisticsCancelled");
    focusWorkspace({ preventScroll: true });
  });
  $("workspace-activity").addEventListener("click", openActivity);
  $("activity-back").addEventListener("click", () => closeActivity());
  $("activity-recent-tab").addEventListener("click", () => selectActivityTab("recent"));
  $("activity-diagnostics-tab").addEventListener("click", () => selectActivityTab("diagnostics"));
  $("activity-refresh").addEventListener("click", () => void loadActivity());
  $("activity-search").addEventListener("input", renderActivityRows);
  $("activity-severity").addEventListener("change", renderActivityRows);
  $("activity-rows").addEventListener("click", event => {
    const button = event.target.closest("tr")?.querySelector("button[data-activity-key]");
    if (button) selectActivityEvent(button.dataset.activityKey, true);
  });
  function reportRowNeighbor(event, attribute) {
    const row = event.target.closest("tr");
    if (!row) return null;
    const neighbor = { ArrowUp: row.previousElementSibling, ArrowDown: row.nextElementSibling,
      Home: row.parentElement.firstElementChild, End: row.parentElement.lastElementChild }[event.key];
    const button = neighbor?.querySelector(`button[${attribute}]`);
    if (button) event.preventDefault();
    return button;
  }
  $("activity-rows").addEventListener("keydown", event => {
    const button = reportRowNeighbor(event, "data-activity-key");
    if (button) selectActivityEvent(button.dataset.activityKey, true);
  });
  $("target-site-map").addEventListener("click", () => switchTargetTab(false));
  $("target-scope").addEventListener("click", () => switchTargetTab(true));
  $("target-api").addEventListener("click", openAPI);
  $("target-review").addEventListener("click", openReview);
  $("target-map-compare").addEventListener("click", openMapComparison);
  $("target-resource-analysis").addEventListener("click", () => focusWorkspace());
  $("resource-branch-mode").addEventListener("click", () => {
    resourceBranches.selecting = !resourceBranches.selecting;
    resourceBranches.error = "";
    renderTree(resourceBranches.selecting);
    syncResourceAnalysisControls();
  });
  $("resource-branch-clear").addEventListener("click", () => {
    resourceBranches.selected.clear();
    resourceBranches.error = "";
    renderTree();
    renderResourceBranches();
    $("resource-branch-mode").focus({ preventScroll: true });
  });
  $("resource-branch-options").addEventListener("click", event => {
    const button = event.target.closest("button[data-remove-branch]");
    if (!button || button.disabled) return;
    const list = $("resource-branch-options");
    const index = [...list.querySelectorAll("button")].indexOf(button);
    resourceBranches.selected.delete(button.dataset.removeBranch);
    resourceBranches.error = "";
    renderTree();
    renderResourceBranches();
    const buttons = list.querySelectorAll("button");
    (buttons[Math.min(index, buttons.length - 1)] ?? $("resource-branch-mode")).focus({ preventScroll: true });
  });
  $("resource-analyze").addEventListener("click", openResourceAnalysis);
  $("resource-analysis-back").addEventListener("click", closeResourceAnalysis);
  $("resource-analysis-retry").addEventListener("click", () => void loadResourceAnalysis());
  $("resource-report-open").addEventListener("click", openResourceReport);
  $("resource-report-back").addEventListener("click", closeResourceReport);
  $("resource-report-retry").addEventListener("click", () => void prepareResourceReport());
  $("resource-report-save").addEventListener("click", () => void saveResourceReport());
  $("resource-report-format").addEventListener("change", event => {
    const report = resourceAnalysis.report;
    const format = event.target.value;
    if (!report || report.loading || report.saving || !["html", "json"].includes(format)) return;
    report.format = format;
    void prepareResourceReport();
  });
  $("resource-analysis-view").addEventListener("change", () => {
    resourceAnalysis.parameter = resourceAnalysis.record = null;
    $("resource-analysis-scroll").scrollTop = 0;
    renderResourceAnalysis();
  });
  $("resource-analysis-results").addEventListener("click", event => {
    const exchange = event.target.closest("button[data-resource-analysis-exchange]");
    if (exchange) {
      void openResourceAnalysisRecord(exchange.dataset.resourceAnalysisExchange, exchange);
      return;
    }
    const parameter = event.target.closest("button[data-resource-analysis-parameter]");
    if (parameter && !parameter.disabled) {
      const index = Number(parameter.dataset.resourceAnalysisParameter);
      resourceAnalysis.parameter = resourceAnalysis.parameter === index ? null : index;
      resourceAnalysis.record = null;
      const position = $("resource-analysis-scroll").scrollTop;
      renderResourceAnalysis();
      $("resource-analysis-scroll").scrollTop = position;
      $("resource-analysis-parameter-rows").querySelector(`[data-resource-analysis-parameter="${index}"]`)?.focus({ preventScroll: true });
    }
  });
  $("resource-analysis-results").addEventListener("keydown", event => {
    (reportRowNeighbor(event, "data-resource-analysis-parameter") ?? reportRowNeighbor(event, "data-resource-analysis-exchange"))?.focus();
  });
  $("resource-analysis-record-close").addEventListener("click", closeResourceAnalysisRecord);
  $("map-compare-back").addEventListener("click", closeMapComparison);
  $("map-compare-pin").addEventListener("click", () => void takeMapSnapshot(true));
  $("map-compare-run").addEventListener("click", () => void takeMapSnapshot(false));
  $("map-compare-clear").addEventListener("click", () => {
    if ($("map-compare-clear").disabled) return;
    mapCompare.baseline = null;
    clearCurrentMapComparison();
    renderMapComparison();
    syncControls();
    focusWorkspace({ preventScroll: true });
  });
  $("map-compare-filter").addEventListener("change", event => {
    mapCompare.filter = event.target.value;
    showMapComparePage(0);
  });
  $("map-compare-prev").addEventListener("click", () => showMapComparePage(mapCompare.page - 1));
  $("map-compare-next").addEventListener("click", () => showMapComparePage(mapCompare.page + 1));
  $("map-compare-rows").addEventListener("click", event => {
    const button = event.target.closest("[data-map-result]");
    if (button) selectMapCompareResult(Number(button.dataset.mapResult), button);
  });
  $("map-compare-open-record").addEventListener("click", () => void openMapCompareRecord());
  $("map-compare-close-record").addEventListener("click", closeMapCompareRecord);
  $("review-run").addEventListener("click", () => void runReview());
  $("review-scope-only").addEventListener("change", event => {
    review.scopeOnly = event.currentTarget.checked;
    invalidateReview();
  });
  $("review-filter").addEventListener("change", event => {
    review.filter = event.currentTarget.value;
    renderReview();
  });
  $("review-open-exchange").addEventListener("click", () => void openReviewRecord());
  $("review-record-close").addEventListener("click", closeReviewRecord);
  $("review-report-open").addEventListener("click", openReviewReport);
  $("review-report-close").addEventListener("click", closeReviewReport);
  $("review-report-retry").addEventListener("click", () => void prepareReviewReport());
  $("review-report-save").addEventListener("click", () => void saveReviewReport());
  $("review-report-mode").addEventListener("change", event => {
    const report = review.report;
    if (!report || event.currentTarget.disabled) return;
    report.mode = event.currentTarget.value === "selected" && report.selected ? "selected" : "visible";
    void prepareReviewReport();
  });
  $("review-rows").addEventListener("click", event => {
    const button = event.target.closest("tr")?.querySelector("button[data-review-key]");
    if (button) selectReviewFinding(button.dataset.reviewKey, true);
  });
  $("review-rows").addEventListener("keydown", event => {
    const button = reportRowNeighbor(event, "data-review-key");
    if (button) selectReviewFinding(button.dataset.reviewKey, true);
  });
  $("api-choose").addEventListener("click", () => void compareAPI(true));
  $("api-form").addEventListener("submit", event => {
    event.preventDefault();
    void compareAPI(false);
  });
  for (const id of ["api-origin", "api-prefix"]) {
    $(id).addEventListener("input", () => {
      api.error = "";
      syncAPIControls();
    });
  }
  $("api-rows").addEventListener("click", event => {
    const button = event.target.closest("[data-api-exchange]");
    if (button) void openAPIRecord(button.dataset.apiExchange);
  });
  $("api-record-close").addEventListener("click", closeAPIRecord);
  for (const [view, id] of [["proxy", "history-scope-only"], ["target", "resource-scope-only"]]) {
    $(id).addEventListener("change", event => setScopeFilter(view === "proxy" ? proxy : target, event.currentTarget));
  }
  $("scope-include-resource").addEventListener("click", () => {
    const item = resources.items.get(resources.selected);
    if (!item || $("scope-include-resource").disabled) return;
    scope.seed = item.origin + (item.kind === "origin" ? "" : item.fullLabel);
    switchTargetTab(true);
    if (scope.phase === "loading") $("target-scope").focus();
  });
  $("scope-save").addEventListener("click", () => void saveScope());
  $("scope-retry").addEventListener("click", () => void loadScope());
  $("scope-prefix").addEventListener("input", () => {
    if (["invalid_scope", "scopeSelectApply"].includes(scope.error)) scope.error = "";
    syncScopeControls();
  });
  $("scope-cancel").addEventListener("click", () => {
    if (!scopeEditable()) return;
    resetScopeEditor();
    scope.error = "";
    renderScopeRules();
    $("scope-prefix").focus();
  });
  $("scope-editor").addEventListener("submit", event => {
    event.preventDefault();
    if (!scopeEditable()) return;
    const prefix = $("scope-prefix").value.replace(/^ +| +$/g, "");
    if (!usableScopePrefix(prefix)) {
      scope.error = "invalid_scope";
      syncScopeControls();
      $("scope-prefix").focus();
      return;
    }
    if (scope.editing === null && scope.rules.length >= scopeRuleLimit) {
      scope.error = "scopeRuleLimit";
      syncScopeControls();
      return;
    }
    const rule = { kind: $("scope-kind").value, prefix, subdomains: $("scope-subdomains").checked,
      enabled: $("scope-enabled").checked };
    if (scope.editing === null) scope.rules.push(rule);
    else scope.rules[scope.editing] = rule;
    resetScopeEditor();
    scope.error = "";
    renderScopeRules();
    ($("scope-save").disabled ? $("scope-prefix") : $("scope-save")).focus();
  });
  $("scope-rules").addEventListener("click", event => {
    const button = event.target.closest("button[data-scope-action]");
    if (!button || !scopeEditable()) return;
    const index = Number(button.closest("tr").dataset.scopeIndex);
    const rule = scope.rules[index];
    if (!rule) return;
    scope.error = "";
    if (button.dataset.scopeAction === "edit") {
      scope.editing = index;
      $("scope-kind").value = rule.kind;
      $("scope-prefix").value = rule.prefix;
      $("scope-subdomains").checked = rule.subdomains;
      $("scope-enabled").checked = rule.enabled;
    } else {
      scope.rules.splice(index, 1);
      if (scope.editing === index) resetScopeEditor();
      else if (scope.editing !== null && scope.editing > index) --scope.editing;
    }
    renderScopeRules();
    $("scope-prefix").focus();
  });
  $("workspace-workbench").addEventListener("click", () => {
    openWorkbench(current().message, null, true);
  });
  $("workspace-variants").addEventListener("click", () => openStandaloneTool("variants"));
  $("variations-global-status").addEventListener("click", () => {
    variants.section = "run";
    openStandaloneTool("variants");
  });
  $("workspace-comparer").addEventListener("click", () => openStandaloneTool("comparer"));
  document.querySelector(".tools").addEventListener("focusin", event => {
    event.target.scrollIntoView({ block: "nearest", inline: "nearest" });
  });
  setupComparisonInput();
  $("request-workbench").addEventListener("click", event => openWorkbench(current().message, event.currentTarget));
  $("request-variants").addEventListener("click", () => {
    const exchange = current().message;
    if (exchange?.request) seedVariations(newReplayDraft(exchange));
  });
  $("workbench-to-variants").addEventListener("click", () => {
    const draft = workbench.drafts.get(workbench.active);
    if (draft) seedVariations(draft);
  });
  $("workbench-back").addEventListener("click", () => closeWorkbench());
  $("workspace-organizer").addEventListener("click", event => openOrganizer(null, event.currentTarget));
  $("request-organizer").addEventListener("click", event => openOrganizer(current().message, event.currentTarget));
  $("organizer-back").addEventListener("click", () => closeOrganizer());
  $("organizer-save").addEventListener("click", () => void saveOrganizer());
  $("organizer-retry").addEventListener("click", () => void loadOrganizer());
  $("organizer-collections").addEventListener("click", event => {
    const button = event.target.closest("[data-organizer-collection]");
    if (!button || button.disabled || button.dataset.organizerCollection === organizer.view) return;
    selectOrganizerCollection(button.dataset.organizerCollection);
    $("organizer-collections").querySelector('[aria-pressed="true"]')?.focus({ preventScroll: true });
  });
  $("organizer-collection-name").addEventListener("input", syncOrganizerControls);
  $("organizer-collection-form").addEventListener("submit", event => {
    event.preventDefault();
    saveOrganizerCollection();
  });
  $("organizer-rename-collection").addEventListener("click", () => saveOrganizerCollection(true));
  $("organizer-items").addEventListener("click", event => {
    const button = event.target.closest("[data-organizer-item]");
    if (!button || button.dataset.organizerItem === organizer.selected) return;
    organizer.selected = button.dataset.organizerItem;
    renderOrganizer();
    focusOrganizerItem();
  });
  $("organizer-item-note").addEventListener("input", event => {
    const item = selectedOrganizerItem();
    if (!item || !organizerEditable()) return;
    const value = event.target.value;
    const problem = noteProblem(value);
    if (problem) {
      event.target.value = item.note;
      organizer.error = problem;
    } else if (item.note !== value) {
      item.note = value;
      organizerChanged();
    } else if (["annotationTooLong", "annotationInvalid"].includes(organizer.error)) organizer.error = "";
    syncOrganizerControls();
  });
  $("organizer-item-status").addEventListener("change", event => {
    const item = selectedOrganizerItem();
    const status = event.target.value;
    if (!item || !organizerEditable() || !organizerStatusLabels.has(status) || item.status === status) return;
    item.status = status;
    organizerChanged();
    renderOrganizerItems();
    syncOrganizerControls();
  });
  $("organizer-destination").addEventListener("change", syncOrganizerControls);
  $("organizer-move").addEventListener("click", () => transferOrganizerItem(false));
  $("organizer-copy").addEventListener("click", () => transferOrganizerItem(true));
  $("organizer-remove-item").addEventListener("click", () => {
    const item = selectedOrganizerItem();
    if (!item || !organizerEditable()) return;
    organizer.items = organizer.items.filter(entry => entry !== item);
    if (!organizer.items.some(entry => entry.exchangeId === item.exchangeId)) organizer.snapshots.delete(item.exchangeId);
    organizerChanged();
    selectOrganizerCollection(organizer.view, null, false);
    focusOrganizerItem();
  });
  $("organizer-pair").addEventListener("click", event => {
    const button = event.target.closest("[data-organizer-mode]");
    if (!button || button.disabled) return;
    const side = button.closest("[data-organizer-side]").dataset.organizerSide;
    organizer.display[side] = button.dataset.organizerMode;
    renderOrganizerPreview();
  });
  $("workbench-send").addEventListener("click", () => void sendReplay());
  $("workbench-show-inspector").addEventListener("click", () => {
    workbench.inspectorVisible = true;
    renderWorkbench();
    $("workbench-inspector-fields").querySelector("summary")?.focus({ preventScroll: true });
  });
  $("workbench-hide-inspector").addEventListener("click", () => {
    workbench.inspectorVisible = false;
    renderWorkbench();
    $("workbench-show-inspector").focus({ preventScroll: true });
  });
  $("workbench-compare-target").addEventListener("change", () => syncWorkbenchComparisonControls(workbench.drafts.get(workbench.active)));
  $("workbench-compare-open").addEventListener("click", () => void openWorkbenchComparison());
  $("workbench-cancel").addEventListener("click", () => void cancelReplay());
  $("workbench-save").addEventListener("click", () => void saveWorkbench());
  $("workbench-duplicate").addEventListener("click", duplicateWorkbenchDraft);
  $("workbench-retry-load").addEventListener("click", () => void loadWorkbench());
  $("workbench-tabs").addEventListener("click", event => {
    const button = event.target.closest("button[data-draft]");
    if (!button || !workbench.drafts.has(button.dataset.draft)) return;
    if (workbench.active !== button.dataset.draft) {
      workbench.active = button.dataset.draft;
      workbenchChanged();
    }
    workbench.notice = "";
    renderWorkbench();
  });
  $("workbench-close").addEventListener("click", () => {
    if (workbench.active === workbench.pending?.draft.id) return;
    workbench.drafts.delete(workbench.active);
    workbench.active = workbench.drafts.keys().next().value ?? null;
    workbench.notice = "";
    workbenchChanged();
    renderWorkbench();
    const selected = $("workbench-tabs").querySelector('[aria-pressed="true"]');
    (selected ?? $("workbench-empty")).focus();
  });
  $("workbench-name").addEventListener("input", event => {
    const draft = workbench.drafts.get(workbench.active);
    if (!draft) return;
    draft.nameEdit = event.target.value;
    $("workbench-rename").disabled = draft.nameEdit.trim() === draft.name;
  });
  $("workbench-naming").addEventListener("submit", event => {
    event.preventDefault();
    const draft = workbench.drafts.get(workbench.active);
    if (!draft) return;
    const name = draft.nameEdit.trim();
    if (draft.name !== name) workbenchChanged();
    draft.name = draft.nameEdit = name;
    renderWorkbench();
    $("workbench-name").focus();
  });
  for (const [id, delta] of [["workbench-history-prev", -1], ["workbench-history-next", 1]]) {
    $(id).addEventListener("click", () => {
      const draft = workbench.drafts.get(workbench.active);
      if (!draft?.history[draft.historyIndex + delta]) return;
      draft.historyIndex += delta;
      draft.error = draft.localOutcome = workbench.notice = "";
      workbenchChanged();
      renderWorkbench();
    });
  }
  $("workbench-history-restore").addEventListener("click", () => {
    const draft = workbench.drafts.get(workbench.active);
    const entry = draft?.history[draft.historyIndex];
    if (!entry || workbench.pending?.draft === draft) return;
    Object.assign(draft, entry.request, { incomplete: false, headersIncomplete: false, error: "", localOutcome: "" });
    workbench.notice = "";
    workbenchChanged();
    renderWorkbench();
    $("workbench-origin").focus();
  });
  for (const [key, id] of Object.entries(replayFields)) {
    const control = $(id);
    control.addEventListener("input", () => {
      const draft = workbench.drafts.get(workbench.active);
      if (!draft || workbench.pending?.draft === draft) return;
      workbench.notice = draft.localOutcome = "";
      const previous = key === "requestText" ? editableMessageParts(draft) : null;
      if (draft[key] !== control.value) workbenchChanged();
      draft[key] = control.value;
      if (key === "requestText") {
        const next = editableMessageParts(draft);
        if (!next.error && !previous?.error) {
          if (next.head.split("\n").slice(1).join("\n") !== previous.head.split("\n").slice(1).join("\n")) {
            draft.headersIncomplete = false;
          }
          if (hexText(next.body) !== hexText(previous.body)) draft.incomplete = false;
        }
      }
      draft.error = "";
      renderWorkbench();
    });
  }
  $("workbench-request-views").addEventListener("click", event => {
    const view = event.target.closest("button[data-workbench-view]")?.dataset.workbenchView;
    const draft = workbench.drafts.get(workbench.active);
    if (!view || !draft || view === draft.requestView || workbench.pending?.draft === draft) return;
    draft.error = convertEditableRequestView(draft, view);
    if (!draft.error) {
      workbenchChanged();
    }
    renderWorkbench();
  });
  $("workbench-response-views").addEventListener("click", event => {
    const view = event.target.closest("button[data-workbench-response-view]")?.dataset.workbenchResponseView;
    const draft = workbench.drafts.get(workbench.active);
    if (!view || !draft || event.target.disabled) return;
    draft.responseView = view;
    renderWorkbench();
  });
  $("workbench-replace-body").addEventListener("click", () => {
    const draft = workbench.drafts.get(workbench.active);
    if (!draft || workbench.pending?.draft === draft) return;
    const parts = editableMessageParts(draft);
    if (parts.error) {
      draft.error = parts.error;
      renderWorkbench();
      return;
    }
    const head = parts.head.replace(/(^|\n)(Content-Length:[ \t]*)\d+(?=\n|$)/gi,
      (_, start, prefix) => `${start}${prefix}0`);
    try {
      draft.requestText = draft.requestView === "hex"
        ? hexText(latin1Bytes(head.replaceAll("\n", "\r\n") + "\r\n\r\n"))
        : `${head}\n\n`;
    } catch {
      draft.error = "workbenchInvalidRequest";
      renderWorkbench();
      return;
    }
    Object.assign(draft, { incomplete: false, error: "", localOutcome: "" });
    workbench.notice = "";
    workbenchChanged();
    renderWorkbench();
    $("workbench-request-message").focus();
  });
  $("workbench-clear-headers").addEventListener("click", () => {
    const draft = workbench.drafts.get(workbench.active);
    if (!draft || workbench.pending?.draft === draft) return;
    const parts = editableMessageParts(draft);
    if (parts.error) {
      draft.error = parts.error;
      renderWorkbench();
      return;
    }
    const requestLine = parts.head.split("\n")[0];
    try {
      draft.requestText = draft.requestView === "hex"
        ? hexText(concatBytes(latin1Bytes(`${requestLine}\r\n\r\n`), parts.body))
        : `${requestLine}\n\n${draft.requestText.replaceAll("\r\n", "\n").split("\n\n").slice(1).join("\n\n")}`;
    } catch {
      draft.error = "workbenchInvalidRequest";
      renderWorkbench();
      return;
    }
    Object.assign(draft, { headersIncomplete: false, error: "", localOutcome: "" });
    workbench.notice = "";
    workbenchChanged();
    renderWorkbench();
    $("workbench-request-message").focus();
  });
  $("workspace-decoder").addEventListener("click", () => openDecoder());
  $("decoder-back").addEventListener("click", () => closeDecoder());
  $("decoder-panel").addEventListener("submit", runDecoder);
  $("decoder-input").addEventListener("input", invalidateDecoderResult);
  $("decoder-input").addEventListener("select", event => {
    const saved = decoder.pending?.range ?? decoder.result?.range;
    const input = event.currentTarget;
    if (saved && (input.selectionStart !== saved.start || input.selectionEnd !== saved.end)) invalidateDecoderResult();
  });
  $("decoder-direction").addEventListener("change", invalidateDecoderResult);
  $("decoder-format").addEventListener("change", invalidateDecoderResult);
  $("decoder-selection-only").addEventListener("change", invalidateDecoderResult);
  $("decoder-codec").addEventListener("change", event => {
    setDecoderCodec(event.target.value);
    invalidateDecoderResult();
  });
  $("decoder-history-toggle").addEventListener("click", () => {
    decoder.historyOpen = !decoder.historyOpen;
    renderDecoderHistory();
  });
  $("decoder-history-clear").addEventListener("click", () => {
    clearDecoderHistory();
    renderDecoder();
    $("decoder-history-toggle").focus({ preventScroll: true });
  });
  $("decoder-step-list").addEventListener("click", event => {
    const button = event.target.closest("button[data-decoder-step]");
    if (button) restoreDecoderStep(Number(button.dataset.decoderStep));
  });
  $("decoder-step-list").addEventListener("keydown", event => {
    const item = event.target.closest("li");
    if (!item) return;
    const neighbor = { ArrowUp: item.previousElementSibling, ArrowDown: item.nextElementSibling,
      ArrowLeft: item.previousElementSibling, ArrowRight: item.nextElementSibling,
      Home: item.parentElement.firstElementChild, End: item.parentElement.lastElementChild }[event.key];
    const button = neighbor?.firstElementChild;
    if (!button) return;
    event.preventDefault();
    item.firstElementChild.tabIndex = -1;
    button.tabIndex = 0;
    button.focus();
  });
  $("decoder-clear").addEventListener("click", () => {
    decoder.source = null;
    setDecoderInput("", "text");
    $("decoder-input").focus();
  });
  $("decoder-reuse").addEventListener("click", () => {
    if (!decoder.result) return;
    setDecoderInput(decoder.result.value, decoder.result.format);
    $("decoder-input").focus();
  });
  for (const side of sideNames) {
    $(`${side}-decoder`).addEventListener("click", event => decodeMessageBody(side, event.currentTarget));
    const sourceMenu = $(`${side}-compare-source`);
    sourceMenu.addEventListener("click", event => {
      const target = event.target.closest("button[data-compare-slot]");
      if (target && sourceMenu.open) compareRecordedMessage(side, target.dataset.compareSlot);
    });
    sourceMenu.addEventListener("keydown", event => {
      if (event.key !== "Escape" || !sourceMenu.open) return;
      event.preventDefault();
      event.stopPropagation();
      sourceMenu.open = false;
      sourceMenu.querySelector("summary").focus();
    });
  }
  $("compare-set-baseline").addEventListener("click", () => {
    if ($("compare-set-baseline").disabled) return;
    comparisonBaseline = proxy.selected;
    syncComparisonActions();
    rowButtons.get(proxy.selected)?.focus({ preventScroll: true });
  });
  $("compare-open").addEventListener("click", () => void openComparison());
  $("compare-back").addEventListener("click", () => closeComparison());
  $("comparison-swap").addEventListener("click", () => {
    if (comparison?.origin !== "input" || comparison.exchanges.length !== 2) return;
    comparison.exchanges.reverse();
    comparison.diffs.clear();
    comparison.mirroredScroll.clear();
    renderComparison();
    for (const prefix of ["baseline", "selected"]) {
      const pane = $(`${prefix}-message`);
      pane.scrollTop = pane.scrollLeft = 0;
    }
  });
  $("comparison-controls").addEventListener("click", event => {
    const choice = event.target.closest("button");
    if (!choice || choice.disabled || choice.closest("[hidden]") || !comparison) return;
    const { comparisonSide, comparisonMode } = choice.dataset;
    if (comparisonSide) comparison.side = comparisonSide;
    if (comparisonMode) comparison.mode = comparisonMode;
    comparison.mirroredScroll.clear();
    renderComparison();
  });
  $("comparison-result-views").addEventListener("click", event => {
    const button = event.target.closest("button[data-comparison-result-view]");
    if (!button || button.disabled || comparison?.origin !== "input" || comparison.exchanges.length !== 2) return;
    const previous = comparison.resultView ?? "differences";
    const next = button.dataset.comparisonResultView;
    if (previous === next) return;
    comparison.resultView = next;
    if (previous === "headers" || next === "headers") {
      comparison.mirroredScroll.clear();
      renderComparison();
    } else renderComparisonResultView(comparison);
  });
  $("comparison-sync").addEventListener("change", event => {
    if (!comparison) return;
    comparison.linkScroll = event.currentTarget.checked;
    comparison.mirroredScroll.clear();
    mirrorComparisonScroll($("baseline-message"));
  });
  for (const prefix of ["baseline", "selected"]) {
    $(`${prefix}-message`).addEventListener("scroll", event => mirrorComparisonScroll(event.currentTarget));
  }
  $("resource-search").addEventListener("input", filterResources);
  $("retry-resources").addEventListener("click", event => void readPage(target, [null], target.query, { control: event.currentTarget }));
  $("show-latest-resources").addEventListener("click", event => {
    void readPage(target, [null], target.query, { control: event.currentTarget });
  });
  $("newer").addEventListener("click", event => {
    const space = current();
    void readPage(space, space.pages.slice(0, -1), space.query, { control: event.currentTarget });
  });
  $("older").addEventListener("click", event => {
    const space = current();
    void readPage(space, [...space.pages, space.nextBefore], space.query, { control: event.currentTarget });
  });
  $("history-load-retry").addEventListener("click", () => {
    const window = proxy.historyWindow;
    const direction = window.failed;
    if (!direction) return;
    window.failed = null;
    proxy.error = "";
    void loadHistorySlice(direction);
  });
  $("resource-tree").addEventListener("click", event => {
    const button = event.target.closest("[data-resource-key]");
    const item = resources.items.get(button?.dataset.resourceKey);
    if (!item || readLocked()) return;
    if (event.target.closest("[data-expand]")) toggleResource(item);
    else if (resourceBranches.selecting || event.target.closest("[data-branch-mark]")) toggleResourceBranch(item);
    else chooseResource(item);
  });
  $("resource-tree").addEventListener("keydown", event => {
    const entries = resources.visible;
    const index = entries.findIndex(entry => entry.button === event.target);
    if (index < 0 || readLocked()) return;
    const item = entries[index].item;
    const expanded = resources.expanded.has(item.key);
    if (!event.isComposing && event.key === " " && (resourceBranches.selecting || resourceBranches.selected.size)) {
      event.preventDefault();
      if (!event.repeat) toggleResourceBranch(item);
      return;
    }
    if (!event.isComposing && event.key === "Enter" && resourceBranches.selecting) {
      event.preventDefault();
      if (!event.repeat) chooseResource(item);
      return;
    }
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
    if (control.closest("#proxy-settings-panel, #proxy-tabs, #settings-back, #comparison-panel, #compare-back, #decoder-panel, #decoder-back, #workbench-panel, #workbench-back, #organizer-panel, #organizer-back")) return;
    if (control.closest("#target-tabs, #scope-panel, #activity-panel, #activity-back, #variants-panel, #comparison-input-panel")) return;
    if (control.closest("#review-panel")) {
      review.focus = control.closest("[data-review-key]") ? "row" : control;
      return;
    }
    if (control.closest("[data-row-id]")) current().focus = "row";
    else if (control.closest("#resource-tree")) current().focus = "tree";
    else current().focus = control;
  });
  $("history-rows").addEventListener("click", event => {
    const id = event.target.closest("[data-row-id]")?.dataset.rowId;
    if (id) void selectExchange(id);
  });
  $("history-rows").addEventListener("contextmenu", event => {
    const row = event.target.closest("[data-row-id]");
    const origin = row?.querySelector(".row-button");
    if (!origin) return;
    event.preventDefault();
    void openHistoryContextMenu(row.dataset.rowId, event.clientX, event.clientY);
  });
  $("history-scroll").addEventListener("scroll", () => {
    closeRecordContextMenu();
    current().scrollTop = $("history-scroll").scrollTop;
    if (state.view === "proxy") maybeLoadHistory();
  });
  $("history-scroll").addEventListener("keydown", event => {
    if (event.key === "ContextMenu" || (event.key === "F10" && event.shiftKey)) {
      const id = event.target.closest?.("[data-row-id]")?.dataset.rowId ?? current().selected;
      const origin = rowButtons.get(id);
      if (origin && !readLocked(current())) {
        event.preventDefault();
        const rect = origin.getBoundingClientRect();
        void openHistoryContextMenu(id, rect.left + 12, rect.top + 12);
      }
      return;
    }
    if (readLocked(current()) || !shownRows().length || !["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const rows = shownRows();
    const focused = event.target.closest?.("[data-row-id]")?.dataset.rowId;
    const rowIndex = rows.findIndex(row => row.id === (focused ?? current().selected));
    if (state.view === "proxy" && (event.key === "ArrowDown" || event.key === "End")
      && rowIndex === rows.length - 1 && !proxy.historyWindow.olderEnd) {
      void loadHistorySlice("older", { focusBoundary: true });
      return;
    }
    if (state.view === "proxy" && (event.key === "ArrowUp" || event.key === "Home")
      && rowIndex <= 0 && !proxy.historyWindow.newerEnd) {
      void loadHistorySlice("newer", { focusBoundary: true });
      return;
    }
    const advance = event.key === "ArrowUp" ? rowIndex - 1 : rowIndex + 1;
    const index = event.key === "Home" ? 0 : event.key === "End" ? rows.length - 1
      : Math.max(0, Math.min(rowIndex < 0 ? (event.key === "ArrowUp" ? rows.length - 1 : 0) : advance, rows.length - 1));
    const id = rows[index].id;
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
  function hasViewerSelection(pane) {
    const selection = window.getSelection();
    return Boolean(selection && !selection.isCollapsed && selection.toString()
      && pane.contains(selection.anchorNode) && pane.contains(selection.focusNode));
  }
  for (const side of sideNames) {
    const pane = $(`${side}-message`);
    pane.addEventListener("contextmenu", event => {
      if (!current().message?.[side] || readLocked() || hasViewerSelection(pane)) return;
      event.preventDefault();
      openRecordContextMenu(side, pane, event.clientX, event.clientY);
    });
    pane.addEventListener("keydown", event => {
      if (event.key !== "ContextMenu" && !(event.key === "F10" && event.shiftKey)) return;
      if (!current().message?.[side] || readLocked() || hasViewerSelection(pane)) return;
      event.preventDefault();
      const rect = pane.getBoundingClientRect();
      openRecordContextMenu(side, pane, rect.left + 12, rect.top + 12);
    });
    $(`${side}-message`).addEventListener("scroll", event => {
      closeRecordContextMenu();
      const pre = event.currentTarget;
      const space = current();
      const full = space.fullMessage[side];
      if (!full?.ready || full.id !== space.message?.id || full.pending || full.streamError || full.suppressScroll) return;
      if (pre.scrollTop <= 80 && (full.chunks[0]?.offset ?? 0) > 0) {
        void shiftFullMessage(space, side, "backward");
      } else maybeExtendFullMessage(side);
    });
  }
  $("details-toggle").addEventListener("click", () => revealDetails($("details").hidden));
  $("close-details").addEventListener("click", () => revealDetails(false, true));
  $("evidence-open").addEventListener("click", openEvidence);
  $("evidence-close").addEventListener("click", closeEvidence);
  $("evidence-retry").addEventListener("click", () => void loadEvidence());
  $("evidence-save").addEventListener("click", () => void saveEvidence());
  $("evidence-format").addEventListener("change", event => {
    if (!evidence || workspaceLocked() || !evidenceFormats.has(event.target.value)) return;
    evidence.format = event.target.value;
    void loadEvidence();
  });
  $("har-open").addEventListener("click", () => {
    if ($("har-open").disabled) return;
    if (har) {
      closeHAR();
      return;
    }
    evidence = null;
    har = { archive: null, included: new Set(), pending: "", status: "", counts: null };
    void pickHAR({ returnOnCancel: true });
  });
  $("har-close").addEventListener("click", () => closeHAR());
  $("har-choose").addEventListener("click", () => void pickHAR());
  $("har-commit").addEventListener("click", () => void importHAR());
  $("har-select-all").addEventListener("click", () => {
    if (!har?.archive || workspaceLocked()) return;
    har.included = new Set(har.archive.rows.map(row => row.index));
    syncHARControls();
  });
  $("har-clear").addEventListener("click", () => {
    if (!har?.archive || workspaceLocked()) return;
    har.included.clear();
    syncHARControls();
  });
  $("har-rows").addEventListener("change", event => {
    const input = event.target.closest("[data-har-index]");
    if (!har?.archive || !input || workspaceLocked()) return;
    const index = Number(input.dataset.harIndex);
    if (input.checked) har.included.add(index);
    else har.included.delete(index);
    syncHARControls();
  });
  for (const button of document.querySelectorAll("[data-inspector-view]")) {
    button.addEventListener("click", () => showDetailView(button.dataset.inspectorView));
  }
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
  const readingPreferences = ["editor-text-size", "table-density"];
  for (const key of readingPreferences) {
    const control = $(`settings-${key}`);
    control.addEventListener("change", () => {
      setReadingAppearance($("settings-editor-text-size").value, $("settings-table-density").value);
      preference(key, control.value);
    });
  }
  $("settings-reading-reset").addEventListener("click", () => {
    setReadingAppearance(null, null);
    for (const key of readingPreferences) preference(key, $(`settings-${key}`).value, true);
  });
  $("locale").addEventListener("change", event => setLocale(event.target.value, true));
  const recordMenu = $("record-context-menu");
  recordMenu.addEventListener("click", event => {
    const key = event.target.closest("button[data-record-action]")?.dataset.recordAction;
    const context = recordContext;
    const run = context?.actions.get(key);
    if (!key || !run || !recordContextValid(context)) {
      closeRecordContextMenu();
      return;
    }
    closeRecordContextMenu();
    run();
  });
  recordMenu.addEventListener("keydown", event => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeRecordContextMenu(true);
      return;
    }
    if (event.key === "Tab") {
      event.preventDefault();
      closeRecordContextMenu(true);
      return;
    }
    if (!["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const buttons = Array.from(recordMenu.querySelectorAll("button"));
    const index = buttons.indexOf(document.activeElement);
    const next = event.key === "Home" ? 0 : event.key === "End" ? buttons.length - 1
      : (index + (event.key === "ArrowDown" ? 1 : -1) + buttons.length) % buttons.length;
    buttons[next]?.focus({ preventScroll: true });
  });
  window.addEventListener("resize", () => closeRecordContextMenu());
  document.addEventListener("pointerdown", event => {
    if (recordContext && !recordMenu.contains(event.target)) closeRecordContextMenu();
    const menu = $("project-menu");
    if (menu.open && !$("command-palette").open && !menu.contains(event.target)) menu.open = false;
  });
  document.addEventListener("keydown", event => {
    const key = event.key.toLowerCase();
    const paletteShortcut = (event.metaKey || event.ctrlKey) && !event.altKey
      && (key === "k" && !event.shiftKey || key === "p" && event.shiftKey);
    if ($("command-palette").open) {
      if (!event.isComposing && (event.key === "Escape" || paletteShortcut)) {
        event.preventDefault();
        if (!event.repeat) closeCommandPalette();
      }
      return;
    }
    if (recordContext && event.key === "Escape") {
      event.preventDefault();
      closeRecordContextMenu(true);
      return;
    }
    const sendShortcut = workbench.open && !$("workbench-panel").hidden && !$("command-palette").open
      && !event.altKey && !event.shiftKey
      && ((event.ctrlKey && !event.metaKey && (event.code === "Space" || event.key === " "))
        || (navigator.platform.startsWith("Mac") && event.metaKey && !event.ctrlKey && event.key === "Enter"));
    if (sendShortcut && !event.defaultPrevented && !event.isComposing && !$("workbench-send").disabled) {
      event.preventDefault();
      if (!event.repeat) $("workbench-send").click();
      return;
    }
    if (paletteShortcut && !event.defaultPrevented && !event.isComposing) {
      event.preventDefault();
      if (!event.repeat) openCommandPalette();
      return;
    }
    if (event.key === "Escape" && $("project-menu").open) {
      event.preventDefault();
      $("project-menu").open = false;
      $("project-menu-toggle").focus();
      return;
    }
    if (event.key === "Escape" && projectSearch.open && !event.defaultPrevented && !event.isComposing) {
      event.preventDefault();
      if (projectSearch.attempt) cancelProjectSearch();
      else if (projectSearch.record) closeProjectSearchRecord();
      else closeProjectSearch();
      return;
    }
    if (event.key === "Escape" && trafficStatistics.open && !event.defaultPrevented && !event.isComposing) {
      event.preventDefault();
      if (trafficStatistics.attempt) $("traffic-statistics-cancel").click();
      else closeTrafficStatistics();
      return;
    }
    if (event.key === "Escape" && activity.open && !event.defaultPrevented) {
      event.preventDefault();
      closeActivity();
      return;
    }
    if (event.key === "Escape" && settings.source && !event.defaultPrevented) {
      event.preventDefault();
      closeSettings();
      return;
    }
    if (event.key === "Escape" && evidence && !event.defaultPrevented) {
      event.preventDefault();
      closeEvidence();
      return;
    }
    if (event.key === "Escape" && har && !event.defaultPrevented) {
      event.preventDefault();
      closeHAR();
      return;
    }
    if (event.key === "Escape" && state.view === "target" && api.open && api.record && !event.defaultPrevented) {
      event.preventDefault();
      closeAPIRecord();
      return;
    }
    if (event.key === "Escape" && !$("resource-analysis-panel").hidden && !event.defaultPrevented && !event.isComposing) {
      event.preventDefault();
      if (resourceAnalysis.report) closeResourceReport();
      else if (resourceAnalysis.record) closeResourceAnalysisRecord();
      else closeResourceAnalysis();
      return;
    }
    if (event.key === "Escape" && !$("map-compare-panel").hidden && !event.defaultPrevented) {
      event.preventDefault();
      if (mapCompare.selected !== null) closeMapCompareRecord();
      else if (!mapCompare.pending) closeMapComparison();
      return;
    }
    if (event.key === "Escape" && state.view === "target" && review.open && review.record && !event.defaultPrevented) {
      event.preventDefault();
      closeReviewRecord();
      return;
    }
    if (event.key === "Escape" && state.view === "target" && review.open && review.report && !$("review-panel").hidden
        && !event.defaultPrevented) {
      event.preventDefault();
      closeReviewReport();
      return;
    }
    if (event.key === "Escape" && state.view === "proxy" && historyDisplay.open && !$("history-controls").hidden
        && !historyDisplay.saving && !event.defaultPrevented) {
      event.preventDefault();
      historyDisplay.open = false;
      syncControls();
      $("history-filters-toggle").focus({ preventScroll: true });
      return;
    }
    if (event.key === "Escape" && comparison && !event.defaultPrevented) {
      event.preventDefault();
      closeComparison();
      return;
    }
    if (event.key === "Escape" && (variants.open || comparisonInput.open) && !event.defaultPrevented
        && !$("variations-target-dialog").open) {
      event.preventDefault();
      closeStandaloneTools();
      focusWorkspace({ preventScroll: true });
      return;
    }
    if (event.key === "Escape" && decoder.open && decoder.historyOpen && $("decoder-history").contains(document.activeElement)
        && !event.defaultPrevented) {
      event.preventDefault();
      decoder.historyOpen = false;
      renderDecoderHistory();
      $("decoder-history-toggle").focus({ preventScroll: true });
      return;
    }
    if (event.key === "Escape" && decoder.open && !event.defaultPrevented) {
      event.preventDefault();
      closeDecoder();
      return;
    }
    if (event.key === "Escape" && organizer.open && !event.defaultPrevented) {
      event.preventDefault();
      closeOrganizer();
      return;
    }
    if (event.key === "Escape" && workbench.open && !event.defaultPrevented) {
      event.preventDefault();
      closeWorkbench();
      return;
    }
    if (event.key === "Escape" && !$("scope-panel").hidden && !$("scope-cancel").hidden && !event.defaultPrevented) {
      event.preventDefault();
      $("scope-cancel").click();
      return;
    }
    if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) return;
    if (event.key.toLowerCase() === "o") {
      event.preventDefault();
      void selectProject("open");
    } else if (event.key.toLowerCase() === "s" && organizer.open) {
      event.preventDefault();
      void saveOrganizer();
    } else if (event.key.toLowerCase() === "s" && workbench.open) {
      event.preventDefault();
      void saveWorkbench();
    } else if (event.key.toLowerCase() === "s" && !$("scope-panel").hidden) {
      event.preventDefault();
      void saveScope();
    } else if (event.key.toLowerCase() === "f" && projectSearch.open) {
      const input = $("project-search-query");
      if (input.disabled) return;
      event.preventDefault();
      input.focus();
      input.select();
    } else if (event.key.toLowerCase() === "f" && activity.open) {
      event.preventDefault();
      selectActivityTab("diagnostics");
      $("activity-search").focus();
      $("activity-search").select();
    } else if (event.key.toLowerCase() === "f" && state.view === "target" && review.open && !$("review-panel").hidden) {
      if ($("review-filter").disabled) return;
      event.preventDefault();
      $("review-filter").focus();
    } else if (event.key.toLowerCase() === "f") {
      const search = $(state.view === "proxy" ? "search" : "resource-search");
      if (search.disabled) return;
      event.preventDefault();
      if (settings.source) closeSettings(false);
      closeStandaloneTools();
      closeComparison(false);
      closeDecoder(false);
      closeWorkbench(false);
      closeOrganizer(false);
      if (state.view === "target" && scope.open) switchTargetTab(false);
      search.focus();
      search.select();
    }
  });

  const resetSplitters = [
    ["work-area", 43, 20, 72], ["workspace-body", 23, 16, 40],
    ["message-pair", 50, 25, 75], ["message-area", 76, 51, 82],
    ["project-search-layout", 35, 22, 63], ["project-search-pair", 50, 25, 75],
    ["resource-analysis-layout", 38, 22, 63], ["resource-analysis-pair", 50, 25, 75],
    ["comparison-pair", 50, 25, 75], ["decoder-pair", 50, 25, 75],
    ["workbench-pair", 50, 25, 75], ["workbench-layout", 76, 58, 85],
    ["organizer-workspace", 24, 20, 45], ["organizer-main", 32, 18, 60], ["organizer-pair", 50, 25, 75],
    ["activity-split", 56, 40, 72], ["review-split", 60, 38, 70],
  ].map(([id, initialValue, minimum, maximum]) => bindSplitter($(id), initialValue, minimum, maximum));
  $("settings-layout-reset").addEventListener("click", () => {
    if (confirmingPanelReset) return;
    confirmingPanelReset = Boolean(nativePreferences);
    if (confirmingPanelReset) $("settings-layout-reset").setAttribute("aria-busy", "true");
    showPanelResetStatus(confirmingPanelReset ? "appearanceLayoutSaving" : "appearanceLayoutRestored");
    for (const reset of resetSplitters) reset();
  });
  restoreHistoryColumns();
  window.addEventListener("resize", ensureProxyTabVisible);
  setTheme(preference("theme") ?? window.wiresiftTheme, false);
  setReadingAppearance(preference("editor-text-size"), preference("table-density"));
  setLocale(preference("locale") ?? window.wiresiftLocale ?? navigator.language);
})();
