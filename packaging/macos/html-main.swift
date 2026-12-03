import AppKit
import CoreFoundation
import CryptoKit
import Darwin
import UniformTypeIdentifiers
import WebKit

private let pageURL = URL(string: "wiresift://desktop/index.html")!
private let responseLimit = 512 * 1024
private let commandLimit = 8192
private let annotationCommandLimit = 32 * 1024
private let replayCommandLimit = 32 * 1024
private let replayLiveCommandLimit = 48 * 1024
private let workspaceDocumentLimit = 4 * 1024 * 1024
private let workspaceFrameLimit = 9 * 1024 * 1024
private let scopeSnapshotLimit = 96 * 1024
private let scopeFrameLimit = 256 * 1024
private let listenerSettingsLimit = 16384
private let noteLimit = 4096
private let evidenceDocumentLimit = 16 * 1024
private let reviewDocumentLimit = 256 * 1024
private let resourceReportDocumentLimit = 256 * 1024
private let harEntryLimit = 200
private let apiResultLimit = 400
private let historyFilterFrameLimit = 1024 * 1024
private let historyFilterQueryLimit = 1024
private let historyFilterNameLimit = 80
private let historyFilterLimit = 100
private let messageSearchQueryLimit = 256
private let messageSearchScanLimit = 200
private let messageSearchResultLimit = 50
private let resourceSummaryScanLimit = 1000
private let resourceSummaryRowLimit = 100
private let resourceSummaryParameterLimit = 64
private let resourceSummaryWitnessLimit = 5
private let resourceSummaryBranchLimit = 8
private let resourceSummaryPathLimit = 8192
private let backendErrors: Set<String> = [
    "unsupported_project", "invalid_request", "project_read_failed", "not_found", "project_busy", "project_changed",
    "unlock_failed", "encryption_unavailable", "project_exists", "project_create_failed", "project_created_unavailable",
    "annotation_save_failed", "annotation_save_unconfirmed",
    "replay_invalid_destination", "replay_failed", "replay_timeout",
    "replay_tls_untrusted", "replay_tls_failed", "replay_upstream_failed",
    "workbench_load_failed", "workbench_save_failed", "workbench_save_unconfirmed",
    "scope_load_failed", "scope_save_failed", "scope_save_unconfirmed", "invalid_scope",
    "listener_settings_load_failed", "listener_settings_save_failed", "listener_settings_save_unconfirmed",
    "invalid_listener_settings",
    "organizer_load_failed", "organizer_save_failed", "organizer_save_unconfirmed", "invalid_organizer",
    "evidence_preview_failed", "evidence_save_failed", "evidence_exists", "evidence_changed", "evidence_save_unconfirmed",
    "har_invalid", "har_limit", "har_source_changed", "har_import_failed", "har_import_unconfirmed",
    "api_invalid", "api_limit", "api_source_changed", "api_compare_failed", "api_origin_invalid",
    "passive_review_failed", "review_report_failed",
    "history_filters_failed", "history_filter_name_conflict", "history_filter_limit",
    "history_filter_save_failed", "history_filter_save_unconfirmed",
    "message_search_failed", "resource_summary_failed", "resource_report_failed",
    "ca_unavailable", "ca_invalid", "ca_missing", "ca_export_failed", "ca_exists", "ca_export_unconfirmed",
    "diagnostics_unavailable",
]

private func failure(_ code: String) -> [String: Any] {
    ["ok": false, "error": code]
}

private struct DesktopPreference: Sendable {
    private static let keys: Set<String> = [
        "theme", "locale", "editor-text-size", "table-density", "history-hidden-columns",
        "split-work-area", "split-workspace-body", "split-message-pair", "split-message-area",
        "split-project-search-layout", "split-project-search-pair", "split-comparison-pair",
        "split-resource-analysis-layout", "split-resource-analysis-pair",
        "split-decoder-pair", "split-workbench-pair", "split-workbench-layout", "split-organizer-workspace",
        "split-organizer-main", "split-organizer-pair", "split-activity-split", "split-review-split",
    ]

    let key: String
    let value: String

    init?(_ key: Any?, _ value: Any?) {
        guard let key = key as? String, Self.keys.contains(key), let value = value as? String,
              Self.valueAllowed(value) else { return nil }
        self.key = key
        self.value = value
    }

    private static func valueAllowed(_ value: String) -> Bool {
        value.utf8.count <= 256 && value.utf8.allSatisfy { (0x20...0x7e).contains($0) }
    }

    private static func storageKey(_ key: String) -> String {
        "wiresift-desktop-\(key)"
    }

    static func snapshot() -> [String: String] {
        let defaults = UserDefaults.standard
        return Dictionary(uniqueKeysWithValues: keys.compactMap { key -> (String, String)? in
            guard let value = defaults.object(forKey: storageKey(key)) as? String, valueAllowed(value) else { return nil }
            return (key, value)
        })
    }

    func save() -> Bool {
        let defaults = UserDefaults.standard
        let storageKey = Self.storageKey(key)
        defaults.set(value, forKey: storageKey)
        return defaults.object(forKey: storageKey) as? String == value
    }
}

private func passiveReviewReply(_ result: [String: Any]) -> [String: Any] {
    let failed = failure("passive_review_failed")
    func integer(_ value: Any?, in bounds: ClosedRange<Int>) -> Int? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              bounds.contains(number.intValue), number.doubleValue == Double(number.intValue) else { return nil }
        return number.intValue
    }
    guard Set(result.keys) == ["ok", "version", "scanned", "skipped", "limited", "findings"],
          let ok = result["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), ok.boolValue,
          integer(result["version"], in: 1...1) == 1,
          let scanned = integer(result["scanned"], in: 0...200),
          integer(result["skipped"], in: 0...(200 - scanned)) != nil,
          let limited = result["limited"] as? NSNumber, CFGetTypeID(limited) == CFBooleanGetTypeID(),
          let findings = result["findings"] as? [[String: Any]], findings.count <= 4 * scanned else { return failed }

    var exchanges = Set<String>()
    var seen = Set<String>()
    for row in findings {
        guard Set(row.keys) == ["exchangeId", "rule", "occurrences", "source"],
              let exchange = Request.identifier(row["exchangeId"]),
              let name = row["rule"] as? String, let rule = Request.ReviewRule(rawValue: name),
              let source = row["source"] as? String, Request.HistorySource(rawValue: source) != nil else { return failed }
        guard integer(row["occurrences"], in: 1...rule.occurrenceLimit) != nil,
              seen.insert("\(exchange)/\(name)").inserted else { return failed }
        exchanges.insert(exchange)
    }
    return exchanges.count <= scanned ? result : failed
}

private func diagnosticReply(_ result: [String: Any]) -> [String: Any] {
    let unavailable = failure("diagnostics_unavailable")
    guard let flag = result["ok"] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else {
        return unavailable
    }
    if !flag.boolValue {
        return Set(result.keys) == ["ok", "error"] && result["error"] as? String == "invalid_request"
            ? failure("invalid_request") : unavailable
    }
    guard Set(result.keys) == ["ok", "events"], let rows = result["events"] as? [[String: Any]], rows.count <= 512 else {
        return unavailable
    }
    // Expose only fixed code/module/severity tuples and opaque identifiers.
    let events = [
        "proxy_started": ("proxy", "info"), "proxy_bind_failed": ("proxy", "error"),
        "proxy_config_invalid": ("proxy", "warning"), "proxy_network_failed": ("proxy", "warning"),
        "tls_verification_failed": ("tls", "warning"), "writer_failed": ("storage", "error"),
        "relay_started": ("relay", "info"), "relay_bind_failed": ("relay", "error"),
        "relay_config_invalid": ("relay", "warning"), "relay_network_failed": ("relay", "warning"),
        "listener_dropped": ("capture", "warning"), "queue_dropped": ("capture", "warning"),
        "capture_stopped": ("capture", "info"),
        "diagnostic_details_dropped": ("capture", "warning"),
    ]
    let timestamp = ISO8601DateFormatter()
    timestamp.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    for row in rows {
        let keys = Set(row.keys)
        guard keys == ["timeUtc", "event", "module", "severity", "session", "count"] ||
              keys == ["timeUtc", "event", "module", "severity", "session", "count", "detail"],
              let code = row["event"] as? String, let (module, severity) = events[code],
              row["module"] as? String == module, row["severity"] as? String == severity,
              let time = row["timeUtc"] as? String, time.utf8.count == 24,
              let date = timestamp.date(from: time), timestamp.string(from: date) == time,
              Request.identifier(row["count"]) != nil else { return unavailable }
        if !(row["session"] is NSNull) {
            guard let session = row["session"] as? String, session.utf8.count == 36,
                  let id = UUID(uuidString: session), id.uuidString.lowercased() == session else { return unavailable }
        }
        if let rawDetail = row["detail"] {
            guard let detail = rawDetail as? [String: Any],
                  Set(detail.keys) == ["code", "stage", "host", "reason"] else { return unavailable }
            for key in ["code", "stage", "host", "reason"] {
                if detail[key] is NSNull { continue }
                guard let value = detail[key] as? String, !value.isEmpty,
                      value.utf8.count <= (key == "host" ? 255 : key == "reason" ? 256 : 64),
                      value.utf8.allSatisfy({ byte in
                          key == "host" ? ((48...57).contains(byte) || (65...90).contains(byte) ||
                                           (97...122).contains(byte) || [46, 58, 91, 93, 45].contains(byte))
                                        : ((97...122).contains(byte) || (48...57).contains(byte) || byte == 95)
                      }) else { return unavailable }
            }
        }
    }
    return result
}

private struct Request: Sendable {
    enum HistorySource: String, Sendable {
        case recorded, har
    }

    enum MessageSearchLocation: String, Sendable {
        case all, requestHeaders, requestBody, responseHeaders, responseBody, notes
    }

    struct ResourceBranch: Sendable {
        enum Kind: String, Sendable {
            case origin, directory, path
        }

        private static let keys: Set<String> = ["kind", "origin", "path"]

        let kind: Kind
        let origin: String
        let path: String

        var fields: [String: String] { ["kind": kind.rawValue, "origin": origin, "path": path] }
        var receiptFields: [String] { [kind.rawValue, origin, path] }

        private var rawIdentity: Data { Data(receiptFields.joined(separator: "\n").utf8) }

        private init?(_ fields: [String: Any]) {
            guard let kindName = fields["kind"] as? String, let kind = Kind(rawValue: kindName),
                  let origin = fields["origin"] as? String, (1...512).contains(origin.utf8.count),
                  origin.utf8.allSatisfy({ (0x21...0x7e).contains($0) }),
                  let path = fields["path"] as? String, path.utf8.count <= resourceSummaryPathLimit,
                  !path.utf8.contains(0x20), !path.utf8.contains(0x3f), !path.utf8.contains(0x23),
                  Self.noControls(path) else { return nil }
            if kind == .origin {
                guard path.isEmpty else { return nil }
            } else {
                guard path.utf8.first == 0x2f, kind != .directory || path.utf8.last == 0x2f else { return nil }
            }
            self.kind = kind
            self.origin = origin
            self.path = path
        }

        static func parse(_ fields: [String: Any]) -> [ResourceBranch]? {
            guard let primary = ResourceBranch(fields) else { return nil }
            guard let additional = fields["additionalBranches"] else { return [primary] }
            guard let values = additional as? [[String: Any]],
                  (1..<resourceSummaryBranchLimit).contains(values.count) else { return nil }

            var branches = [primary]
            var seen = Set([primary.rawIdentity])
            var pathBytes = primary.path.utf8.count
            for value in values {
                guard Set(value.keys) == keys, let branch = ResourceBranch(value),
                      seen.insert(branch.rawIdentity).inserted else { return nil }
                pathBytes += branch.path.utf8.count
                guard pathBytes <= resourceSummaryPathLimit else { return nil }
                branches.append(branch)
            }
            return branches
        }

        static func noControls(_ text: String) -> Bool {
            !text.unicodeScalars.contains { $0.value < 0x20 || (0x7f...0x9f).contains($0.value) }
        }
    }

    enum ReviewRule: String, Sendable {
        case cookieSecure = "cookie_secure_missing"
        case cookieSameSite = "cookie_samesite_none_insecure"
        case hsts = "hsts_missing"
        case nosniff = "nosniff_missing"

        var occurrenceLimit: Int { self == .cookieSecure || self == .cookieSameSite ? 8192 : 1 }
    }

    enum Action: String, Sendable {
        case open, create, createTemporary, projectEncryptedCopy, history, resources, message, messageHead, messageChunk, annotate, replay, cancelReplay
        case setLocale, setPreference
        case captureStart, captureStatus, captureStop, browserOpen
        case workbenchLoad, workbenchSave, scopeLoad, scopeSave
        case listenerSettingsLoad, listenerSettingsSave
        case organizerLoad, organizerSave
        case evidencePreview, evidenceSave
        case resourceReportPreview, resourceReportSave
        case harPreview, harImport
        case apiCompare, passiveReview, reviewReportPreview, reviewReportSave
        case historyFilters, historyFilterSave, historyFilterDelete, searchMessages, resourceSummary
        case caStatus, caEnsure, caExport
        case diagnostics

        var selectsProject: Bool { self == .open || self == .create || self == .createTemporary }
        var updatesProject: Bool { self == .annotate || workspaceWriteUnconfirmed != nil }
        var exportsReport: Bool { self == .evidenceSave || self == .reviewReportSave || self == .resourceReportSave }
        var managesCA: Bool { self == .caStatus || self == .caEnsure || self == .caExport }
        var usesResourceReport: Bool { self == .resourceReportPreview || self == .resourceReportSave }
        var usesListenerSettings: Bool { self == .listenerSettingsLoad || self == .listenerSettingsSave }

        var publicationUnconfirmed: String? {
            if self == .projectEncryptedCopy { return "project_copy_unconfirmed" }
            if self == .caExport { return "ca_export_unconfirmed" }
            return exportsReport ? "evidence_save_unconfirmed" : nil
        }

        var workspaceWriteUnconfirmed: String? {
            switch self {
            case .workbenchSave: return "workbench_save_unconfirmed"
            case .scopeSave: return "scope_save_unconfirmed"
            case .listenerSettingsSave: return "listener_settings_save_unconfirmed"
            case .organizerSave: return "organizer_save_unconfirmed"
            case .harImport: return "har_import_unconfirmed"
            case .historyFilterSave, .historyFilterDelete: return "history_filter_save_unconfirmed"
            default: return nil
            }
        }

        var captureAction: DesktopCaptureProcess.Action? { .init(rawValue: rawValue) }
    }

    let action: Action
    var query: String?
    var before: String?
    var after: String?
    var through: String?
    var id: String?
    var messageSide: String?
    var chunkOffset: Int?
    var chunkLimit: Int?
    var locale: String?
    var preference: DesktopPreference?
    var note: String?
    var bookmarked: Bool?
    var captureListeners: [DesktopCaptureListener] = []
    var listenerIndex: Int?
    var attempt: String?
    var snapshot: String?
    var scope: String?
    var listenerSettings: String?
    var organizer: String?
    var scopeOnly: Bool?
    var reviewRule: ReviewRule?
    var reviewExchange: String?
    var evidenceFormat: String?
    var evidenceDigest: String?
    var reportReceipt: String?
    var harDigest: String?
    var harEntries: [Int]?
    var apiChoose = false
    var apiOrigin: String?
    var apiPrefix: String?
    var statusClass: Int?
    var bookmarkedOnly: Bool?
    var historySource: HistorySource?
    var filterName: String?
    var searchLocation: MessageSearchLocation?
    var caseSensitive: Bool?
    var resourceBranches: [ResourceBranch] = []
    private var replayFields: [String: String] = [:]
    private var replayHeaders: [[String]]?

    init(action: Action) {
        self.action = action
    }

    init?(_ body: Any) {
        guard let fields = body as? [String: Any],
              let name = fields["action"] as? String, let action = Action(rawValue: name) else { return nil }
        self.action = action
        let keys = Set(fields.keys)
        switch action {
        case .open, .create, .createTemporary, .harPreview, .projectEncryptedCopy, .setLocale:
            guard keys.isSubset(of: ["action", "locale"]), action != .setLocale || keys.contains("locale") else { return nil }
            if let value = fields["locale"] {
                guard let locale = value as? String, ["en", "pl", "de", "fr", "pt-BR"].contains(locale) else { return nil }
                self.locale = locale
            }
        case .setPreference:
            guard keys == ["action", "key", "value"],
                  let preference = DesktopPreference(fields["key"], fields["value"]) else { return nil }
            self.preference = preference
        case .history, .resources:
            let allowed: Set<String> = action == .history
                ? ["action", "query", "before", "after", "through", "scopeOnly", "statusClass", "bookmarkedOnly", "source"]
                : ["action", "before", "scopeOnly"]
            guard keys.isSubset(of: allowed) else { return nil }
            if let value = fields["query"] {
                guard let query = value as? String, query.unicodeScalars.count <= historyFilterQueryLimit,
                      !query.utf8.contains(0) else { return nil }
                self.query = query
            }
            if let value = fields["before"], !(value is NSNull) {
                guard let before = Self.identifier(value) else { return nil }
                self.before = before
            }
            if action == .history {
                if let value = fields["after"] {
                    guard let after = Self.identifier(value) else { return nil }
                    self.after = after
                }
                if let value = fields["through"] {
                    guard let through = Self.identifier(value) else { return nil }
                    self.through = through
                }
                guard before == nil || after == nil else { return nil }
            }
            if let value = fields["scopeOnly"] {
                guard let flag = value as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return nil }
                self.scopeOnly = flag.boolValue
            }
            if let value = fields["statusClass"], !(value is NSNull) {
                guard let status = Self.historyStatus(value) else { return nil }
                statusClass = status
            }
            if let value = fields["bookmarkedOnly"] {
                guard let flag = value as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return nil }
                bookmarkedOnly = flag.boolValue
            }
            if let value = fields["source"] {
                guard let name = value as? String, let source = HistorySource(rawValue: name) else { return nil }
                historySource = source
            }
        case .searchMessages:
            let required: Set<String> = ["action", "query", "location", "caseSensitive", "scopeOnly"]
            guard keys == required || keys == required.union(["before"]),
                  let query = fields["query"] as? String, query.utf8.count <= messageSearchQueryLimit,
                  !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !query.utf8.contains(0),
                  let name = fields["location"] as? String, let location = MessageSearchLocation(rawValue: name),
                  let caseSensitive = fields["caseSensitive"] as? NSNumber, CFGetTypeID(caseSensitive) == CFBooleanGetTypeID(),
                  let scopeOnly = fields["scopeOnly"] as? NSNumber, CFGetTypeID(scopeOnly) == CFBooleanGetTypeID() else { return nil }
            if let value = fields["before"] {
                guard let before = Self.identifier(value) else { return nil }
                self.before = before
            }
            self.query = query
            searchLocation = location
            self.caseSensitive = caseSensitive.boolValue
            self.scopeOnly = scopeOnly.boolValue
        case .resourceSummary, .resourceReportPreview, .resourceReportSave:
            var required: Set<String> = ["action", "kind", "origin", "path", "scopeOnly"]
            if action.usesResourceReport { required.insert("format") }
            if action.exportsReport { required.formUnion(["digest", "receipt"]) }
            var allowed = required.union(["additionalBranches"])
            if action.exportsReport { allowed.insert("locale") }
            guard required.isSubset(of: keys), keys.isSubset(of: allowed),
                  let branches = ResourceBranch.parse(fields),
                  let scopeOnly = fields["scopeOnly"] as? NSNumber, CFGetTypeID(scopeOnly) == CFBooleanGetTypeID() else {
                return nil
            }
            resourceBranches = branches
            self.scopeOnly = scopeOnly.boolValue
            if action.usesResourceReport {
                guard let format = fields["format"] as? String, ["html", "json"].contains(format) else { return nil }
                evidenceFormat = format
            }
            if action.exportsReport {
                guard let digest = Self.digest(fields["digest"]),
                      let receipt = Self.digest(fields["receipt"]) else { return nil }
                evidenceDigest = digest
                reportReceipt = receipt
                if let value = fields["locale"] {
                    guard let locale = value as? String, ["en", "pl", "de", "fr", "pt-BR"].contains(locale) else { return nil }
                    self.locale = locale
                }
            }
        case .message:
            guard keys == ["action", "id"], let id = Self.identifier(fields["id"]) else { return nil }
            self.id = id
        case .messageHead:
            guard keys == ["action", "id", "side"], let id = Self.identifier(fields["id"]),
                  let side = fields["side"] as? String, ["request", "response"].contains(side) else { return nil }
            self.id = id
            messageSide = side
        case .messageChunk:
            guard keys == ["action", "id", "side", "offset", "limit"],
                  let id = Self.identifier(fields["id"]),
                  let side = fields["side"] as? String, ["request", "response"].contains(side),
                  let offset = Self.integer(fields["offset"], in: 0...9_007_199_254_740_991),
                  let limit = Self.integer(fields["limit"], in: 1...32_768) else { return nil }
            self.id = id
            messageSide = side
            chunkOffset = offset
            chunkLimit = limit
        case .annotate:
            guard keys == ["action", "id", "note", "bookmarked"], let id = Self.identifier(fields["id"]),
                  let note = fields["note"] as? String, note.utf8.count <= noteLimit * 4,
                  note.unicodeScalars.count <= noteLimit, !note.utf8.contains(0),
                  let flag = fields["bookmarked"] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return nil }
            self.id = id
            self.note = note
            self.bookmarked = flag.boolValue
        case .replay:
            let names = ["origin", "method", "path", "contentType", "bodyBase64"]
            let required = Set(["action", "id"] + names)
            guard required.isSubset(of: keys), keys.isSubset(of: required.union(["attempt", "headers"])),
                  let id = Self.identifier(fields["id"]) else { return nil }
            self.id = id
            if let value = fields["attempt"] {
                guard let attempt = Self.identifier(value) else { return nil }
                self.attempt = attempt
            }
            for name in names {
                guard let value = fields[name] as? String, value.utf8.count <= replayCommandLimit else { return nil }
                self.replayFields[name] = value
            }
            if let value = fields["headers"] {
                guard let rows = value as? [[String]], rows.count <= 64,
                      rows.allSatisfy({ row in
                          row.count == 2 && !row[0].isEmpty && row[0].utf8.count <= 256 && row[1].utf8.count <= 8192
                      }) else { return nil }
                self.replayHeaders = rows
            }
        case .cancelReplay:
            guard keys == ["action", "attempt"], let attempt = Self.identifier(fields["attempt"]) else { return nil }
            self.attempt = attempt
        case .workbenchLoad, .scopeLoad, .listenerSettingsLoad, .organizerLoad, .caStatus, .caEnsure, .caExport:
            guard keys == ["action"] else { return nil }
        case .workbenchSave:
            guard keys == ["action", "snapshot"], let snapshot = fields["snapshot"] as? String,
                  !snapshot.isEmpty, snapshot.utf8.count <= workspaceDocumentLimit else { return nil }
            self.snapshot = snapshot
        case .scopeSave:
            guard keys == ["action", "scope"], let scope = fields["scope"] as? String,
                  scope.utf8.count <= scopeSnapshotLimit else { return nil }
            self.scope = scope
        case .listenerSettingsSave:
            guard keys == ["action", "settings"], let settings = fields["settings"] as? String,
                  settings.utf8.count <= listenerSettingsLimit else { return nil }
            listenerSettings = settings
        case .organizerSave:
            guard keys == ["action", "organizer"], let organizer = fields["organizer"] as? String,
                  !organizer.isEmpty, organizer.utf8.count <= workspaceDocumentLimit else { return nil }
            self.organizer = organizer
        case .evidencePreview, .evidenceSave:
            var required: Set<String> = ["action", "id", "format"]
            if action == .evidenceSave { required.insert("digest") }
            let allowed = action == .evidenceSave ? required.union(["locale"]) : required
            guard required.isSubset(of: keys), keys.isSubset(of: allowed),
                  let id = Self.identifier(fields["id"]), let format = fields["format"] as? String,
                  ["har", "json"].contains(format) else { return nil }
            self.id = id
            evidenceFormat = format
            if action == .evidenceSave {
                guard let digest = Self.digest(fields["digest"]) else { return nil }
                evidenceDigest = digest
                if let value = fields["locale"] {
                    guard let locale = value as? String, ["en", "pl", "de", "fr", "pt-BR"].contains(locale) else { return nil }
                    self.locale = locale
                }
            }
        case .harImport:
            guard keys == ["action", "digest", "entries"],
                  let digest = Self.digest(fields["digest"]),
                  let values = fields["entries"] as? [NSNumber], !values.isEmpty,
                  values.count <= harEntryLimit else { return nil }
            var entries = Set<Int>()
            for value in values {
                let index = value.intValue
                guard CFGetTypeID(value) != CFBooleanGetTypeID(), (1...harEntryLimit).contains(index),
                      value.doubleValue == Double(index), entries.insert(index).inserted else { return nil }
            }
            harDigest = digest
            harEntries = entries.sorted()
        case .apiCompare:
            let required: Set<String> = ["action", "choose", "origin", "prefix"]
            guard required.isSubset(of: keys), keys.isSubset(of: required.union(["locale"])),
                  let choice = fields["choose"] as? NSNumber, CFGetTypeID(choice) == CFBooleanGetTypeID(),
                  let origin = fields["origin"] as? String, origin.utf8.count <= 1024, !origin.utf8.contains(0),
                  let prefix = fields["prefix"] as? String, prefix.utf8.count <= 1024, !prefix.utf8.contains(0) else {
                return nil
            }
            apiChoose = choice.boolValue
            apiOrigin = origin
            apiPrefix = prefix
            if let value = fields["locale"] {
                guard let locale = value as? String, ["en", "pl", "de", "fr", "pt-BR"].contains(locale) else { return nil }
                self.locale = locale
            }
        case .passiveReview:
            guard keys == ["action", "scopeOnly"],
                  let flag = fields["scopeOnly"] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return nil }
            scopeOnly = flag.boolValue
        case .reviewReportPreview, .reviewReportSave:
            var required: Set<String> = ["action", "scopeOnly", "rule", "exchangeId"]
            if action.exportsReport { required.insert("digest") }
            let allowed = action.exportsReport ? required.union(["locale"]) : required
            guard required.isSubset(of: keys), keys.isSubset(of: allowed),
                  let flag = fields["scopeOnly"] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return nil }
            scopeOnly = flag.boolValue
            if !(fields["rule"] is NSNull) {
                guard let name = fields["rule"] as? String, let rule = ReviewRule(rawValue: name) else { return nil }
                reviewRule = rule
            }
            if !(fields["exchangeId"] is NSNull) {
                guard reviewRule != nil, let exchange = Self.identifier(fields["exchangeId"]) else { return nil }
                reviewExchange = exchange
            }
            if action.exportsReport {
                guard let digest = Self.digest(fields["digest"]) else { return nil }
                evidenceDigest = digest
                if let value = fields["locale"] {
                    guard let locale = value as? String, ["en", "pl", "de", "fr", "pt-BR"].contains(locale) else { return nil }
                    self.locale = locale
                }
            }
        case .historyFilters, .diagnostics:
            guard keys == ["action"] else { return nil }
        case .historyFilterSave:
            guard keys == ["action", "name", "query", "statusClass", "bookmarkedOnly"],
                  let name = fields["name"] as? String, !name.isEmpty, name.unicodeScalars.count <= historyFilterNameLimit,
                  !name.utf8.contains(0), let query = fields["query"] as? String,
                  query.unicodeScalars.count <= historyFilterQueryLimit, !query.utf8.contains(0),
                  let flag = fields["bookmarkedOnly"] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return nil }
            if !(fields["statusClass"] is NSNull) {
                guard let status = Self.historyStatus(fields["statusClass"]) else { return nil }
                statusClass = status
            }
            filterName = name
            self.query = query
            bookmarkedOnly = flag.boolValue
        case .historyFilterDelete:
            guard keys == ["action", "id"], let id = Self.identifier(fields["id"]) else { return nil }
            self.id = id
        case .captureStart:
            let required: Set<String> = ["action", "bindHost", "port"]
            guard keys == required || keys == required.union(["additionalListeners"]),
                  let first = DesktopCaptureListener(bindHost: fields["bindHost"], port: fields["port"]) else { return nil }
            captureListeners = [first]
            if let value = fields["additionalListeners"] {
                guard let extra = value as? [[String: Any]], (1...7).contains(extra.count) else { return nil }
                for fields in extra {
                    guard Set(fields.keys) == ["bindHost", "port"],
                          let listener = DesktopCaptureListener(bindHost: fields["bindHost"], port: fields["port"]) else { return nil }
                    captureListeners.append(listener)
                }
            }
            let fixedPorts = captureListeners.map(\.port).filter { $0 != 0 }
            guard Set(fixedPorts).count == fixedPorts.count else { return nil }
        case .captureStatus, .captureStop:
            guard keys == ["action"] else { return nil }
        case .browserOpen:
            guard keys == ["action", "listenerIndex"], let index = Self.integer(fields["listenerIndex"], in: 0...7) else {
                return nil
            }
            listenerIndex = index
        }
    }

    static func identifier(_ value: Any?) -> String? {
        guard let value = value as? String, value.utf8.count <= 19,
              let number = Int64(value), number > 0, String(number) == value else { return nil }
        return value
    }

    static func historyStatus(_ value: Any?) -> Int? {
        integer(value, in: 1...5)
    }

    private static func integer(_ value: Any?, in bounds: ClosedRange<Int>) -> Int? {
        guard let value = value as? NSNumber, CFGetTypeID(value) != CFBooleanGetTypeID(),
              bounds.contains(value.intValue), value.doubleValue == Double(value.intValue) else { return nil }
        return value.intValue
    }

    static func digest(_ value: Any?) -> String? {
        guard let value = value as? String, value.utf8.count == 64,
              value.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        return value
    }

    func acceptsHistoryPage(_ result: [String: Any]) -> Bool {
        guard Set(result.keys) == ["ok", "project", "rows", "nextBefore"],
              let name = result["project"] as? String, !name.isEmpty,
              let rows = result["rows"] as? [[String: Any]],
              result["nextBefore"] is NSNull || Self.identifier(result["nextBefore"]) != nil else { return false }
        return rows.allSatisfy { row in
            guard let name = row["source"] as? String, let source = HistorySource(rawValue: name) else { return false }
            return historySource == nil || historySource == source
        }
    }

    static func acceptsResourcePage(_ result: [String: Any]) -> Bool {
        guard Set(result.keys) == ["ok", "project", "rows", "nextBefore", "omittedCount"],
              let name = result["project"] as? String, !name.isEmpty,
              let rows = result["rows"] as? [[String: Any]], rows.count <= 200,
              integer(result["omittedCount"], in: 0...(200 - rows.count)) != nil,
              result["nextBefore"] is NSNull || identifier(result["nextBefore"]) != nil else { return false }
        return true
    }

    func acceptsMessageSearchPage(_ result: [String: Any]) -> Bool {
        guard Set(result.keys) == ["ok", "rows", "nextBefore", "scanned", "incomplete"],
              let ok = result["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), ok.boolValue,
              let location = searchLocation,
              let scanned = Self.integer(result["scanned"], in: 0...messageSearchScanLimit),
              Self.integer(result["incomplete"], in: 0...scanned) != nil,
              let rows = result["rows"] as? [[String: Any]],
              rows.count <= min(messageSearchResultLimit, scanned) else { return false }

        let boundary = before.flatMap { Int64($0) }
        var previous = boundary
        for row in rows {
            guard Set(row.keys) == ["id", "method", "url", "status", "fields"],
                  let id = Self.identifier(row["id"]), let number = Int64(id),
                  previous.map({ number < $0 }) ?? true,
                  let method = row["method"] as? String, method.unicodeScalars.count <= 80,
                  let url = row["url"] as? String, url.unicodeScalars.count <= 1024,
                  Self.integer(row["status"], in: 100...599) != nil,
                  let fields = row["fields"] as? [String], (1...5).contains(fields.count),
                  Set(fields).count == fields.count,
                  fields.allSatisfy({ field in
                      guard let matched = MessageSearchLocation(rawValue: field), matched != .all else { return false }
                      return location == .all || matched == location
                  }) else { return false }
            previous = number
        }
        if result["nextBefore"] is NSNull { return true }
        guard scanned == messageSearchScanLimit || rows.count == messageSearchResultLimit,
              let cursor = Self.identifier(result["nextBefore"]), let number = Int64(cursor),
              boundary.map({ number < $0 }) ?? true else { return false }
        return previous.map({ number <= $0 }) ?? true
    }

    func acceptsResourceSummary(_ result: [String: Any]) -> Bool {
        guard !resourceBranches.isEmpty,
              Set(result.keys) == ["ok", "scanned", "matched", "incomplete", "limited", "urlsWithParameters",
                                   "urlsWithoutParameters", "urlsUnknown", "urls", "parameters", "parametersOmitted",
                                   "urlsOmitted"],
              let ok = result["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), ok.boolValue,
              let scanned = Self.integer(result["scanned"], in: 0...resourceSummaryScanLimit),
              let matched = Self.integer(result["matched"], in: 0...scanned),
              Self.integer(result["incomplete"], in: 0...matched) != nil,
              let limited = result["limited"] as? NSNumber, CFGetTypeID(limited) == CFBooleanGetTypeID(),
              !limited.boolValue || scanned == resourceSummaryScanLimit,
              let withParameters = Self.integer(result["urlsWithParameters"], in: 0...matched),
              let withoutParameters = Self.integer(result["urlsWithoutParameters"], in: 0...matched),
              let unknown = Self.integer(result["urlsUnknown"], in: 0...matched) else { return false }
        let total = withParameters + withoutParameters + unknown
        guard total <= matched, let urls = result["urls"] as? [[String: Any]],
              urls.count == min(total, resourceSummaryRowLimit),
              Self.integer(result["urlsOmitted"], in: 0...total) == total - urls.count,
              let parameters = result["parameters"] as? [[String: Any]], parameters.count <= resourceSummaryParameterLimit,
              let omitted = Self.integer(result["parametersOmitted"], in: 0...(matched * resourceSummaryParameterLimit)),
              omitted == 0 || parameters.count == resourceSummaryParameterLimit else { return false }

        let multiple = resourceBranches.count > 1
        let origins = Set(resourceBranches.map(\.origin))
        let witnessKeys: Set<String> = multiple ? ["id", "path", "origin"] : ["id", "path"]
        let urlKeys = witnessKeys.union(["state"])
        func witnessID(_ row: [String: Any]) -> String? {
            guard let id = Self.identifier(row["id"]), let path = row["path"] as? String,
                  path.utf8.first == 0x2f, path.utf8.count <= 512,
                  !path.utf8.contains(0x3f), !path.utf8.contains(0x23), !path.utf8.contains(0x20),
                  ResourceBranch.noControls(path) else { return nil }
            if multiple {
                guard let origin = row["origin"] as? String, origins.contains(origin),
                      origin.utf8.count + path.utf8.count <= 512 else { return nil }
            }
            return id
        }

        var counts = ["with": withParameters, "without": withoutParameters, "unknown": unknown]
        var ids = Set<String>()
        for row in urls {
            guard Set(row.keys) == urlKeys, let id = witnessID(row), ids.insert(id).inserted,
                  let state = row["state"] as? String, let count = counts[state], count > 0 else { return false }
            counts[state] = count - 1
        }

        var parameterNames: [String: Set<Data>] = [:]
        for row in parameters {
            guard Set(row.keys) == ["name", "source", "count", "witnesses"],
                  let name = row["name"] as? String, (1...128).contains(name.unicodeScalars.count),
                  ResourceBranch.noControls(name),
                  let source = row["source"] as? String, source == "query" || source == "form",
                  parameterNames[source, default: []].insert(Data(name.utf8)).inserted,
                  let count = Self.integer(row["count"], in: 0...withParameters), count > 0,
                  let witnesses = row["witnesses"] as? [[String: Any]],
                  witnesses.count == min(count, resourceSummaryWitnessLimit) else { return false }
            var witnessesSeen = Set<String>()
            for witness in witnesses {
                guard Set(witness.keys) == witnessKeys, let id = witnessID(witness),
                      witnessesSeen.insert(id).inserted else { return false }
            }
        }
        return true
    }

    private static func sha256Hex(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func resourceReportReceipt(stamp: String, format: String, digest: String) -> String? {
        guard let primary = resourceBranches.first, let scopeOnly else { return nil }
        let scope = scopeOnly ? "1" : "0"
        let fields = resourceBranches.count == 1
            ? ["wiresift-resource-report-v1", stamp] + primary.receiptFields + [scope, format, digest]
            : ["wiresift-resource-report-v2", stamp, scope, String(resourceBranches.count)]
              + resourceBranches.flatMap(\.receiptFields) + [format, digest]
        return Self.sha256Hex(fields.joined(separator: "\n"))
    }

    func matchesResourceReportSave(stamp: String) -> Bool {
        guard action == .resourceReportSave, let format = evidenceFormat,
              let digest = evidenceDigest, let receipt = reportReceipt else { return false }
        return receipt == resourceReportReceipt(stamp: stamp, format: format, digest: digest)
    }

    func acceptsResourceReport(_ result: [String: Any], stamp: String?) -> Bool {
        guard action.usesResourceReport, let ok = result["ok"] as? NSNumber,
              CFGetTypeID(ok) == CFBooleanGetTypeID(), ok.boolValue,
              let format = result["format"] as? String, format == evidenceFormat,
              let digest = Self.digest(result["digest"]) else { return false }
        if action.exportsReport {
            return Set(result.keys) == ["ok", "format", "digest"] && digest == evidenceDigest
        }
        guard Set(result.keys) == ["ok", "format", "document", "digest", "receipt"],
              let document = result["document"] as? String, !document.isEmpty,
              document.utf8.count <= resourceReportDocumentLimit, !document.utf8.contains(0),
              let stamp, let receipt = Self.digest(result["receipt"]) else { return false }
        return Self.sha256Hex(document) == digest
            && receipt == resourceReportReceipt(stamp: stamp, format: format, digest: digest)
    }

    func commandData(passphrase: String?, destination: URL? = nil, copyPassphrase: String? = nil, importSource: URL? = nil,
                     readDigest: String? = nil, liveSettings: String? = nil) throws -> Data {
        var fields: [String: Any] = ["action": action.rawValue]
        if let query { fields["query"] = query }
        if let before { fields["before"] = before }
        if let after { fields["after"] = after }
        if let through { fields["through"] = through }
        if let id { fields["id"] = id }
        if let messageSide { fields["side"] = messageSide }
        if let chunkOffset { fields["offset"] = chunkOffset }
        if let chunkLimit { fields["limit"] = chunkLimit }
        if let note { fields["note"] = note }
        if let bookmarked { fields["bookmarked"] = bookmarked }
        if let snapshot { fields["snapshot"] = snapshot }
        if let scope { fields["scope"] = scope }
        if let listenerSettings { fields["settings"] = listenerSettings }
        if let organizer { fields["organizer"] = organizer }
        if let scopeOnly { fields["scopeOnly"] = scopeOnly }
        if let searchLocation { fields["location"] = searchLocation.rawValue }
        if let caseSensitive { fields["caseSensitive"] = caseSensitive }
        if let primary = resourceBranches.first {
            fields.merge(primary.fields) { _, value in value }
            if resourceBranches.count > 1 {
                fields["additionalBranches"] = resourceBranches.dropFirst().map(\.fields)
            }
        }
        if action == .reviewReportPreview || action == .reviewReportSave {
            fields["rule"] = reviewRule?.rawValue as Any? ?? NSNull()
            fields["exchangeId"] = reviewExchange as Any? ?? NSNull()
        }
        if let statusClass { fields["statusClass"] = statusClass }
        else if action == .historyFilterSave { fields["statusClass"] = NSNull() }
        if let bookmarkedOnly { fields["bookmarkedOnly"] = bookmarkedOnly }
        if let historySource { fields["source"] = historySource.rawValue }
        if let filterName { fields["name"] = filterName }
        if let evidenceFormat { fields["format"] = evidenceFormat }
        if let evidenceDigest { fields["digest"] = evidenceDigest }
        if let reportReceipt { fields["receipt"] = reportReceipt }
        if let destination { fields["_destination"] = destination.path }
        if let harDigest { fields["digest"] = harDigest }
        if let harEntries { fields["entries"] = harEntries }
        if let apiOrigin { fields["origin"] = apiOrigin }
        if let apiPrefix { fields["prefix"] = apiPrefix }
        if let importSource { fields["_source"] = importSource.path }
        if let readDigest { fields["_digest"] = readDigest }
        for (name, value) in replayFields { fields[name] = value }
        if let replayHeaders { fields["headers"] = replayHeaders }
        if action == .replay, let liveSettings { fields["_liveSettings"] = liveSettings }
        if let passphrase { fields["_passphrase"] = passphrase }
        if action == .projectEncryptedCopy, let copyPassphrase { fields["_copyPassphrase"] = copyPassphrase }
        return try JSONSerialization.data(withJSONObject: fields, options: [.withoutEscapingSlashes])
    }
}

private final class ProjectCommand: @unchecked Sendable {
    enum Outcome: Sendable {
        case response(Data)
        case failed
        case timedOut
        case cancelled
    }

    private enum State { case pending, running, cancelled, finished }

    private let process = Process()
    private let lock = NSLock()
    private var state = State.pending
    private let input = Pipe()
    private let output = Pipe()
    private let request: Request
    private let destination: URL?
    private let importSource: URL?
    private let readDigest: String?
    private let liveSettings: String?
    private var passphrase: String?
    private var copyPassphrase: String?
    var publicationUnconfirmed: String? { request.action.publicationUnconfirmed }
    var shouldFinishBeforeQuit: Bool {
        request.action == .caEnsure || request.action.workspaceWriteUnconfirmed != nil || publicationUnconfirmed != nil
    }

    init(runtime: URL, project: URL?, stamp: String?, request: Request, passphrase: String?, destination: URL?,
         copyPassphrase: String?, importSource: URL?, readDigest: String?, liveSettings: String?) {
        self.request = request
        self.passphrase = passphrase
        self.destination = destination
        self.copyPassphrase = copyPassphrase
        self.importSource = importSource
        self.readDigest = readDigest
        self.liveSettings = liveSettings
        process.executableURL = runtime
        let option: String
        switch request.action {
        case .create: option = "--desktop-project-create"
        case .projectEncryptedCopy: option = "--desktop-project-encrypted-copy"
        case .annotate: option = "--desktop-project-annotate"
        case .replay: option = liveSettings == nil ? "--desktop-project-replay" : "--desktop-project-replay-live"
        case .workbenchSave: option = "--desktop-project-workbench-save"
        case .scopeSave: option = "--desktop-project-scope-save"
        case .listenerSettingsSave: option = "--desktop-project-listener-settings-save"
        case .organizerSave: option = "--desktop-project-organizer-save"
        case .caEnsure: option = "--desktop-project-ca-ensure"
        case .caExport: option = "--desktop-project-ca-export"
        case .evidenceSave, .reviewReportSave, .resourceReportSave: option = "--desktop-project-evidence-save"
        case .harImport: option = "--desktop-project-har-import"
        case .historyFilterSave, .historyFilterDelete: option = "--desktop-project-history-filter"
        default: option = "--desktop-project-read"
        }
        process.arguments = [option] + (project.map { [$0.path] + (stamp.map { [$0] } ?? []) } ?? [])
        process.currentDirectoryURL = runtime.deletingLastPathComponent()
        process.environment = ProcessInfo.processInfo.environment.filter { key, _ in
            !key.hasPrefix("PYTHON") && !key.hasPrefix("DYLD_") && !key.hasPrefix("_PYI_")
        }
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
    }

    @discardableResult
    func cancel() -> Bool {
        lock.withLock {
            guard state == .pending || (state == .running && process.isRunning) else { return false }
            state = .cancelled
            terminateChild()
            return true
        }
    }

    func cancelReplay(_ attempt: String) -> Bool {
        request.action == .replay && request.attempt == attempt && cancel()
    }

    private func terminateChild() {
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
    }

    func run() -> Outcome {
        let result = execute()
        return lock.withLock {
            let outcome: Outcome = state == .cancelled ? .cancelled : result
            state = .finished
            return outcome
        }
    }

    private func execute() -> Outcome {
        let copying = request.action == .projectEncryptedCopy
        let deadline = DispatchTime.now() + .seconds(copying ? 300 : 8)
        let writer = input.fileHandleForWriting
        let reader = output.fileHandleForReading
        defer {
            passphrase = nil
            copyPassphrase = nil
            try? writer.close()
            try? reader.close()
        }
        do {
            let started = try lock.withLock {
                guard state == .pending else { return false }
                try process.run()
                state = .running
                return true
            }
            guard started else { return .failed }
            defer {
                if copying && process.isRunning {
                    // Give the copy helper time to remove private staging after a timed-out request.
                    kill(process.processIdentifier, SIGTERM)
                    let cleanupDeadline = DispatchTime.now() + .seconds(5)
                    while process.isRunning && DispatchTime.now() < cleanupDeadline {
                        Thread.sleep(forTimeInterval: 0.01)
                    }
                }
                lock.withLock { terminateChild() }
                process.waitUntilExit()
            }
            guard try writeCommand(to: writer, deadline: deadline) else {
                return DispatchTime.now() < deadline ? .failed : .timedOut
            }
            try writer.close()
            guard let data = readResponse(reader, deadline: deadline) else {
                return DispatchTime.now() < deadline ? .failed : .timedOut
            }
            while process.isRunning {
                guard DispatchTime.now() < deadline else { return .timedOut }
                Thread.sleep(forTimeInterval: 0.01)
            }
            return process.terminationReason == .exit && process.terminationStatus == 0 ? .response(data) : .failed
        } catch {
            return .failed
        }
    }

    private func waitForIO(_ fd: Int32, event: Int16, deadline: DispatchTime) -> Bool {
        var descriptor = pollfd(fd: fd, events: event, revents: 0)
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            let end = deadline.uptimeNanoseconds
            guard now < end else { return false }
            let milliseconds = Int32((end - now + 999_999) / 1_000_000)
            let ready = poll(&descriptor, 1, milliseconds)
            if ready < 0 && errno == EINTR { continue }
            return ready > 0
        }
    }

    private func writeCommand(to writer: FileHandle, deadline: DispatchTime) throws -> Bool {
        var command = try request.commandData(passphrase: passphrase, destination: destination, copyPassphrase: copyPassphrase,
                                              importSource: importSource, readDigest: readDigest, liveSettings: liveSettings)
        passphrase = nil
        copyPassphrase = nil
        defer { command.resetBytes(in: command.startIndex..<command.endIndex) }
        let fd = writer.fileDescriptor
        let flags = fcntl(fd, F_GETFL)
        let limit: Int
        switch request.action {
        case .annotate, .listenerSettingsSave: limit = annotationCommandLimit
        case .replay: limit = liveSettings == nil ? replayCommandLimit : replayLiveCommandLimit
        case .workbenchSave, .organizerSave: limit = workspaceFrameLimit
        case .scopeSave: limit = scopeFrameLimit
        case .evidenceSave, .reviewReportSave, .resourceReportSave, .harPreview, .harImport, .apiCompare, .projectEncryptedCopy:
            limit = annotationCommandLimit
        case .history, .historyFilterSave, .resourceSummary, .resourceReportPreview: limit = annotationCommandLimit
        default: limit = commandLimit
        }
        guard command.count <= limit, flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return false }
        return command.withUnsafeBytes { bytes in
            guard let start = bytes.baseAddress else { return false }
            var written = 0
            while written < bytes.count {
                guard waitForIO(fd, event: Int16(POLLOUT), deadline: deadline) else { return false }
                let count = write(fd, start.advanced(by: written), bytes.count - written)
                if count < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                guard count > 0 else { return false }
                written += count
            }
            return true
        }
    }

    private func readResponse(_ reader: FileHandle, deadline: DispatchTime) -> Data? {
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        let fd = reader.fileDescriptor
        let limit: Int
        switch request.action {
        case .workbenchLoad, .organizerLoad, .organizerSave: limit = workspaceFrameLimit
        case .historyFilters: limit = historyFilterFrameLimit
        case .listenerSettingsLoad, .listenerSettingsSave: limit = annotationCommandLimit
        default: limit = responseLimit
        }
        while waitForIO(fd, event: Int16(POLLIN), deadline: deadline) {
            let count = read(fd, &buffer, min(buffer.count, limit + 1 - result.count))
            if count == 0 { return result }
            if count < 0 && errno == EINTR { continue }
            guard count > 0, result.count + count <= limit else { return nil }
            result.append(contentsOf: buffer.prefix(count))
        }
        return nil
    }
}

@MainActor
private final class DesktopResources: NSObject, WKURLSchemeHandler {
    private static let types = [
        "/index.html": "text/html", "/styles.css": "text/css",
        "/app.js": "text/javascript", "/locales.js": "text/javascript", "/comparison.js": "text/javascript",
        "/decoder.js": "text/javascript", "/traffic-statistics.js": "text/javascript", "/variations.js": "text/javascript",
    ]
    private static let policy = """
        default-src 'none'; script-src wiresift:; style-src 'unsafe-inline' wiresift:;
        img-src data: wiresift:; font-src wiresift:; connect-src 'none'; frame-src 'none';
        object-src 'none'; base-uri 'none'; form-action 'none'
        """.replacingOccurrences(of: "\n", with: " ")

    private let root: URL

    init(root: URL) {
        self.root = root.resolvingSymlinksInPath()
    }

    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        guard let url = task.request.url, url.scheme == "wiresift", url.host == "desktop",
              url.port == nil, url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              task.request.httpMethod == "GET", let mime = Self.types[url.path],
              url.absoluteString == "wiresift://desktop" + url.path else {
            task.didFailWithError(URLError(.unsupportedURL))
            return
        }
        let asset = root.appendingPathComponent(String(url.path.dropFirst())).resolvingSymlinksInPath()
        guard asset.deletingLastPathComponent() == root,
              let data = try? Data(contentsOf: asset, options: .mappedIfSafe),
              let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: [
                "Content-Type": "\(mime); charset=UTF-8",
                "Content-Security-Policy": Self.policy,
                "X-Content-Type-Options": "nosniff",
              ]) else {
            task.didFailWithError(URLError(.fileDoesNotExist))
            return
        }
        task.didReceive(response)
        task.didReceive(data)
        task.didFinish()
    }

    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}
}

private struct SelectedProject {
    let url: URL
    let stamp: String
    let passphrase: String?
}

private struct ApprovedHAR {
    let url: URL
    let stamp: String
    let digest: String
    let entries: Set<Int>
}

private struct ApprovedAPI {
    let url: URL
    let stamp: String
    let digest: String
}

private struct SelfTest {
    let action: Request.Action
    let project: URL
    let expectedError: String?
    let verifyAnnotation: Bool
    let captureClosing: Bool?
    var passphrase: String?
}

private func readTestPassphrase() -> String? {
    let input = FileHandle.standardInput
    guard isatty(input.fileDescriptor) == 0 else { return nil }
    var data = Data()
    defer { data.resetBytes(in: data.startIndex..<data.endIndex) }
    do {
        while data.count <= passphraseLimit {
            guard let chunk = try input.read(upToCount: passphraseLimit + 1 - data.count), !chunk.isEmpty else {
                guard let value = String(data: data, encoding: .utf8), validPassphrase(value) else { return nil }
                return value
            }
            data.append(chunk)
        }
    } catch {}
    return nil
}

private func isCaptureSmokeFixture(_ project: URL) -> Bool {
    let folder = project.deletingLastPathComponent().resolvingSymlinksInPath()
    let temporary = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
    guard folder.deletingLastPathComponent().path == temporary.path,
          folder.lastPathComponent.hasPrefix("wiresift-html-smoke-"),
          ["wiresift", "wiresiftx"].contains(project.pathExtension.lowercased()),
          let properties = try? project.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else { return false }
    return properties.isRegularFile == true && properties.isSymbolicLink == false
}

private func localized<T>(_ translations: [String: T], preferred language: String?) -> T {
    if let language, let value = translations[language == "pt-BR" ? "pt" : language] { return value }
    let preferred = Locale.preferredLanguages.lazy.compactMap { tag in
        tag.lowercased().split(whereSeparator: { $0 == "-" || $0 == "_" }).first
    }
    return preferred.lazy.compactMap { translations[String($0)] }.first ?? translations["en"]!
}

private struct UnlockLabels {
    let title: String
    let instructions: String
    let passphrase: String
    let unlock: String
    let cancel: String

    static func forLanguage(_ language: String?) -> UnlockLabels {
        let translations = [
            "en": UnlockLabels(title: "Unlock encrypted project", instructions: "Enter the project passphrase.",
                               passphrase: "Project passphrase", unlock: "Unlock", cancel: "Cancel"),
            "pl": UnlockLabels(title: "Odblokuj zaszyfrowany projekt", instructions: "Wprowadź hasło projektu.",
                               passphrase: "Hasło projektu", unlock: "Odblokuj", cancel: "Anuluj"),
            "de": UnlockLabels(title: "Verschlüsseltes Projekt entsperren", instructions: "Geben Sie die Passphrase des Projekts ein.",
                               passphrase: "Projektpassphrase", unlock: "Entsperren", cancel: "Abbrechen"),
            "fr": UnlockLabels(title: "Déverrouiller le projet chiffré", instructions: "Saisissez la phrase secrète du projet.",
                               passphrase: "Phrase secrète du projet", unlock: "Déverrouiller", cancel: "Annuler"),
            "pt": UnlockLabels(title: "Desbloquear projeto criptografado", instructions: "Digite a senha do projeto.",
                               passphrase: "Senha do projeto", unlock: "Desbloquear", cancel: "Cancelar"),
        ]
        return localized(translations, preferred: language)
    }
}

private struct CopyLabels {
    let title: String
    let create: String
    let suffix: String
    let instructions: String
    let passphrase: String
    let confirmation: String
    let mismatch: String
    let invalid: String

    static func forLanguage(_ language: String?) -> CopyLabels {
        localized([
            "en": CopyLabels(title: "Create encrypted copy", create: "Create Copy", suffix: "encrypted copy",
                             instructions: "Set and confirm the passphrase for this copy.", passphrase: "Copy passphrase",
                             confirmation: "Confirm passphrase", mismatch: "The passphrases must match.",
                             invalid: "Enter a nonempty passphrase of at most 1024 UTF-8 bytes."),
            "pl": CopyLabels(title: "Utwórz zaszyfrowaną kopię", create: "Utwórz kopię", suffix: "zaszyfrowana kopia",
                             instructions: "Ustaw i potwierdź hasło do tej kopii.", passphrase: "Hasło kopii",
                             confirmation: "Potwierdź hasło", mismatch: "Hasła muszą być identyczne.",
                             invalid: "Wpisz niepuste hasło o długości do 1024 bajtów UTF-8."),
            "de": CopyLabels(title: "Verschlüsselte Kopie erstellen", create: "Kopie erstellen", suffix: "verschlüsselte Kopie",
                             instructions: "Legen Sie die Passphrase für diese Kopie fest und bestätigen Sie sie.",
                             passphrase: "Passphrase der Kopie", confirmation: "Passphrase bestätigen",
                             mismatch: "Die Passphrasen müssen übereinstimmen.",
                             invalid: "Geben Sie eine nicht leere Passphrase mit höchstens 1024 UTF-8-Bytes ein."),
            "fr": CopyLabels(title: "Créer une copie chiffrée", create: "Créer la copie", suffix: "copie chiffrée",
                             instructions: "Saisissez et confirmez la phrase secrète de cette copie.",
                             passphrase: "Phrase secrète de la copie", confirmation: "Confirmer la phrase secrète",
                             mismatch: "Les phrases secrètes doivent être identiques.",
                             invalid: "Saisissez une phrase secrète non vide de 1024 octets UTF-8 au maximum."),
            "pt": CopyLabels(title: "Criar cópia criptografada", create: "Criar cópia", suffix: "cópia criptografada",
                             instructions: "Defina e confirme a senha desta cópia.", passphrase: "Senha da cópia",
                             confirmation: "Confirmar senha", mismatch: "As senhas devem ser idênticas.",
                             invalid: "Digite uma senha não vazia de até 1024 bytes UTF-8."),
        ], preferred: language)
    }
}

@MainActor
private final class DesktopApplication: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate,
                                        WKScriptMessageHandlerWithReply {
    private let bundle = Bundle.main.bundleURL
    private lazy var browser = DesktopBrowser(bundle: bundle)
    private var selfTest: SelfTest?
    private var window: NSWindow!
    private var webView: WKWebView!
    private var project: SelectedProject? {
        didSet {
            if oldValue?.url != project?.url {
                browser.stop()
                captureCAFingerprint = nil
            }
            approvedHAR = nil
            approvedAPI = nil
        }
    }
    private var temporaryProject: URL?
    private var projectDialogLocale: String?
    private var confirmingTemporaryDiscard = false
    private var approvedHAR: ApprovedHAR?
    private var approvedAPI: ApprovedAPI?
    private var command: ProjectCommand?
    private var picking = false
    private var capture: DesktopCaptureProcess?
    private var captureBusy = false
    private enum LiveReplayPreparation {
        case success(String)
        case failure(String)
    }
    private var replayPreparingAttempt: String?
    private var replayPreparationCancelled = false
    private var captureStatus = DesktopCaptureStatus.idle
    private var captureCAFingerprint: String?
    private var terminating = false
    private var recoveringRenderer = false
    private var terminateAfterCommand = false
    private var rendererGeneration = 0
    private var testStarted = false
    private var testSelectionUsed = false
    private var testResultAfterClosing: Bool?
    private var runtime: URL {
        htmlRuntime(bundle: bundle)
    }

    init(selfTest: SelfTest?) {
        self.selfTest = selfTest
    }

    private func installDesktopBootstrap(in content: WKUserContentController) {
        let snapshot = (try? JSONEncoder().encode(DesktopPreference.snapshot())) ?? Data("{}".utf8)
        let preferences = String(decoding: snapshot, as: UTF8.self)
        let bundledBrowser = browser.isAvailable
        content.removeAllUserScripts()
        content.addUserScript(WKUserScript(
            source: """
                if (window === window.top && location.href === "wiresift://desktop/index.html") {
                    window.wiresiftCapabilities = Object.freeze({capture: true});
                    Object.defineProperty(window, "wiresiftBrowserAvailable", {value: \(bundledBrowser)});
                    Object.defineProperty(window, "wiresiftPreferences", {value: Object.freeze(\(preferences))});
                }
                """, injectionTime: .atDocumentStart, forMainFrameOnly: true))
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let resources = bundle.appendingPathComponent("Contents/Resources/Desktop", isDirectory: true)
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.setURLSchemeHandler(DesktopResources(root: resources), forURLScheme: "wiresift")
        configuration.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "wiresift")
        installDesktopBootstrap(in: configuration.userContentController)
        webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = self

        let visible = NSScreen.main?.visibleFrame.size ?? NSSize(width: 1280, height: 840)
        let size = NSSize(width: min(1240, visible.width - 24), height: min(800, visible.height - 50))
        window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "WireSift"
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.minSize = NSSize(width: 720, height: 480)
        window.contentView = webView
        window.center()
        window.makeKeyAndOrderFront(nil)
        let menu = NSMenu()
        let appMenuItem = NSMenuItem()
        appMenuItem.submenu = NSMenu()
        appMenuItem.submenu?.addItem(withTitle: "Quit WireSift", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(appMenuItem)
        NSApp.mainMenu = menu
        if #available(macOS 14, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
        webView.load(URLRequest(url: pageURL))

        if selfTest != nil {
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(28)) { [weak self] in
                self?.finishTest(false)
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard temporaryProject != nil else { return true }
        NSApp.terminate(self)
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if terminating { return .terminateLater }
        if temporaryProject != nil {
            guard !confirmingTemporaryDiscard, !picking || command != nil, confirmTemporaryDiscard() else {
                return .terminateCancel
            }
            terminating = true
        }
        if let command, command.shouldFinishBeforeQuit || temporaryProject != nil {
            terminating = true
            terminateAfterCommand = true
            return .terminateLater
        }
        return finishTermination(sender)
    }

    private func confirmTemporaryDiscard() -> Bool {
        confirmingTemporaryDiscard = true
        defer { confirmingTemporaryDiscard = false }
        let labels = localized([
            "en": ("Discard the temporary project?", "Quitting will delete the temporary project. You can cancel and create an encrypted copy to keep your work.", "Discard and Quit"),
            "pl": ("Usunąć projekt tymczasowy?", "Zamknięcie aplikacji usunie projekt tymczasowy. Aby zachować pracę, anuluj i utwórz zaszyfrowaną kopię.", "Usuń i zamknij"),
            "de": ("Temporäres Projekt verwerfen?", "Beim Beenden wird das temporäre Projekt gelöscht. Brechen Sie ab und erstellen Sie eine verschlüsselte Kopie, um Ihre Arbeit zu behalten.", "Verwerfen und beenden"),
            "fr": ("Supprimer le projet temporaire ?", "Quitter supprimera le projet temporaire. Annulez et créez une copie chiffrée pour conserver votre travail.", "Supprimer et quitter"),
            "pt": ("Descartar o projeto temporário?", "Sair excluirá o projeto temporário. Cancele e crie uma cópia criptografada para manter seu trabalho.", "Descartar e sair"),
        ], preferred: projectDialogLocale)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = labels.0
        alert.informativeText = labels.1
        let cancel = alert.addButton(withTitle: UnlockLabels.forLanguage(projectDialogLocale).cancel)
        cancel.keyEquivalent = "\u{1b}"
        alert.addButton(withTitle: labels.2).hasDestructiveAction = true
        return alert.runModal() == .alertSecondButtonReturn
    }

    private func finishTermination(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let capture = self.capture
        guard capture != nil || browser.hasSession else {
            discardTemporaryProjectWhenQuitting()
            if let result = testResultAfterClosing {
                reportTest(result)
                if !result { exit(EXIT_FAILURE) }
            }
            return .terminateNow
        }
        terminating = true
        project = nil
        browser.stop()
        Task {
            let ended = await capture?.close()
            if ended?.alive == false { self.capture = nil }
            await browser.close()
            self.discardTemporaryProjectWhenQuitting()
            if let result = testResultAfterClosing {
                let success = result && ended?.orderly == true && ended?.alive == false
                reportTest(success)
                if !success {
                    sender.reply(toApplicationShouldTerminate: false)
                    exit(EXIT_FAILURE)
                }
            }
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        command?.cancel()
        browser.stop()
        project = nil
        selfTest?.passphrase = nil
        webView.configuration.userContentController.removeScriptMessageHandler(forName: "wiresift", contentWorld: .page)
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        let allowed = action.targetFrame?.isMainFrame == true && action.request.url == pageURL
        return allowed ? .allow : .cancel
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        if selfTest != nil { finishTest(false) }
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        guard !terminating, !recoveringRenderer else { return }
        if selfTest != nil {
            finishTest(false)
            return
        }
        recoveringRenderer = true
        rendererGeneration += 1
        project = nil
        captureStatus = .idle
        captureCAFingerprint = nil
        browser.stop()
        if command?.publicationUnconfirmed == nil { command?.cancel() }
        if let sheet = window.attachedSheet { window.endSheet(sheet, returnCode: .cancel) }
        Task {
            if let capture {
                let ended = await capture.close()
                if !ended.alive { self.capture = nil }
            }
            guard !terminating else { return }
            recoveringRenderer = false
            webView.load(URLRequest(url: pageURL))
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard let selfTest, !testStarted else { return }
        testStarted = true
        if let closing = selfTest.captureClosing {
            CaptureSmoke.run(webView: webView, closeWindow: { [weak self] in
                guard let self else { return }
                self.testResultAfterClosing = self.captureStatus.state == "running" && self.capture != nil
                self.window.performClose(nil)
            }, finish: { [weak self] in self?.finishTest($0) }, closing: closing)
            return
        }
        webView.callAsyncJavaScript("""
            const nativeBridge = window.webkit.messageHandlers.wiresift;
            const bridge = { postMessage: async request => {
                const deadline = performance.now() + 7000;
                let reply;
                do {
                    reply = await nativeBridge.postMessage(request);
                    if (reply.error !== 'busy') return reply;
                    await new Promise(resolve => setTimeout(resolve, 25));
                } while (performance.now() < deadline);
                return reply;
            }};
            if (!window.wiresiftPreferences || !Object.isFrozen(window.wiresiftPreferences)) return false;
            const noProject = await bridge.postMessage({action: 'history'});
            if (noProject.ok || noProject.error !== 'no_project') return false;
            const noAnnotationProject = await bridge.postMessage({action: 'annotate', id: '1', note: '', bookmarked: false});
            if (noAnnotationProject.error !== 'no_project') return false;
            const noCopyProject = await bridge.postMessage({action: 'projectEncryptedCopy'});
            if (noCopyProject.error !== 'no_project') return false;
            const listenerSettings = JSON.stringify({version: 1, listeners: [{bindHost: '127.0.0.1', port: 8080}], autoStart: false});
            for (const request of [{action: 'listenerSettingsLoad'}, {action: 'listenerSettingsSave', settings: listenerSettings}]) {
                if ((await bridge.postMessage(request)).error !== 'no_project') return false;
            }
            const ephemeralListener = {bindHost: '127.0.0.1', port: 0};
            const validListeners = {action: 'captureStart', ...ephemeralListener, additionalListeners: [ephemeralListener]};
            if ((await bridge.postMessage(validListeners)).error !== 'no_project') return false;
            const interfaceListeners = ['0.0.0.0', '192.0.2.15', '2001:db8:0:1:0:1:0:1'].map(bindHost => ({bindHost, port: 0}));
            if ((await bridge.postMessage({...validListeners, additionalListeners: interfaceListeners})).error !== 'no_project') return false;
            if (typeof window.wiresiftBrowserAvailable !== 'boolean') return false;
            const browserError = window.wiresiftBrowserAvailable ? 'browser_requires_capture' : 'browser_unavailable';
            if ((await bridge.postMessage({action: 'browserOpen', listenerIndex: 0})).error !== browserError) return false;
            const validSearch = {action: 'searchMessages', query: 'example', location: 'requestBody',
                                 caseSensitive: false, scopeOnly: true};
            if ((await bridge.postMessage({...validSearch, before: '1'})).error !== 'no_project') return false;
            const validSummary = {action: 'resourceSummary', kind: 'origin', origin: 'http://127.0.0.1',
                                  path: '', scopeOnly: false};
            if ((await bridge.postMessage(validSummary)).error !== 'no_project') return false;
            const alternateBranch = {kind: 'path', origin: 'https://assets.test', path: '/catalog'};
            const validMultiSummary = {...validSummary, additionalBranches: [alternateBranch]};
            if ((await bridge.postMessage(validMultiSummary)).error !== 'no_project') return false;
            const validResourceReport = {...validSummary, action: 'resourceReportPreview', format: 'html'};
            const validResourceSave = {...validResourceReport, action: 'resourceReportSave',
                                       digest: '0'.repeat(64), receipt: '0'.repeat(64), locale: 'pt-BR'};
            for (const request of [validResourceReport, validResourceSave]) {
                if ((await bridge.postMessage(request)).error !== 'no_project') return false;
            }
            for (const invalidRequest of [{action: 'open', query: 'unexpected'},
                                          {action: 'open', _passphrase: 'unexpected'},
                                          {action: 'open', locale: 'unexpected'},
                                          {action: 'create', path: '/unexpected.wiresift'},
                                          {action: 'create', _passphrase: 'unexpected'},
                                          {action: 'create', locale: 'unexpected'},
                                          {action: 'createTemporary', path: '/unexpected.wiresift'},
                                          {action: 'createTemporary', locale: 'unexpected'},
                                          {action: 'setLocale'},
                                          {action: 'setLocale', locale: 'unexpected'},
                                          {action: 'setLocale', locale: 'en', path: '/unexpected.wiresift'},
                                          {action: 'setPreference', key: 'theme'},
                                          {action: 'setPreference', key: 'unexpected', value: 'dark'},
                                          {action: 'setPreference', key: 'theme', value: 1},
                                          {action: 'setPreference', key: 'theme', value: 'é'},
                                          {action: 'setPreference', key: 'theme', value: String.fromCharCode(10)},
                                          {action: 'setPreference', key: 'theme', value: 'a'.repeat(257)},
                                          {action: 'setPreference', key: 'theme', value: 'dark', path: '/unexpected.wiresift'},
                                          {action: 'projectEncryptedCopy', _destination: '/unexpected.wiresiftx'},
                                          {action: 'projectEncryptedCopy', _copyPassphrase: 'unexpected'},
                                          {action: 'projectEncryptedCopy', locale: 'unexpected'},
                                          {action: 'listenerSettingsLoad', settings: listenerSettings},
                                          {action: 'listenerSettingsSave'},
                                          {action: 'listenerSettingsSave', settings: {}},
                                          {action: 'listenerSettingsSave', settings: 'é'.repeat(8193)},
                                          {action: 'listenerSettingsSave', settings: listenerSettings, _projectStamp: 'unexpected'},
                                          {action: 'annotate', id: '1', note: '', bookmarked: 1},
                                          {action: 'annotate', id: '1', note: ''.padEnd(4097, 'a'), bookmarked: false},
                                          {action: 'annotate', id: '1', note: '\\u0000', bookmarked: false},
                                          {action: 'annotate', id: '1', note: '', bookmarked: false, _passphrase: 'unexpected'},
                                          {...validListeners, additionalListeners: []},
                                          {...validListeners, additionalListeners: null},
                                          {...validListeners, additionalListeners: Array(8).fill(ephemeralListener)},
                                          {...validListeners, bindHost: '::'},
                                          {...validListeners, bindHost: '255.255.255.255'},
                                          {...validListeners, bindHost: '239.0.0.1'},
                                          {...validListeners, bindHost: 'ff02::1'},
                                          {...validListeners, bindHost: 'localhost'},
                                          {...validListeners, bindHost: '127.1'},
                                          {...validListeners, additionalListeners: [{...ephemeralListener, bindHost: 'fe80::1%en0'}]},
                                          {...validListeners, additionalListeners: [{...ephemeralListener, bindHost: '::ffff:127.0.0.1'}]},
                                          {...validListeners, additionalListeners: [{...ephemeralListener, port: true}]},
                                          {...validListeners, additionalListeners: [{...ephemeralListener, path: '/unexpected.wiresift'}]},
                                          {...validListeners, port: 8080, additionalListeners: [{bindHost: '::1', port: 8080}]},
                                          {action: 'browserOpen'},
                                          {action: 'browserOpen', listenerIndex: -1},
                                          {action: 'browserOpen', listenerIndex: 8},
                                          {action: 'browserOpen', listenerIndex: true},
                                          {action: 'browserOpen', listenerIndex: 0.5},
                                          {action: 'browserOpen', listenerIndex: '0'},
                                          {action: 'browserOpen', listenerIndex: 0, url: 'about:blank'},
                                          {...validSearch, query: '  '},
                                          {...validSearch, query: 'example' + String.fromCharCode(0)},
                                          {...validSearch, query: 'é'.repeat(129)},
                                          {...validSearch, location: 'request'},
                                          {...validSearch, caseSensitive: 0},
                                          {...validSearch, scopeOnly: 'true'},
                                          {...validSearch, before: '01'},
                                          {...validSearch, before: null},
                                          {...validSearch, _passphrase: 'unexpected'},
                                          {...validSummary, kind: 'unexpected'},
                                          {...validSummary, origin: 'é'},
                                          {...validSummary, origin: 'a'.repeat(513)},
                                          {...validSummary, path: '/unexpected'},
                                          {...validSummary, kind: 'directory', path: '/unexpected'},
                                          {...validSummary, kind: 'path', path: 'unexpected'},
                                          {...validSummary, kind: 'path', path: '/unexpected?name'},
                                          {...validSummary, kind: 'path', path: '/unexpected#name'},
                                          {...validSummary, kind: 'path', path: '/unexpected name'},
                                          {...validSummary, kind: 'path', path: '/' + 'é'.repeat(4096)},
                                          {...validSummary, scopeOnly: 0},
                                          {...validSummary, _passphrase: 'unexpected'},
                                          {...validSummary, additionalBranches: []},
                                          {...validSummary, additionalBranches: null},
                                          {...validSummary, additionalBranches: {...alternateBranch}},
                                          {...validSummary, additionalBranches: [{...alternateBranch, scopeOnly: true}]},
                                          {...validSummary, additionalBranches: [{...alternateBranch, kind: 'directory'}]},
                                          {...validSummary, additionalBranches: [{...alternateBranch, origin: 'é'}]},
                                          {...validSummary, additionalBranches: [{...alternateBranch, path: '/catalog?unexpected'}]},
                                          {...validSummary, additionalBranches: [{kind: 'origin', origin: validSummary.origin, path: ''}]},
                                          {...validSummary, additionalBranches: [alternateBranch, alternateBranch]},
                                          {...validSummary, additionalBranches: Array.from({length: 8},
                                              (_, index) => ({...alternateBranch, path: '/' + index}))},
                                          {...validSummary, kind: 'path', path: '/' + 'é'.repeat(2048),
                                              additionalBranches: [{...alternateBranch, path: '/' + 'é'.repeat(2048)}]},
                                          {...validResourceReport, format: 'har'},
                                          {...validResourceReport, locale: 'en'},
                                          {...validResourceReport, digest: '0'.repeat(64)},
                                          {...validResourceReport, receipt: '0'.repeat(64)},
                                          {...validResourceReport, _passphrase: 'unexpected'},
                                          {...validResourceSave, format: 'csv'},
                                          {...validResourceReport, action: 'resourceReportSave'},
                                          {...validResourceReport, action: 'resourceReportSave', digest: '0'.repeat(64)},
                                          {...validResourceSave, digest: 'A'.repeat(64)},
                                          {...validResourceSave, receipt: 'A'.repeat(64)},
                                          {...validResourceSave, locale: 'unexpected'},
                                          {...validResourceSave, _destination: '/unexpected.html'},
                                          {...validResourceSave, _projectStamp: 'unexpected'},
                                          {action: 'resources', query: 'unexpected'},
                                          {action: 'resources', before: '01'}]) {
                const invalid = await bridge.postMessage(invalidRequest);
                if (invalid.ok || invalid.error !== 'invalid_request') return false;
            }
            if (expectedError) {
                const opened = await bridge.postMessage({action: testAction});
                const history = await bridge.postMessage({action: 'history'});
                return !opened.ok && opened.error === expectedError && !('_passphrase' in opened) &&
                       history.error === 'no_project' && !('_passphrase' in history);
            }
            const find = (selector) => document.querySelector(selector);
            const projectMenu = find('#project-menu');
            find('#project-menu-toggle')?.click();
            if (!projectMenu?.open) return false;
            const waitFor = async (test) => {
                const until = performance.now() + 7000;
                do {
                    if (test()) return true;
                    await new Promise(resolve => setTimeout(resolve, 25));
                } while (performance.now() < until);
                return false;
            };
            if (testAction === 'create') {
                const create = find('#new-project');
                const status = find('#status-indicator');
                if (!create || create.disabled || !status) return false;
                create.click();
                if (!await waitFor(() => !create.disabled && status.dataset.state === 'open' &&
                                         find('#project-name')?.textContent === testFilename &&
                                         !find('#history-empty')?.hidden && !find('#search')?.disabled &&
                                         find('#capture-start')?.disabled === false)) return false;
                const history = await bridge.postMessage({action: 'history'});
                const resources = await bridge.postMessage({action: 'resources'});
                const summary = await bridge.postMessage(validSummary);
                return history.ok && history.project === testFilename && Array.isArray(history.rows) &&
                       !history.rows.length && !history.nextBefore && !('_projectStamp' in history) &&
                       resources.ok && Array.isArray(resources.rows) && !resources.rows.length &&
                       summary.ok && summary.scanned === 0 && !summary.urls.length && !summary.parameters.length &&
                       !find('#history-rows tr');
            }
            const open = find('#open-project');
            const response = find('#response-message');
            const hex = find('[data-side="response"] [data-mode="hex"]');
            if (!open || !response || !hex) return false;
            open.click();
            if (!await waitFor(() => find('#history-rows tr') && find('#capture-start')?.disabled === false)) return false;
            if (hex.disabled) find('#history-rows tr').click();
            if (!await waitFor(() => !hex.disabled && response.textContent.trim())) return false;
            if (!await waitFor(() => Boolean(response.dataset.fullSignature))) return false;
            const history = await bridge.postMessage({action: 'history', query: '', before: null});
            const id = history.rows?.[0]?.id;
            if (!history.ok || '_passphrase' in history || typeof id !== 'string') return false;
            const message = await bridge.postMessage({action: 'message', id});
            if (!message.ok || '_passphrase' in message || !message.response?.hex) return false;
            const fullHead = await bridge.postMessage({action: 'messageHead', id, side: 'response'});
            const fullChunk = await bridge.postMessage({action: 'messageChunk', id, side: 'response', offset: 0, limit: 32768});
            if (!fullHead.ok || !fullChunk.ok || fullHead.id !== id || fullChunk.id !== id ||
                fullChunk.nextOffset !== fullChunk.totalBytes || !fullChunk.complete) return false;
            const newline = String.fromCharCode(10);
            const fullBytes = Uint8Array.from(atob(fullChunk.bodyBase64), character => character.charCodeAt(0));
            const hexRows = [];
            for (let offset = 0; offset < fullBytes.length; offset += 16) {
                const row = fullBytes.subarray(offset, offset + 16);
                const pairs = Array.from(row, value => value.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
                const ascii = Array.from(row, value => value >= 32 && value < 127 ? String.fromCharCode(value) : '.').join('');
                hexRows.push(`${offset.toString(16).padStart(8, '0')}  ${pairs}  ${ascii}`);
            }
            const expectedFullHex = [fullHead.firstLine, ...fullHead.headers.map(field => `${field.name}: ${field.value}`)].join(newline)
                + newline + newline + hexRows.join(newline);
            const queryGroup = find('[data-inspector-group="query"]');
            if (message.details?.attributes?.path !== '/inventory' ||
                queryGroup?.querySelector('dt')?.textContent !== 'synthetic-query-marker' ||
                queryGroup.querySelector('dd')?.textContent !== '1') return false;
            queryGroup.querySelector('summary').click();
            if (!queryGroup.open || find('#history-rows tr[data-selected="true"]')?.dataset.rowId !== id) return false;
            if (verifyAnnotation) {
                const branch = {...validResourceReport, kind: 'path', path: '/inventory'};
                const beforeReport = await bridge.postMessage(branch);
                if (!beforeReport.ok) return false;
                find('#details-notes-view')?.click();
                if (find('#details-notes')?.hidden !== false) return false;
                const editor = find('#annotation-editor');
                const note = find('#annotation-note');
                const bookmark = find('#annotation-bookmarked');
                const save = find('#annotation-save');
                if (!editor || !note || !bookmark || !save || message.annotation?.note !== '') return false;
                editor.open = true;
                const text = '  Synthetic note żółć 🧪\\n<review> & details  ';
                note.value = text;
                note.dispatchEvent(new Event('input', {bubbles: true}));
                bookmark.click();
                if (save.disabled) return false;
                save.click();
                if (!await waitFor(() => save.disabled && !note.readOnly)) return false;
                const saved = await bridge.postMessage({action: 'message', id});
                const updated = await bridge.postMessage({action: 'history'});
                if (!saved.ok || '_passphrase' in saved || '_projectStamp' in saved ||
                    saved.annotation?.note !== text || saved.annotation?.bookmarked !== true ||
                    !updated.ok || updated.rows?.find(row => row.id === id)?.bookmarked !== true ||
                    find('#history-rows tr[data-selected="true"]')?.dataset.rowId !== id) return false;
                const afterReport = await bridge.postMessage(branch);
                if (!afterReport.ok || beforeReport.digest !== afterReport.digest ||
                    beforeReport.receipt === afterReport.receipt) return false;
                const oldReport = await bridge.postMessage({...branch, action: 'resourceReportSave',
                    digest: beforeReport.digest, receipt: beforeReport.receipt});
                if (oldReport.ok || oldReport.error !== 'evidence_changed') return false;
            }
            hex.click();
            if (!await waitFor(() => hex.getAttribute('aria-pressed') === 'true' &&
                                    response.textContent === expectedFullHex)) return false;
            const resources = await bridge.postMessage({action: 'resources', before: null});
            if (!resources.ok || '_projectStamp' in resources || '_passphrase' in resources ||
                !Array.isArray(resources.rows)) return false;
            const observed = resources.rows.find(row => row.id === id);
            if (!observed || observed.path !== '/inventory' || observed.origin !== 'http://127.0.0.1') return false;
            if (JSON.stringify(resources).includes('synthetic-query-marker')) return false;
            const summary = await bridge.postMessage({...validSummary, kind: 'path', path: observed.path});
            if (!summary.ok || summary.urlsWithParameters !== 1 || '_projectStamp' in summary || '_passphrase' in summary ||
                !summary.parameters.some(parameter => parameter.name === 'synthetic-query-marker' && parameter.source === 'query' &&
                                                       parameter.witnesses.some(witness => witness.id === id)) ||
                !summary.urls.some(url => url.path === observed.path && url.state === 'with')) return false;
            const multi = await bridge.postMessage(validMultiSummary);
            if (!multi.ok || !multi.urls.some(url => url.origin === alternateBranch.origin && url.path === alternateBranch.path) ||
                !multi.urls.some(url => url.origin === observed.origin && url.path === observed.path) ||
                !multi.parameters.some(parameter => parameter.witnesses.some(witness =>
                    witness.id === id && witness.origin === observed.origin && witness.path === observed.path))) return false;
            const multiBranch = {...validMultiSummary, action: 'resourceReportPreview', format: 'json'};
            const multiReport = await bridge.postMessage(multiBranch);
            if (!multiReport.ok || multiReport.format !== 'json' || !/^[0-9a-f]{64}$/.test(multiReport.receipt)) return false;
            const multiDocument = JSON.parse(multiReport.document);
            if (multiDocument.version !== 2 || multiDocument.selection.branches.length !== 2 ||
                multiDocument.selection.branches[0].origin !== observed.origin ||
                multiDocument.selection.branches[1].origin !== alternateBranch.origin) return false;
            const reordered = await bridge.postMessage({...multiBranch, ...alternateBranch, action: 'resourceReportSave',
                additionalBranches: [{kind: 'origin', origin: validSummary.origin, path: ''}],
                digest: multiReport.digest, receipt: multiReport.receipt});
            if (reordered.ok || reordered.error !== 'evidence_changed') return false;
            for (const format of ['html', 'json']) {
                const branch = {...validResourceReport, kind: 'path', path: observed.path, format};
                const report = await bridge.postMessage(branch);
                if (!report.ok || report.format !== format || !/^[0-9a-f]{64}$/.test(report.digest) ||
                    !/^[0-9a-f]{64}$/.test(report.receipt) ||
                    !report.document.includes('synthetic-query-marker') || !report.document.includes('/inventory') ||
                    '_projectStamp' in report || '_passphrase' in report) return false;
                const differentBranch = await bridge.postMessage({...branch, action: 'resourceReportSave',
                    path: '/alternate', digest: report.digest, receipt: report.receipt});
                if (differentBranch.ok || differentBranch.error !== 'evidence_changed') return false;
            }
            const alternate = resources.rows.find(row => row.origin === 'https://assets.test' && row.path === '/catalog');
            const proxy = find('#workspace-proxy');
            const target = find('#workspace-target');
            const search = find('#search');
            const settings = find('#workspace-settings');
            const settingsBack = find('#settings-back');
            const settingsPanel = find('#proxy-settings-panel');
            const rows = () => [...document.querySelectorAll('#history-rows tr[data-row-id]')];
            const only = rowId => rows().length === 1 && rows()[0].dataset.rowId === rowId;
            if (![alternate, proxy, target, search, settings, settingsBack, settingsPanel].every(Boolean)) return false;
            search.value = 'synthetic-query-marker';
            search.dispatchEvent(new Event('input', { bubbles: true }));
            if (!await waitFor(() => only(id))) return false;
            target.click();
            const origin = () => [...document.querySelectorAll('#resource-tree button[data-resource-kind="origin"]')]
                .find(button => button.dataset.resourceLabel === 'https://assets.test');
            if (!await waitFor(origin)) return false;
            origin().click();
            if (!await waitFor(() => only(alternate.id) && !hex.disabled)) return false;
            const pretty = find('[data-side="response"] [data-mode="pretty"]');
            if (!pretty) return false;
            pretty.click();
            if (!await waitFor(() => response.textContent.includes('alternate'))) return false;
            origin().focus();
            settings.click();
            if (settingsPanel.hidden || settingsBack.hidden || find('#settings-appearance').hidden ||
                settings.getAttribute('aria-current') !== 'page' || document.activeElement?.id !== 'settings-theme') return false;
            settingsBack.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            if (!settingsPanel.hidden || !only(alternate.id) || target.getAttribute('aria-current') !== 'page' ||
                document.activeElement !== origin()) return false;
            proxy.click();
            if (!await waitFor(() => search.value === 'synthetic-query-marker' && only(id) &&
                                     rows()[0].dataset.selected === 'true')) return false;
            find('#workspace-statistics')?.click();
            const statistics = find('#traffic-statistics-results');
            const analyze = find('#traffic-statistics-run');
            if (!statistics || !analyze || analyze.disabled) return false;
            analyze.click();
            if (!await waitFor(() => !statistics.hidden)) return false;
            const frequency = find('#traffic-statistics-status-rows tr');
            if (frequency?.cells[0]?.textContent !== '200' || frequency?.querySelector('meter')?.value !== 1) return false;
            find('#traffic-statistics-back')?.click();
            if (!find('#traffic-statistics-panel')?.hidden || !only(id) || rows()[0].dataset.selected !== 'true') return false;
            if (verifyAnnotation) return true;

            const pin = find('#compare-set-baseline');
            const compare = find('#compare-open');
            const back = find('#compare-back');
            const baseline = find('#baseline-message');
            const selected = find('#selected-message');
            if (![pin, compare, back, baseline, selected].every(Boolean) ||
                typeof window.wiresiftComparison?.diff !== 'function' ||
                !await waitFor(() => !pin.disabled)) return false;
            pin.click();
            search.value = '/catalog';
            search.dispatchEvent(new Event('input', { bubbles: true }));
            if (!await waitFor(() => only(alternate.id) && !compare.disabled)) return false;
            const selectedRow = rows()[0].querySelector('.row-button');
            selectedRow.focus();
            compare.click();
            if (!await waitFor(() => !find('#comparison-pair').hidden &&
                                     baseline.textContent.includes('/inventory?synthetic-query-marker=1') &&
                                     selected.textContent.includes('/catalog')) || document.activeElement !== back) return false;
            find('[data-comparison-side="response"]').click();
            if (!baseline.textContent.includes('inventory') || !selected.textContent.includes('alternate')) return false;
            find('[data-comparison-mode="hex"]').click();
            if (baseline.textContent !== message.response.hex) return false;
            settings.click();
            if (settingsPanel.hidden || !find('#comparison-panel').hidden) return false;
            settingsBack.click();
            return settingsPanel.hidden && search.value === '/catalog' && only(alternate.id) && !compare.disabled &&
                   rows()[0].dataset.selected === 'true' && document.activeElement === selectedRow;
            """, arguments: ["expectedError": selfTest.expectedError ?? "", "testAction": selfTest.action.rawValue,
                             "testFilename": selfTest.project.lastPathComponent, "verifyAnnotation": selfTest.verifyAnnotation],
                in: nil, in: .page) { [weak self] result in
                guard let self else { return }
                self.finishTest((try? result.get()) as? Bool == true)
            }
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard message.webView === webView, message.frameInfo.isMainFrame,
              message.frameInfo.request.url == pageURL, let request = Request(message.body) else {
            return (failure("invalid_request"), nil)
        }
        if request.action == .setLocale {
            projectDialogLocale = request.locale
            return (["ok": true], nil)
        }
        if request.action == .setPreference {
            guard !terminating, !recoveringRenderer, let preference = request.preference, preference.save() else {
                return (failure("preference_save_failed"), nil)
            }
            installDesktopBootstrap(in: controller)
            return (["ok": true], nil)
        }
        if request.action == .cancelReplay {
            guard !terminating, !confirmingTemporaryDiscard, !recoveringRenderer,
                  let attempt = request.attempt else { return (failure("not_found"), nil) }
            if replayPreparingAttempt == attempt {
                replayPreparationCancelled = true
                return (["ok": true], nil)
            }
            guard command?.cancelReplay(attempt) == true else { return (failure("not_found"), nil) }
            return (["ok": true], nil)
        }
        if request.action == .browserOpen, let listenerIndex = request.listenerIndex {
            return (await openBrowser(listenerIndex: listenerIndex), nil)
        }
        guard !terminating, !confirmingTemporaryDiscard, !recoveringRenderer,
              command == nil, !picking, !captureBusy else { return (failure("busy"), nil) }
        if let action = request.action.captureAction, !action.readsProject || capture != nil {
            return (await handleCapture(request, action: action), nil)
        }
        if request.action == .replay, capture != nil {
            return (await replayWhileCapturing(request), nil)
        }
        if let owned = capture, project == nil, request.action.selectsProject {
            captureBusy = true
            let generation = rendererGeneration
            let ended = await owned.close()
            captureBusy = false
            guard !terminating, generation == rendererGeneration, !ended.alive else {
                return (failure("capture_unconfirmed"), nil)
            }
            capture = nil
            captureCAFingerprint = nil
        }
        if capture != nil { return (failure(project == nil ? "capture_unconfirmed" : "project_busy"), nil) }
        if request.action.selectsProject {
            if let selfTest, request.action == selfTest.action, !testSelectionUsed {
                testSelectionUsed = true
                self.selfTest?.passphrase = nil
                return (await respond(to: request, project: selfTest.project, passphrase: selfTest.passphrase), nil)
            }
            switch request.action {
            case .open: return (await open(request), nil)
            case .create: return (await create(request), nil)
            case .createTemporary: return (await openTemporaryProject(), nil)
            default: return (failure("invalid_request"), nil)
            }
        }
        guard let project else { return (failure("no_project"), nil) }
        if request.action == .caExport {
            return (await exportCA(request, project: project), nil)
        }
        if request.action == .projectEncryptedCopy {
            return (await createEncryptedCopy(request, project: project), nil)
        }
        if request.action.exportsReport {
            return (await exportReport(request, project: project), nil)
        }
        if request.action == .harPreview {
            return (await chooseHAR(request, project: project), nil)
        }
        if request.action == .harImport {
            guard let approvedHAR, approvedHAR.stamp == project.stamp, request.harDigest == approvedHAR.digest,
                  let entries = request.harEntries, Set(entries).isSubset(of: approvedHAR.entries) else {
                return (failure("har_source_changed"), nil)
            }
            return (await respond(to: request, project: project.url, stamp: project.stamp, passphrase: project.passphrase,
                                  importSource: approvedHAR.url), nil)
        }
        if request.action == .apiCompare {
            if request.apiChoose { return (await chooseAPI(request, project: project), nil) }
            guard let approvedAPI, approvedAPI.stamp == project.stamp else {
                return (failure("api_source_changed"), nil)
            }
            return (await respond(to: request, project: project.url, stamp: project.stamp, passphrase: project.passphrase,
                                  importSource: approvedAPI.url, readDigest: approvedAPI.digest), nil)
        }
        return (await respond(to: request, project: project.url, stamp: project.stamp, passphrase: project.passphrase), nil)
    }

    private func openBrowser(listenerIndex: Int) async -> [String: Any] {
        guard browser.isAvailable else { return failure("browser_unavailable") }
        guard !terminating, !recoveringRenderer, !confirmingTemporaryDiscard, !picking, !captureBusy,
              project != nil, let activeCapture = capture, captureStatus.state == "running" else {
            return failure("browser_requires_capture")
        }
        let generation = rendererGeneration
        func captureIsCurrent() -> Bool {
            !terminating && !recoveringRenderer && generation == rendererGeneration && project != nil &&
                capture === activeCapture && captureStatus.state == "running"
        }
        let current = await handleCapture(Request(action: .captureStatus), action: .captureStatus)
        guard current["ok"] as? Bool == true, captureIsCurrent(),
              let proxy = DesktopBrowser.proxyAddress(for: captureStatus, listenerIndex: listenerIndex) else {
            return failure("browser_requires_capture")
        }
        do {
            try await browser.open(proxy: proxy, caFingerprint: captureCAFingerprint, canLaunch: captureIsCurrent)
        } catch DesktopBrowser.OpenError.listenerInUse {
            return failure("browser_listener_in_use")
        } catch DesktopBrowser.OpenError.caInvalid {
            return failure("browser_ca_invalid")
        } catch DesktopBrowser.OpenError.caUnavailable {
            return failure("browser_ca_unavailable")
        } catch DesktopBrowser.OpenError.captureStopped {
            return failure("browser_requires_capture")
        } catch {
            guard captureIsCurrent() else { return failure("browser_requires_capture") }
            return failure(browser.isAvailable ? "browser_launch_failed" : "browser_unavailable")
        }
        guard captureIsCurrent() else { return failure("browser_requires_capture") }
        guard browser.isRunning(on: proxy) else { return failure("browser_launch_failed") }
        return ["ok": true]
    }

    private func prepareBrowserCA(project: SelectedProject) async -> (fingerprint: String?, error: String?) {
        let settings = await respond(to: Request(action: .listenerSettingsLoad), project: project.url,
                                     stamp: project.stamp, passphrase: project.passphrase)
        guard settings["ok"] as? Bool == true, let document = settings["settings"] as? String,
              let data = document.data(using: .utf8),
              let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return (nil, settings["error"] as? String ?? "listener_settings_load_failed")
        }
        var inspection = false
        if let rawNetwork = parsed["network"] {
            guard let network = rawNetwork as? [String: Any] else {
                return (nil, "listener_settings_load_failed")
            }
            if let rawInspection = network["tlsInspection"] {
                guard let flag = rawInspection as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else {
                    return (nil, "listener_settings_load_failed")
                }
                inspection = flag.boolValue
            }
        }
        guard inspection else { return (nil, nil) }
        let created = await respond(to: Request(action: .caEnsure), project: project.url,
                                    stamp: project.stamp, passphrase: project.passphrase)
        guard created["ok"] as? Bool == true, let fingerprint = Request.digest(created["sha256"]) else {
            return (nil, created["error"] as? String ?? "browser_ca_invalid")
        }
        guard let destination = try? browser.prepareCAExport(fingerprint: fingerprint) else {
            return (nil, "browser_ca_unavailable")
        }
        let copied = await respond(to: Request(action: .caExport), project: project.url,
                                   stamp: project.stamp, passphrase: project.passphrase, destination: destination)
        guard copied["ok"] as? Bool == true, copied["sha256"] as? String == fingerprint else {
            return (nil, copied["error"] as? String ?? "browser_ca_invalid")
        }
        return (fingerprint, nil)
    }

    private func handleCapture(_ request: Request, action: DesktopCaptureProcess.Action) async -> [String: Any] {
        captureBusy = true
        defer { captureBusy = false }
        if action == .captureStop { browser.stop() }
        let currentProject = project
        let child: DesktopCaptureProcess
        var bootstrap: DesktopCaptureProcess.Bootstrap?
        if action == .captureStart {
            guard capture == nil else { return failure(currentProject == nil ? "capture_unconfirmed" : "project_busy") }
            guard let currentProject else { return failure("no_project") }
            let ca = await prepareBrowserCA(project: currentProject)
            if let error = ca.error { return failure(error) }
            captureCAFingerprint = ca.fingerprint
            approvedAPI = nil
            guard let first = request.captureListeners.first else { return failure("invalid_request") }
            let extra = request.captureListeners.dropFirst()
            bootstrap = DesktopCaptureProcess.Bootstrap(bindHost: first.bindHost, port: first.port,
                                                        additionalListeners: extra.isEmpty ? nil : Array(extra),
                                                        _projectPath: currentProject.url.path, _projectStamp: currentProject.stamp,
                                                        _passphrase: currentProject.passphrase)
            child = DesktopCaptureProcess(runtime: runtime, listeners: request.captureListeners)
            capture = child
        } else if let owned = capture {
            child = owned
        } else {
            guard currentProject != nil else { return failure("no_project") }
            return ["ok": true, "capture": captureStatus.bridgeFields]
        }
        guard let currentProject else {
            let ended = await child.close()
            if !ended.alive { capture = nil }
            return failure("capture_unconfirmed")
        }
        let read: Data?
        if action.readsProject {
            guard captureStatus.state == "running" else { return failure("capture_unconfirmed") }
            guard let data = try? request.commandData(passphrase: nil) else { return failure("invalid_request") }
            read = data
        } else {
            read = nil
        }
        let generation = rendererGeneration
        let result = await child.exchange(action, bootstrap: bootstrap, read: read)
        guard !terminating, generation == rendererGeneration else { return failure("capture_unconfirmed") }
        switch result {
        case let .running(status):
            captureStatus = status
        case let .stopped(status, stamp):
            capture = nil
            captureStatus = status
            captureCAFingerprint = nil
            project = SelectedProject(url: currentProject.url, stamp: stamp, passphrase: currentProject.passphrase)
            await browser.close()
        case let .projectRead(data):
            guard let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                return failure("project_read_failed")
            }
            if action == .diagnostics { return diagnosticReply(reply) }
            if action == .history {
                return request.acceptsHistoryPage(reply) ? reply : failure("project_read_failed")
            }
            if action == .resources {
                return Request.acceptsResourcePage(reply) ? reply : failure("project_read_failed")
            }
            if action == .workbenchLoad {
                guard Set(reply.keys) == ["ok", "snapshot"], reply["ok"] as? Bool == true,
                      let snapshot = reply["snapshot"] as? String,
                      snapshot.utf8.count <= workspaceDocumentLimit else { return failure("workbench_load_failed") }
                return ["ok": true, "snapshot": snapshot]
            }
            if action == .messageHead {
                guard Set(reply.keys) == ["ok", "id", "side", "firstLine", "headers", "headComplete"],
                      reply["ok"] as? Bool == true, reply["id"] as? String == request.id,
                      reply["side"] as? String == request.messageSide,
                      reply["firstLine"] is String, reply["headers"] is [[String: String]],
                      reply["headComplete"] is Bool else { return failure("project_read_failed") }
                return reply
            }
            if action == .messageChunk {
                guard Set(reply.keys) == ["ok", "id", "side", "offset", "nextOffset", "availableBytes", "totalBytes", "complete", "bodyBase64"],
                      reply["ok"] as? Bool == true, reply["id"] as? String == request.id,
                      reply["side"] as? String == request.messageSide,
                      reply["offset"] as? Int == request.chunkOffset,
                      reply["nextOffset"] is Int, reply["bodyBase64"] is String,
                      reply["complete"] is Bool else { return failure("project_read_failed") }
                return reply
            }
            let expected: Set<String> = ["ok", "id", "method", "url", "status", "request", "response", "annotation"]
            let keys = Set(reply.keys)
            let valid = keys == expected || (keys == expected.union(["details"]) && reply["details"] is [String: Any])
            guard valid, (reply["id"] as? String) == request.id else {
                return failure("project_read_failed")
            }
            return reply
        case let .startFailed(error, stamp):
            capture = nil
            captureStatus = .idle
            captureCAFingerprint = nil
            project = SelectedProject(url: currentProject.url, stamp: stamp, passphrase: currentProject.passphrase)
            browser.stop()
            return failure(error)
        case let .failure(error, alive):
            if !alive { capture = nil; captureCAFingerprint = nil }
            if error == "project_changed" || error == "capture_unconfirmed" {
                project = nil
                captureStatus = .idle
            }
            if !alive { browser.stop() }
            return failure(error)
        }
        return ["ok": true, "capture": captureStatus.bridgeFields]
    }

    private func replayWhileCapturing(_ request: Request) async -> [String: Any] {
        guard let currentProject = project, let child = capture, captureStatus.state == "running",
              let id = request.id else { return failure("capture_unconfirmed") }
        captureBusy = true
        replayPreparingAttempt = request.attempt
        replayPreparationCancelled = false
        let generation = rendererGeneration
        let prepared = await prepareLiveReplay(id: id, project: currentProject, child: child, generation: generation)
        replayPreparingAttempt = nil
        captureBusy = false
        if replayPreparationCancelled {
            replayPreparationCancelled = false
            return failure("replay_cancelled")
        }
        guard case let .success(settings) = prepared else {
            if case let .failure(error) = prepared { return failure(error) }
            return failure("capture_unconfirmed")
        }
        return await respond(to: request, project: currentProject.url, stamp: currentProject.stamp,
                             liveSettings: settings)
    }

    private func prepareLiveReplay(id: String, project currentProject: SelectedProject,
                                   child: DesktopCaptureProcess, generation: Int) async -> LiveReplayPreparation {
        let input: [String: Any] = ["action": "replayPrepare", "id": id]
        guard let data = try? JSONSerialization.data(withJSONObject: input) else {
            return .failure("invalid_request")
        }
        let result = await child.exchange(.replayPrepare, read: data)
        guard !terminating, generation == rendererGeneration, capture === child,
              let selected = project, selected.url == currentProject.url,
              selected.stamp == currentProject.stamp else { return .failure("capture_unconfirmed") }
        switch result {
        case let .projectRead(data):
            guard let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                return .failure("capture_unconfirmed")
            }
            if reply["ok"] as? Bool == false {
                guard Set(reply.keys) == ["ok", "error"], let error = reply["error"] as? String,
                      ["busy", "invalid_request", "not_found", "project_read_failed", "listener_settings_load_failed"].contains(error) else {
                    return .failure("capture_unconfirmed")
                }
                return .failure(error)
            }
            guard Set(reply.keys) == ["ok", "id", "settings"], reply["ok"] as? Bool == true,
                  reply["id"] as? String == id, let settings = reply["settings"] as? String,
                  settings.utf8.count <= listenerSettingsLimit else { return .failure("capture_unconfirmed") }
            return .success(settings)
        case let .failure(error, alive):
            if !alive { capture = nil; captureCAFingerprint = nil; browser.stop() }
            if error == "project_changed" || error == "capture_unconfirmed" {
                project = nil
                captureStatus = .idle
            }
            return .failure(error)
        default:
            return .failure("capture_unconfirmed")
        }
    }

    private func open(_ request: Request) async -> [String: Any] {
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = ["wiresift", "wiresiftx"].compactMap { UTType(filenameExtension: $0) }
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("project_read_failed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL else { return failure("unsupported_project") }
        let projectURL = url.standardizedFileURL
        if let temporaryProject, projectURL.resolvingSymlinksInPath().path == temporaryProject.path {
            return await respond(to: request, project: temporaryProject)
        }
        guard !isInsideTemporaryProject(projectURL) else { return failure("unsupported_project") }
        switch projectURL.pathExtension.lowercased() {
        case "wiresift":
            return await respond(to: request, project: projectURL)
        case "wiresiftx":
            guard let passphrase = await requestPassphrase(locale: request.locale) else { return ["ok": true, "cancelled": true] }
            guard !terminating, generation == rendererGeneration else { return failure("project_read_failed") }
            guard validPassphrase(passphrase) else { return failure("unlock_failed") }
            return await respond(to: request, project: projectURL, passphrase: passphrase)
        default:
            return failure("unsupported_project")
        }
    }

    private func create(_ request: Request) async -> [String: Any] {
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let labels = localized([
            "en": ("New project", "Create"),
            "pl": ("Nowy projekt", "Utwórz"),
            "de": ("Neues Projekt", "Erstellen"),
            "fr": ("Nouveau projet", "Créer"),
            "pt": ("Novo projeto", "Criar"),
        ], preferred: request.locale)
        guard let type = UTType(filenameExtension: "wiresift") else { return failure("project_create_failed") }
        let panel = NSSavePanel()
        panel.title = labels.0
        panel.prompt = labels.1
        panel.allowedContentTypes = [type]
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = "WireSift"
        panel.isExtensionHidden = false
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("project_create_failed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL, url.pathExtension.lowercased() == "wiresift",
              !isInsideTemporaryProject(url) else { return failure("unsupported_project") }
        return await respond(to: request, project: url.standardizedFileURL)
    }

    private func openTemporaryProject() async -> [String: Any] {
        picking = true
        defer { picking = false }
        let url: URL
        let action: Request.Action
        if let existing = temporaryProject {
            url = existing
            action = .open
        } else {
            let parent = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
            let template = parent.appendingPathComponent("wiresift-html-project-XXXXXX").path
            var path = template.utf8CString
            guard let directory = path.withUnsafeMutableBufferPointer({ bytes -> URL? in
                guard let buffer = bytes.baseAddress, let ownPath = mkdtemp(buffer) else { return nil }
                return URL(fileURLWithPath: String(cString: ownPath), isDirectory: true)
            }) else { return failure("project_create_failed") }
            url = directory.appendingPathComponent("Temporary project.wiresift")
            temporaryProject = url
            action = .create
        }
        let reply = await respond(to: Request(action: action), project: url)
        if action == .create, reply["ok"] as? Bool != true, !terminating {
            if !removeTemporaryProject() { NSLog("WireSift could not remove its temporary project.") }
        }
        return reply
    }

    private func isInsideTemporaryProject(_ url: URL) -> Bool {
        guard let temporaryProject else { return false }
        let owned = temporaryProject.deletingLastPathComponent().resolvingSymlinksInPath().path
        let parent = url.deletingLastPathComponent().resolvingSymlinksInPath().path
        return parent == owned || parent.hasPrefix(owned + "/")
    }

    private func discardTemporaryProjectWhenQuitting() {
        guard temporaryProject != nil, capture != nil || !removeTemporaryProject() else { return }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = localized([
            "en": "The temporary project could not be deleted and may remain on disk.",
            "pl": "Nie udało się usunąć projektu tymczasowego. Może pozostać na dysku.",
            "de": "Das temporäre Projekt konnte nicht gelöscht werden und kann auf dem Datenträger verbleiben.",
            "fr": "Le projet temporaire n’a pas pu être supprimé et peut rester sur le disque.",
            "pt": "Não foi possível excluir o projeto temporário. Ele pode permanecer no disco.",
        ], preferred: projectDialogLocale)
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    private func removeTemporaryProject() -> Bool {
        guard let temporaryProject else { return true }
        let directory = temporaryProject.deletingLastPathComponent().path
        let descriptor = Darwin.open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard descriptor >= 0 else {
            guard errno == ENOENT else { return false }
            self.temporaryProject = nil
            return true
        }
        defer { Darwin.close(descriptor) }
        var failed = false
        // Remove only the managed project and its SQLite files, even if the directory contains other work.
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let filename = temporaryProject.lastPathComponent + suffix
            if unlinkat(descriptor, filename, 0) != 0, errno != ENOENT { failed = true }
        }
        if rmdir(directory) != 0, errno != ENOTEMPTY, errno != ENOENT { failed = true }
        if !failed { self.temporaryProject = nil }
        return !failed
    }

    private func requestPassphrase(locale: String?) async -> String? {
        let labels = UnlockLabels.forLanguage(locale)
        let alert = NSAlert()
        alert.messageText = labels.title
        alert.informativeText = labels.instructions
        alert.addButton(withTitle: labels.unlock)
        alert.addButton(withTitle: labels.cancel).keyEquivalent = "\u{1b}"
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 270, height: 24))
        field.placeholderString = labels.passphrase
        field.setAccessibilityLabel(labels.passphrase)
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        let answer = await withCheckedContinuation { continuation in
            alert.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        alert.window.endEditing(for: field)
        let passphrase = answer == .alertFirstButtonReturn ? field.stringValue : nil
        clearPassphrase(field, in: alert.window)
        return passphrase
    }

    private func clearPassphrase(_ field: NSSecureTextField, in window: NSWindow) {
        field.stringValue = ""
        if let editor = window.fieldEditor(false, for: field) as? NSTextView {
            editor.string = ""
            editor.undoManager?.removeAllActions()
        }
    }

    private func createEncryptedCopy(_ request: Request, project: SelectedProject) async -> [String: Any] {
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let labels = CopyLabels.forLanguage(request.locale)
        guard let type = UTType(filenameExtension: "wiresiftx") else { return failure("project_copy_failed") }
        let panel = NSSavePanel()
        panel.title = labels.title
        panel.prompt = labels.create
        panel.allowedContentTypes = [type]
        panel.canCreateDirectories = true
        if project.url != temporaryProject { panel.directoryURL = project.url.deletingLastPathComponent() }
        panel.nameFieldStringValue = project.url.deletingPathExtension().lastPathComponent + " " + labels.suffix + ".wiresiftx"
        panel.isExtensionHidden = false
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("project_copy_failed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL, url.pathExtension.lowercased() == "wiresiftx" else { return failure("project_copy_failed") }
        let destination = url.standardizedFileURL
        guard !isInsideTemporaryProject(destination) else { return failure("project_copy_failed") }
        if FileManager.default.fileExists(atPath: destination.path) { return failure("project_exists") }
        let copyPassphrase = await requestCopyPassphrase(labels, locale: request.locale, generation: generation)
        guard !terminating, generation == rendererGeneration else { return failure("project_copy_failed") }
        guard let copyPassphrase else { return ["ok": true, "cancelled": true] }
        return await respond(to: request, project: project.url, stamp: project.stamp, passphrase: project.passphrase,
                             destination: destination, copyPassphrase: copyPassphrase)
    }

    private func requestCopyPassphrase(_ labels: CopyLabels, locale: String?, generation: Int) async -> String? {
        let alert = NSAlert()
        alert.messageText = labels.title
        alert.informativeText = labels.instructions
        alert.addButton(withTitle: labels.create)
        alert.addButton(withTitle: UnlockLabels.forLanguage(locale).cancel).keyEquivalent = "\u{1b}"
        let accessory = NSView(frame: NSRect(x: 0, y: 0, width: 320, height: 56))
        let passphrase = NSSecureTextField(frame: NSRect(x: 0, y: 32, width: 320, height: 24))
        let confirmation = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        for (field, label) in [(passphrase, labels.passphrase), (confirmation, labels.confirmation)] {
            field.placeholderString = label
            field.setAccessibilityLabel(label)
            accessory.addSubview(field)
        }
        passphrase.nextKeyView = confirmation
        alert.accessoryView = accessory
        alert.window.initialFirstResponder = passphrase
        defer {
            clearPassphrase(passphrase, in: alert.window)
            clearPassphrase(confirmation, in: alert.window)
        }
        while !terminating && generation == rendererGeneration {
            let answer = await withCheckedContinuation { continuation in
                alert.beginSheetModal(for: window) { response in
                    continuation.resume(returning: response)
                }
            }
            alert.window.endEditing(for: passphrase)
            alert.window.endEditing(for: confirmation)
            guard answer == .alertFirstButtonReturn else { return nil }
            let value = passphrase.stringValue
            let valid = validPassphrase(value)
            if valid && value.utf8.elementsEqual(confirmation.stringValue.utf8) { return value }
            alert.informativeText = valid ? labels.mismatch : labels.invalid
            alert.window.initialFirstResponder = valid ? confirmation : passphrase
            clearPassphrase(confirmation, in: alert.window)
        }
        return nil
    }

    private func exportCA(_ request: Request, project: SelectedProject) async -> [String: Any] {
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let title = localized([
            "en": "Export CA certificate", "pl": "Eksportuj certyfikat CA",
            "de": "CA-Zertifikat exportieren", "fr": "Exporter le certificat de l’autorité",
            "pt": "Exportar certificado da CA",
        ], preferred: projectDialogLocale)
        let prompt = localized([
            "en": "Export", "pl": "Eksportuj", "de": "Exportieren", "fr": "Exporter", "pt": "Exportar",
        ], preferred: projectDialogLocale)
        let panel = NSSavePanel()
        panel.title = title
        panel.prompt = prompt
        panel.allowedContentTypes = [UTType(filenameExtension: "pem") ?? .data]
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = "wiresift-ca.pem"
        panel.isExtensionHidden = false
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("ca_export_unconfirmed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL, url.pathExtension.lowercased() == "pem",
              !isInsideTemporaryProject(url) else { return failure("ca_export_failed") }
        return await respond(to: request, project: project.url, stamp: project.stamp,
                             passphrase: project.passphrase, destination: url.standardizedFileURL)
    }

    private func exportReport(_ request: Request, project: SelectedProject) async -> [String: Any] {
        if request.action == .resourceReportSave && !request.matchesResourceReportSave(stamp: project.stamp) {
            return failure("evidence_changed")
        }
        guard let format = request.action == .reviewReportSave ? "json" : request.evidenceFormat,
              let type = UTType(filenameExtension: format) else {
            return failure("evidence_save_failed")
        }
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let labels = localized([
            "en": ("Save redacted evidence", "Save"),
            "pl": ("Zapisz zredagowany dowód", "Zapisz"),
            "de": ("Redigierte Belege speichern", "Speichern"),
            "fr": ("Enregistrer les éléments expurgés", "Enregistrer"),
            "pt": ("Salvar evidência com dados ocultados", "Salvar"),
        ], preferred: request.locale)
        let panel = NSSavePanel()
        switch request.action {
        case .reviewReportSave:
            panel.title = localized([
                "en": "Save passive review report", "pl": "Zapisz raport przeglądu pasywnego",
                "de": "Bericht zur passiven Prüfung speichern", "fr": "Enregistrer le rapport d’analyse passive",
                "pt": "Salvar relatório da análise passiva",
            ], preferred: request.locale)
            panel.nameFieldStringValue = "wiresift-passive-review.json"
        case .resourceReportSave:
            panel.title = localized([
                "en": "Save resource analysis report", "pl": "Zapisz raport analizy zasobów",
                "de": "Bericht zur Ressourcenanalyse speichern", "fr": "Enregistrer le rapport d’analyse des ressources",
                "pt": "Salvar relatório da análise de recursos",
            ], preferred: request.locale)
            panel.nameFieldStringValue = "wiresift-resource-analysis.\(format)"
        default:
            panel.title = labels.0
            panel.nameFieldStringValue = "wiresift-evidence.\(format)"
        }
        panel.prompt = labels.1
        panel.allowedContentTypes = [type]
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("evidence_save_failed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL, url.pathExtension.lowercased() == format,
              !isInsideTemporaryProject(url) else { return failure("evidence_save_failed") }
        return await respond(to: request, project: project.url, stamp: project.stamp, passphrase: project.passphrase,
                             destination: url.standardizedFileURL)
    }

    private func caReply(_ result: [String: Any], request: Request, error: String) -> [String: Any] {
        guard let ok = result["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), ok.boolValue else {
            return failure(error)
        }
        if request.action == .caExport {
            guard Set(result.keys) == ["ok", "sha256"], let fingerprint = Request.digest(result["sha256"]) else {
                return failure(error)
            }
            return ["ok": true, "sha256": fingerprint]
        }
        guard let present = result["present"] as? NSNumber, CFGetTypeID(present) == CFBooleanGetTypeID() else {
            return failure(error)
        }
        if !present.boolValue, request.action == .caStatus, Set(result.keys) == ["ok", "present"] {
            return ["ok": true, "present": false]
        }
        guard present.boolValue, Set(result.keys) == ["ok", "present", "sha256"],
              let fingerprint = Request.digest(result["sha256"]) else { return failure(error) }
        return ["ok": true, "present": true, "sha256": fingerprint]
    }

    private func evidenceReply(_ result: [String: Any], request: Request, error: String) -> [String: Any] {
        guard let id = result["id"] as? String, id == request.id,
              let format = result["format"] as? String, format == request.evidenceFormat,
              let digest = Request.digest(result["digest"]) else { return failure(error) }
        var reply: [String: Any] = ["ok": true, "id": id, "format": format, "digest": digest]
        if request.action == .evidencePreview {
            guard let document = result["document"] as? String, !document.isEmpty,
                  document.utf8.count <= evidenceDocumentLimit,
                  SHA256.hash(data: Data(document.utf8)).map({ String(format: "%02x", $0) }).joined() == digest else {
                return failure(error)
            }
            reply["document"] = document
        } else if digest != request.evidenceDigest {
            return failure(error)
        }
        return reply
    }

    private func reviewReportReply(_ result: [String: Any], request: Request, error: String) -> [String: Any] {
        let failed = failure(error)
        guard let ok = result["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), ok.boolValue,
              let digest = Request.digest(result["digest"]) else { return failed }
        if request.action.exportsReport {
            return Set(result.keys) == ["ok", "digest"] && digest == request.evidenceDigest ? result : failed
        }
        guard Set(result.keys) == ["ok", "document", "digest", "count"],
              let count = result["count"] as? NSNumber, CFGetTypeID(count) != CFBooleanGetTypeID(),
              (0...800).contains(count.intValue), count.doubleValue == Double(count.intValue),
              let document = result["document"] as? String, document.hasSuffix("\n"),
              document.utf8.count <= reviewDocumentLimit else { return failed }
        // The schema uses nine fixed string tokens plus seven per finding. No escapes or duplicate keys are legal.
        guard !document.utf8.contains(0x5c), document.utf8.filter({ $0 == 0x22 }).count == 18 + 14 * count.intValue
        else { return failed }
        let data = Data(document.utf8)
        guard SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == digest,
              let report = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              Set(report.keys) == ["format", "version", "scopeOnly", "coverage", "findings"],
              report["format"] as? String == "wiresift-passive-review",
              let scope = report["scopeOnly"] as? NSNumber, CFGetTypeID(scope) == CFBooleanGetTypeID(),
              scope.boolValue == request.scopeOnly,
              let coverage = report["coverage"] as? [String: Any], Set(coverage.keys) == ["scanned", "skipped", "limited"],
              let findings = report["findings"] as? [[String: Any]], findings.count == count.intValue else { return failed }
        var summary = coverage
        summary["ok"] = true
        summary["version"] = report["version"]
        summary["findings"] = findings
        guard passiveReviewReply(summary)["ok"] as? Bool == true,
              request.reviewRule == nil || findings.allSatisfy({ $0["rule"] as? String == request.reviewRule?.rawValue }),
              request.reviewExchange == nil || (findings.count == 1 && findings[0]["exchangeId"] as? String == request.reviewExchange)
        else { return failed }
        return result
    }

    private func chooseHAR(_ request: Request, project: SelectedProject) async -> [String: Any] {
        approvedHAR = nil
        guard let type = UTType(filenameExtension: "har") else { return failure("har_import_failed") }
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let title = localized([
            "en": "Import HAR", "pl": "Importuj HAR", "de": "HAR importieren", "fr": "Importer un fichier HAR",
            "pt": "Importar HAR",
        ], preferred: request.locale)
        let panel = NSOpenPanel()
        panel.title = title
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [type]
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("har_import_failed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL, url.pathExtension.lowercased() == "har" else { return failure("har_invalid") }
        return await respond(to: request, project: project.url, stamp: project.stamp, passphrase: project.passphrase,
                             importSource: url.standardizedFileURL)
    }

    private func acceptHARPreview(_ result: [String: Any], source: URL?, stamp: String?) -> [String: Any] {
        guard let source, let stamp, let digest = Request.digest(result["digest"]),
              let name = result["name"] as? String, !name.isEmpty, name.utf8.count <= 1024,
              let rows = result["rows"] as? [[String: Any]], rows.count <= harEntryLimit,
              let omitted = result["omittedCount"] as? Int, (0...16 * 1024 * 1024).contains(omitted) else {
            return failure("har_import_failed")
        }
        let fields: Set<String> = ["index", "method", "url", "status", "requestIncomplete", "responseIncomplete"]
        var indexes = Set<Int>()
        for row in rows {
            guard Set(row.keys) == fields, let index = row["index"] as? Int,
                  (1...harEntryLimit).contains(index), indexes.insert(index).inserted,
                  let method = row["method"] as? String, !method.isEmpty, method.utf8.count <= 128,
                  let url = row["url"] as? String, !url.isEmpty, url.utf8.count <= 4096,
                  let status = row["status"] as? Int, (100...599).contains(status),
                  row["requestIncomplete"] is Bool, row["responseIncomplete"] is Bool else {
                return failure("har_import_failed")
            }
        }
        approvedHAR = ApprovedHAR(url: source, stamp: stamp, digest: digest, entries: indexes)
        return ["ok": true, "digest": digest, "name": name, "rows": rows, "omittedCount": omitted]
    }

    private func chooseAPI(_ request: Request, project: SelectedProject) async -> [String: Any] {
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let panel = NSOpenPanel()
        panel.title = localized([
            "en": "Choose OpenAPI definition", "pl": "Wybierz definicję OpenAPI",
            "de": "OpenAPI-Definition auswählen", "fr": "Choisir une définition OpenAPI",
            "pt": "Escolher definição OpenAPI",
        ], preferred: request.locale)
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = ["json", "yaml", "yml"].compactMap { UTType(filenameExtension: $0) }
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("api_compare_failed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL, ["json", "yaml", "yml"].contains(url.pathExtension.lowercased()) else {
            return failure("api_invalid")
        }
        return await respond(to: request, project: project.url, stamp: project.stamp, passphrase: project.passphrase,
                             importSource: url.standardizedFileURL)
    }

    private func acceptAPIComparison(_ result: [String: Any], source: URL?, stamp: String?,
                                     readDigest: String?) -> [String: Any] {
        guard let source, let stamp, let digest = Request.digest(result["digest"]),
              readDigest == nil || readDigest == digest else { return failure("api_compare_failed") }
        let limits = ["name": 1024, "version": 128, "origin": 1024, "prefix": 1024]
        var reply: [String: Any] = ["ok": true, "digest": digest]
        for (field, limit) in limits {
            guard let text = result[field] as? String, text.utf8.count <= limit,
                  (field != "name" && field != "version") || !text.isEmpty else {
                return failure("api_compare_failed")
            }
            reply[field] = text
        }
        guard let rows = result["rows"] as? [[String: Any]], rows.count <= apiResultLimit,
              let omitted = result["observedOmitted"] as? Int, omitted >= 0,
              let operationsOmitted = result["operationsOmitted"] as? Int, operationsOmitted >= 0,
              let capped = result["capped"] as? Bool else { return failure("api_compare_failed") }
        let fields: Set<String> = ["method", "path", "state", "count", "id"]
        for row in rows {
            guard Set(row.keys) == fields, let method = row["method"] as? String, !method.isEmpty, method.utf8.count <= 128,
                  let path = row["path"] as? String, path.hasPrefix("/"), path.utf8.count <= 4096,
                  let state = row["state"] as? String, ["matched", "declared", "observed", "ambiguous"].contains(state),
                  let count = row["count"] as? Int, (0...1000).contains(count) else { return failure("api_compare_failed") }
            if !(row["id"] is NSNull) {
                guard let id = row["id"] as? String, let number = Int64(id), number > 0, String(number) == id else {
                    return failure("api_compare_failed")
                }
            }
        }
        approvedAPI = ApprovedAPI(url: source, stamp: stamp, digest: digest)
        reply["rows"] = rows
        reply["observedOmitted"] = omitted
        reply["operationsOmitted"] = operationsOmitted
        reply["capped"] = capped
        return reply
    }

    private func historyFilter(_ value: Any?) -> [String: Any]? {
        guard let filter = value as? [String: Any],
              Set(filter.keys) == ["id", "name", "query", "statusClass", "bookmarkedOnly"],
              let id = Request.identifier(filter["id"]), let name = filter["name"] as? String,
              !name.isEmpty, name.unicodeScalars.count <= historyFilterNameLimit, !name.utf8.contains(0),
              let query = filter["query"] as? String, query.unicodeScalars.count <= historyFilterQueryLimit,
              !query.utf8.contains(0), let rawStatus = filter["statusClass"],
              let bookmarked = filter["bookmarkedOnly"] as? NSNumber, CFGetTypeID(bookmarked) == CFBooleanGetTypeID() else {
            return nil
        }
        let status: Any
        if rawStatus is NSNull {
            status = rawStatus
        } else {
            guard let validated = Request.historyStatus(rawStatus) else { return nil }
            status = validated
        }
        return ["id": id, "name": name, "query": query, "statusClass": status, "bookmarkedOnly": bookmarked.boolValue]
    }

    private func respond(to request: Request, project url: URL? = nil, stamp: String? = nil, passphrase: String? = nil,
                         destination: URL? = nil, copyPassphrase: String? = nil, importSource: URL? = nil,
                         readDigest: String? = nil, liveSettings: String? = nil) async -> [String: Any] {
        let generation = rendererGeneration
        let job = ProjectCommand(runtime: runtime, project: url, stamp: stamp, request: request, passphrase: passphrase,
                                 destination: destination, copyPassphrase: copyPassphrase, importSource: importSource,
                                 readDigest: readDigest, liveSettings: liveSettings)
        command = job
        let outcome = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: job.run())
            }
        }
        command = nil
        if terminateAfterCommand {
            if finishTermination(NSApp) == .terminateNow { NSApp.reply(toApplicationShouldTerminate: true) }
            return failure(job.publicationUnconfirmed ?? request.action.workspaceWriteUnconfirmed ?? "project_read_failed")
        }
        if request.action == .projectEncryptedCopy {
            guard !terminating, generation == rendererGeneration, case let .response(raw) = outcome,
                  let result = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
                  let ok = result["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID() else {
                return failure("project_copy_unconfirmed")
            }
            if ok.boolValue && Set(result.keys) == ["ok"] { return ["ok": true] }
            let errors = ["project_copy_failed", "project_copy_durability", "project_copy_unconfirmed", "project_changed",
                          "project_busy", "unlock_failed", "project_exists", "encryption_unavailable", "invalid_request"]
            guard !ok.boolValue, Set(result.keys) == ["ok", "error"], let error = result["error"] as? String,
                  errors.contains(error) else { return failure("project_copy_unconfirmed") }
            if error == "project_changed" { project = nil }
            return failure(error)
        }
        guard !terminating, generation == rendererGeneration else { return failure("project_read_failed") }
        let updating = request.action.updatesProject
        let defaultError: String
        switch request.action {
        case .create: defaultError = "project_create_failed"
        case .annotate: defaultError = "annotation_save_unconfirmed"
        case .replay: defaultError = "replay_failed"
        case .workbenchLoad: defaultError = "workbench_load_failed"
        case .scopeLoad: defaultError = "scope_load_failed"
        case .listenerSettingsLoad: defaultError = "listener_settings_load_failed"
        case .organizerLoad: defaultError = "organizer_load_failed"
        case .evidencePreview: defaultError = "evidence_preview_failed"
        case .evidenceSave, .reviewReportSave, .resourceReportSave: defaultError = "evidence_save_unconfirmed"
        case .harPreview: defaultError = "har_import_failed"
        case .apiCompare: defaultError = "api_compare_failed"
        case .passiveReview: defaultError = "passive_review_failed"
        case .reviewReportPreview: defaultError = "review_report_failed"
        case .historyFilters: defaultError = "history_filters_failed"
        case .searchMessages: defaultError = "message_search_failed"
        case .resourceSummary: defaultError = "resource_summary_failed"
        case .resourceReportPreview: defaultError = "resource_report_failed"
        case .caStatus: defaultError = "ca_unavailable"
        case .caEnsure: defaultError = "ca_invalid"
        case .caExport: defaultError = "ca_export_unconfirmed"
        case .diagnostics: defaultError = "diagnostics_unavailable"
        default: defaultError = request.action.workspaceWriteUnconfirmed ?? "project_read_failed"
        }
        if request.action == .replay {
            if case .timedOut = outcome { return failure("replay_timeout") }
            if case .cancelled = outcome { return failure("replay_cancelled") }
        }
        guard case let .response(raw) = outcome,
              var result = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
              let success = result["ok"] as? Bool else {
            if updating { project = nil }
            return failure(defaultError)
        }
        if request.action.usesListenerSettings {
            let expectedKeys: Set<String> = success
                ? (updating ? ["ok", "settings", "_projectStamp"] : ["ok", "settings"]) : ["ok", "error"]
            guard Set(result.keys) == expectedKeys, let ok = result["ok"] as? NSNumber,
                  CFGetTypeID(ok) == CFBooleanGetTypeID() else {
                if updating { project = nil }
                return failure(defaultError)
            }
        }
        if (request.action == .searchMessages || request.action == .resourceSummary || request.action.usesResourceReport) && !success {
            guard Set(result.keys) == ["ok", "error"],
                  let ok = result["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID() else { return failure(defaultError) }
        }
        guard success else {
            let received = result["error"] as? String ?? ""
            let code = backendErrors.contains(received) ? received : defaultError
            if !request.action.selectsProject && (code == "project_changed" || code == "annotation_save_unconfirmed"
                                                     || code == request.action.workspaceWriteUnconfirmed) {
                project = nil
            }
            if request.action == .harImport && code == "har_source_changed" { approvedHAR = nil }
            if request.action == .apiCompare && !request.apiChoose && code == "api_source_changed" { approvedAPI = nil }
            return failure(code)
        }
        if request.action == .diagnostics { return diagnosticReply(result) }
        if request.action.managesCA {
            return caReply(result, request: request, error: defaultError)
        }
        if request.action == .reviewReportPreview || request.action == .reviewReportSave {
            return reviewReportReply(result, request: request, error: defaultError)
        }
        if request.action == .searchMessages {
            return request.acceptsMessageSearchPage(result) ? result : failure(defaultError)
        }
        if request.action == .resourceSummary {
            return request.acceptsResourceSummary(result) ? result : failure(defaultError)
        }
        if request.action.usesResourceReport {
            return request.acceptsResourceReport(result, stamp: stamp) ? result : failure(defaultError)
        }
        let approvedStamp = result.removeValue(forKey: "_projectStamp") as? String
        result.removeValue(forKey: "_passphrase")
        if request.action == .evidencePreview || request.action == .evidenceSave {
            return evidenceReply(result, request: request, error: defaultError)
        }
        if request.action == .harPreview { return acceptHARPreview(result, source: importSource, stamp: stamp) }
        if request.action == .apiCompare { return acceptAPIComparison(result, source: importSource, stamp: stamp, readDigest: readDigest) }
        if request.action == .passiveReview { return passiveReviewReply(result) }
        if request.action == .history && !request.acceptsHistoryPage(result) { return failure(defaultError) }
        if request.action == .historyFilters {
            guard let values = result["filters"] as? [Any], values.count <= historyFilterLimit else { return failure(defaultError) }
            let filters = values.compactMap(historyFilter)
            let ids = Set(filters.compactMap { $0["id"] as? String })
            guard filters.count == values.count, ids.count == values.count else { return failure(defaultError) }
            return ["ok": true, "filters": filters]
        }
        let documentField: (key: String, limit: Int)?
        switch request.action {
        case .workbenchLoad: documentField = ("snapshot", workspaceDocumentLimit)
        case .scopeLoad, .scopeSave: documentField = ("scope", scopeSnapshotLimit)
        case .listenerSettingsLoad, .listenerSettingsSave: documentField = ("settings", listenerSettingsLimit)
        case .organizerLoad, .organizerSave: documentField = ("organizer", workspaceDocumentLimit)
        default: documentField = nil
        }
        var confirmedDocument: [String: Any]?
        if let documentField {
            guard let document = result[documentField.key] as? String, document.utf8.count <= documentField.limit,
                  request.action != .organizerSave || !document.isEmpty else {
                if updating { project = nil }
                return failure(defaultError)
            }
            if request.action == .listenerSettingsSave {
                guard let requested = request.listenerSettings, document.utf8.elementsEqual(requested.utf8) else {
                    project = nil
                    return failure(defaultError)
                }
            }
            let reply: [String: Any] = ["ok": true, documentField.key: document]
            if !updating { return reply }
            confirmedDocument = reply
        }
        if request.action.selectsProject || updating {
            guard let url, let approvedStamp, !approvedStamp.isEmpty, approvedStamp.utf8.count <= 160,
                  request.action != .annotate || (result["id"] as? String == request.id && result["annotation"] is [String: Any]) else {
                if updating { project = nil }
                return failure(defaultError)
            }
            if request.action == .harImport {
                guard let count = request.harEntries?.count, let imported = result["imported"] as? Int,
                      let duplicates = result["duplicates"] as? Int, (0...count).contains(imported),
                      duplicates == count - imported else {
                    project = nil
                    return failure(defaultError)
                }
                project = SelectedProject(url: url, stamp: approvedStamp, passphrase: passphrase)
                return ["ok": true, "imported": imported, "duplicates": duplicates]
            }
            if request.action == .historyFilterSave || request.action == .historyFilterDelete {
                let reply: [String: Any]
                if request.action == .historyFilterSave, let filter = historyFilter(result["filter"]),
                   filter["statusClass"] as? Int == request.statusClass,
                   filter["bookmarkedOnly"] as? Bool == request.bookmarkedOnly {
                    reply = ["ok": true, "filter": filter]
                } else if request.action == .historyFilterDelete,
                          let id = result["id"] as? String, id == request.id {
                    reply = ["ok": true, "id": id]
                } else {
                    project = nil
                    return failure(defaultError)
                }
                project = SelectedProject(url: url, stamp: approvedStamp, passphrase: passphrase)
                return reply
            }
            project = SelectedProject(url: url, stamp: approvedStamp, passphrase: passphrase)
            if request.action.selectsProject {
                captureStatus = .idle
                if url == temporaryProject { result["temporary"] = true }
            }
        }
        if request.action == .workbenchSave { return ["ok": true] }
        return confirmedDocument ?? result
    }

    private func reportTest(_ success: Bool) {
        let message = success ? "The native WKWebView project bridge check passed.\n"
                              : "The native WKWebView project bridge check failed.\n"
        (success ? FileHandle.standardOutput : FileHandle.standardError).write(Data(message.utf8))
    }

    private func finishTest(_ success: Bool) {
        guard !terminating else { return }
        command?.cancel()
        if capture != nil {
            testResultAfterClosing = success
            NSApp.terminate(nil)
            return
        }
        reportTest(success)
        exit(success ? EXIT_SUCCESS : EXIT_FAILURE)
    }
}

@MainActor
private func launchDesktop() {
    var arguments = Array(CommandLine.arguments.dropFirst())
    if arguments == ["--mcp-stdio"] {
        launchHTMLMCP(runtime: htmlRuntime(bundle: Bundle.main.bundleURL))
    }
    if arguments == ["--mcp-native-approval"] {
        runHTMLMCPApproval(runtime: htmlRuntime(bundle: Bundle.main.bundleURL))
        return
    }
    let captureTestFlags = ["--self-test-capture", "--self-test-capture-close"]
    let passphraseFromStdin = (["--self-test", "--self-test-annotation"] + captureTestFlags).contains(arguments.first ?? "")
        && arguments.last == "--passphrase-stdin"
    if passphraseFromStdin { arguments.removeLast() }
    var selfTest: SelfTest?
    if arguments.isEmpty {
        selfTest = nil
    } else if (arguments.count == 2 || arguments.count == 4),
              (["--self-test", "--self-test-create", "--self-test-annotation"] + captureTestFlags).contains(arguments[0]),
              arguments[1].hasPrefix("/"),
              arguments.count == 2 || (!captureTestFlags.contains(arguments[0]) &&
                arguments[2] == "--expect-error" && backendErrors.contains(arguments[3])) {
        let project = URL(fileURLWithPath: arguments[1]).standardizedFileURL
        if captureTestFlags.contains(arguments[0]) && !isCaptureSmokeFixture(project) {
            FileHandle.standardError.write(Data("Invalid capture self-test fixture.\n".utf8))
            exit(EXIT_FAILURE)
        }
        let passphrase = passphraseFromStdin && project.pathExtension.lowercased() == "wiresiftx" ? readTestPassphrase() : nil
        if passphraseFromStdin && passphrase == nil {
            FileHandle.standardError.write(Data("Invalid self-test input.\n".utf8))
            exit(EXIT_FAILURE)
        }
        let action: Request.Action = arguments[0] == "--self-test-create" ? .create : .open
        selfTest = SelfTest(action: action, project: project, expectedError: arguments.count == 4 ? arguments[3] : nil,
                            verifyAnnotation: arguments[0] == "--self-test-annotation",
                            captureClosing: captureTestFlags.contains(arguments[0]) ? arguments[0] == "--self-test-capture-close" : nil,
                            passphrase: passphrase)
    } else {
        FileHandle.standardError.write(Data("Usage: WireSift [--self-test MODE-SPECIFIC OPTIONS]\n".utf8))
        exit(EXIT_FAILURE)
    }

    signal(SIGPIPE, SIG_IGN)
    let app = NSApplication.shared
    let delegate = DesktopApplication(selfTest: selfTest)
    selfTest = nil
    app.delegate = delegate
    app.setActivationPolicy(.regular)
    withExtendedLifetime(delegate) { app.run() }
}

@main
private struct WireSiftDesktopMain {
    @MainActor static func main() { launchDesktop() }
}
