using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace WireSiftDesktop;

internal readonly record struct CaptureListener(string Host, IPAddress Address, ushort Port)
{
    internal static IPAddress? ParseAddress(string? host)
    {
        if (host is not { Length: > 0 and <= 45 } ||
            !host.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F' or ':' or '.') ||
            !IPAddress.TryParse(host, out var address))
            return null;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return address.Equals(IPAddress.IPv6Any) || address.IsIPv4MappedToIPv6 || address.IsIPv6Multicast ? null : address;
        if (host != address.ToString() || address.Equals(IPAddress.Broadcast) || address.GetAddressBytes()[0] is >= 224 and <= 239)
            return null;
        return address;
    }
}
internal readonly record struct ResourceBranch(string Kind, string Origin, string Path);

internal sealed record BridgeRequest(
    int Id, string Action, string? Locale, Dictionary<string, JsonElement> Fields,
    IReadOnlyList<CaptureListener>? CaptureListeners = null, IReadOnlyList<ResourceBranch>? ResourceBranches = null)
{
    internal bool SelectsProject => Action is "open" or "create" or "createTemporary";
    internal bool ControlsCapture => Action is "captureStart" or "captureStatus" or "captureStop";
    internal bool ReadsCapture => Action is "history" or "message" or "messageHead" or "messageChunk" or "resources" or "workbenchLoad" or "replayPrepare" or "diagnostics";
    internal bool UsesLargeWorkspaceFrame => Action is "workbenchLoad" or "workbenchSave" or "organizerLoad" or "organizerSave";
    internal bool UsesScope => Action is "scopeLoad" or "scopeSave";
    internal bool UsesListenerSettings => Action is "listenerSettingsLoad" or "listenerSettingsSave";
    internal bool UsesEvidence => Action is "evidencePreview" or "evidenceSave";
    internal bool UsesReviewReport => Action is "reviewReportPreview" or "reviewReportSave";
    internal bool UsesResourceReport => Action is "resourceReportPreview" or "resourceReportSave";
    internal bool SavesReport => Action is "evidenceSave" or "reviewReportSave" or "resourceReportSave";
    internal bool CopiesProject => Action == "projectEncryptedCopy";
    internal bool ManagesCa => Action is "caStatus" or "caEnsure" or "caExport";
    internal bool ExportsCa => Action == "caExport";
    internal string ReportFormat => Action == "reviewReportSave" ? "json" : Fields["format"].GetString()!;
    internal bool UsesHar => Action is "harPreview" or "harImport";
    internal bool UsesApi => Action == "apiCompare";
    internal bool UsesHistoryFilters => Action is "historyFilters" or "historyFilterSave" or "historyFilterDelete";
    internal bool WritesProject => Action is "create" or "annotate" or "workbenchSave" or "scopeSave" or
        "organizerSave" or "harImport" or "historyFilterSave" or "historyFilterDelete" or "listenerSettingsSave";
    internal string? ReplayAttempt => Fields.TryGetValue("attempt", out var attempt) ? attempt.GetString() : null;
}

internal sealed record Selection(string Path, string? Stamp, string? Passphrase)
{
    public override string ToString() => nameof(Selection);
}

internal sealed class BridgeResult(JsonObject value)
{
    internal JsonObject Value { get; set; } = value;
    internal bool IsSuccess => Value["ok"] is JsonValue success && success.TryGetValue<bool>(out var ok) && ok;
    internal string? Error => ProjectBridge.String(Value["error"]);
    internal bool SelectionUnconfirmed => Error is "project_changed" or "annotation_save_unconfirmed" or
        "workbench_save_unconfirmed" or "scope_save_unconfirmed" or "organizer_save_unconfirmed" or "har_import_unconfirmed" or
        "history_filter_save_unconfirmed" or "listener_settings_save_unconfirmed";
}

internal sealed class ReplayOperation(string attempt)
{
    private readonly object gate = new();
    private Process? process;
    private bool cancelled;
    private bool completed;

    internal bool TryCancel(string? requested)
    {
        lock (gate)
        {
            if (requested != attempt || cancelled || completed) return false;
            if (process is not null)
            {
                try
                {
                    if (process.HasExited) return false;
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception error) when (error is InvalidOperationException or Win32Exception or NotSupportedException)
                {
                    return false;
                }
            }
            cancelled = true;
            return true;
        }
    }

    internal bool TryStart(Process helper)
    {
        lock (gate)
        {
            if (cancelled || !helper.Start()) return false;
            process = helper;
            return true;
        }
    }

    internal BridgeResult Complete(BridgeResult result)
    {
        lock (gate)
        {
            completed = true;
            process = null;
            return cancelled ? new BridgeResult(ProjectBridge.Failure("replay_cancelled")) : result;
        }
    }
}

internal static class ProjectBridge
{
    internal const int ResponseLimit = 512 * 1024;
    internal const int ControlLimit = 8192;
    internal const int ExtendedReadCommandLimit = 32 * 1024;
    private const int MutationLimit = 32768;
    private const int ReplayLimit = 32768;
    private const int LiveReplayLimit = 48 * 1024;
    private const int WorkspaceSnapshotLimit = 4 * 1024 * 1024;
    internal const int WorkspaceFrameLimit = 9 * 1024 * 1024;
    private const int ScopeSnapshotLimit = 96 * 1024;
    private const int ScopeFrameLimit = 256 * 1024;
    private const int ListenerSettingsLimit = 16384;
    private const int EvidenceDocumentLimit = 16 * 1024;
    private const int HarEntryLimit = 200;
    private const int ApiRowLimit = 384;
    private const int HistoryFilterNameLimit = 80;
    private const int HistoryFilterQueryLimit = 1024;
    private const int HistoryFilterLimit = 100;
    private const int HistoryFilterFrameLimit = 1024 * 1024;
    private const int MessageSearchQueryLimit = 256;
    private const int MessageSearchPageLimit = 50;
    private const int MessageSearchScanLimit = 200;
    private const int ResourceSummaryScanLimit = 1000;
    private const int ResourceSummaryUrlLimit = 100;
    private const int ResourceSummaryParameterLimit = 64;
    private const int ResourceSummaryWitnessLimit = 5;
    private const int ResourceSummaryPathBytes = 8192;
    private const int ResourceSummaryDisplayPathBytes = 512;
    private const int ResourceSummaryBranchLimit = 8;
    private const int ResourceReportDocumentLimit = 256 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly Dictionary<string, string[]> Fields = new(StringComparer.Ordinal)
    {
        ["open"] = ["action", "locale"],
        ["create"] = ["action", "locale"],
        ["createTemporary"] = ["action", "locale"],
        ["setLocale"] = ["action", "locale"],
        ["setPreference"] = ["action", "key", "value"],
        ["diagnostics"] = ["action"],
        ["history"] = ["action", "query", "before", "after", "through", "scopeOnly", "statusClass", "bookmarkedOnly", "source"],
        ["searchMessages"] = ["action", "query", "location", "caseSensitive", "scopeOnly", "before"],
        ["historyFilters"] = ["action"],
        ["historyFilterSave"] = ["action", "name", "query", "statusClass", "bookmarkedOnly"],
        ["historyFilterDelete"] = ["action", "id"],
        ["resources"] = ["action", "before", "scopeOnly"],
        ["resourceSummary"] = ["action", "kind", "origin", "path", "scopeOnly", "additionalBranches"],
        ["resourceReportPreview"] = ["action", "kind", "origin", "path", "scopeOnly", "additionalBranches", "format"],
        ["resourceReportSave"] = ["action", "kind", "origin", "path", "scopeOnly", "additionalBranches", "format", "digest", "receipt", "locale"],
        ["message"] = ["action", "id"],
        ["messageHead"] = ["action", "id", "side"],
        ["messageChunk"] = ["action", "id", "side", "offset", "limit"],
        ["annotate"] = ["action", "id", "note", "bookmarked"],
        ["replay"] = ["action", "id", "origin", "method", "path", "contentType", "bodyBase64", "attempt", "headers"],
        ["cancelReplay"] = ["action", "attempt"],
        ["workbenchLoad"] = ["action"],
        ["workbenchSave"] = ["action", "snapshot"],
        ["scopeLoad"] = ["action"],
        ["scopeSave"] = ["action", "scope"],
        ["listenerSettingsLoad"] = ["action"],
        ["listenerSettingsSave"] = ["action", "settings"],
        ["organizerLoad"] = ["action"],
        ["organizerSave"] = ["action", "organizer"],
        ["evidencePreview"] = ["action", "id", "format"],
        ["evidenceSave"] = ["action", "id", "format", "digest", "locale"],
        ["harPreview"] = ["action", "locale"],
        ["projectEncryptedCopy"] = ["action", "locale"],
        ["harImport"] = ["action", "digest", "entries"],
        ["apiCompare"] = ["action", "origin", "prefix", "choose", "locale"],
        ["passiveReview"] = ["action", "scopeOnly"],
        ["reviewReportPreview"] = ["action", "scopeOnly", "rule", "exchangeId"],
        ["reviewReportSave"] = ["action", "scopeOnly", "rule", "exchangeId", "digest", "locale"],
        ["captureStart"] = ["action", "bindHost", "port", "additionalListeners"],
        ["captureStatus"] = ["action"],
        ["captureStop"] = ["action"],
        ["browserOpen"] = ["action", "listenerIndex"],
        ["caStatus"] = ["action"],
        ["caEnsure"] = ["action"],
        ["caExport"] = ["action"],
    };
    private static readonly HashSet<string> Errors = new(StringComparer.Ordinal) {
        "unsupported_project", "invalid_request", "project_read_failed", "not_found", "project_busy", "project_changed",
        "unlock_failed", "encryption_unavailable", "project_create_failed", "project_created_unavailable", "project_exists",
        "project_copy_failed", "project_copy_durability", "project_copy_unconfirmed",
        "annotation_save_failed", "annotation_save_unconfirmed",
        "replay_invalid_destination", "replay_failed", "replay_timeout", "replay_cancelled",
        "replay_tls_untrusted", "replay_tls_failed", "replay_upstream_failed",
        "workbench_load_failed", "workbench_save_failed", "workbench_save_unconfirmed",
        "scope_load_failed", "scope_save_failed", "scope_save_unconfirmed", "invalid_scope",
        "listener_settings_load_failed", "listener_settings_save_failed", "listener_settings_save_unconfirmed", "invalid_listener_settings",
        "organizer_load_failed", "organizer_save_failed", "organizer_save_unconfirmed", "invalid_organizer",
        "evidence_preview_failed", "evidence_save_failed", "evidence_exists", "evidence_changed", "evidence_save_unconfirmed",
        "har_invalid", "har_limit", "har_source_changed", "har_import_failed", "har_import_unconfirmed",
        "api_invalid", "api_limit", "api_source_changed", "api_compare_failed", "api_origin_invalid",
        "passive_review_failed", "review_report_failed",
        "message_search_failed",
        "resource_summary_failed",
        "resource_report_failed",
        "history_filters_failed", "history_filter_name_conflict", "history_filter_limit",
        "history_filter_save_failed", "history_filter_save_unconfirmed",
        "ca_unavailable", "ca_invalid", "ca_missing", "ca_export_failed", "ca_exists", "ca_export_unconfirmed",
        "diagnostics_unavailable",
    };

    internal static BridgeRequest? Parse(string raw, out int id)
    {
        id = 0;
        if (raw.Length > WorkspaceFrameLimit) return null;
        try
        {
            using var document = JsonDocument.Parse(raw, new JsonDocumentOptions { MaxDepth = 4 });
            if (document.RootElement.ValueKind != JsonValueKind.Object) return null;
            var envelope = document.RootElement;
            if (envelope.TryGetProperty("id", out var tag) && tag.ValueKind == JsonValueKind.Number &&
                tag.TryGetInt32(out var parsed) && parsed > 0) id = parsed;
            if (id == 0 || !envelope.TryGetProperty("request", out var request) ||
                envelope.EnumerateObject().Count() != 2 || request.ValueKind != JsonValueKind.Object ||
                !request.TryGetProperty("action", out var operation) || operation.ValueKind != JsonValueKind.String ||
                operation.GetString() is not string action || !Fields.TryGetValue(action, out var allowed)) return null;
            bool usesLargeWorkspaceFrame = action is "workbenchLoad" or "workbenchSave" or "organizerLoad" or "organizerSave";
            bool usesResourceReport = action is "resourceReportPreview" or "resourceReportSave";
            bool usesResourceSelection = usesResourceReport || action == "resourceSummary";
            int expandedFrameLimit = usesLargeWorkspaceFrame ? WorkspaceFrameLimit :
                action == "scopeSave" ? ScopeFrameLimit : usesResourceSelection ? ExtendedReadCommandLimit : 0;
            if (expandedFrameLimit > 0 ? StrictUtf8.GetByteCount(raw) > expandedFrameLimit : raw.Length > MutationLimit * 2)
                return null;

            string? locale = null;
            var validated = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var item in request.EnumerateObject())
            {
                if (!allowed.Contains(item.Name, StringComparer.Ordinal) || validated.ContainsKey(item.Name)) return null;
                var field = item.Value;
                switch (item.Name)
                {
                    case "locale":
                        if (field.ValueKind != JsonValueKind.String || field.GetString() is not string requested ||
                            !DialogCopy.Supports(requested)) return null;
                        locale = requested;
                        break;
                    case "key":
                        if (field.ValueKind != JsonValueKind.String || !DesktopPreferences.ValidKey(field.GetString())) return null;
                        break;
                    case "value":
                        if (field.ValueKind != JsonValueKind.String || !DesktopPreferences.ValidValue(field.GetString())) return null;
                        break;
                    case "id":
                    case "before":
                    case "after":
                    case "through":
                    case "attempt":
                        if (item.Name == "before" && action != "searchMessages" && field.ValueKind == JsonValueKind.Null) break;
                        if (field.ValueKind != JsonValueKind.String || !IsIdentifier(field.GetString())) return null;
                        break;
                    case "side":
                        if (field.ValueKind != JsonValueKind.String || field.GetString() is not ("request" or "response")) return null;
                        break;
                    case "offset":
                        if (field.ValueKind != JsonValueKind.Number || !field.TryGetInt64(out long offset) ||
                            offset is < 0 or > 9007199254740991) return null;
                        break;
                    case "limit":
                        if (field.ValueKind != JsonValueKind.Number || !field.TryGetInt32(out int bodyLimit) ||
                            bodyLimit is < 1 or > 32768) return null;
                        break;
                    case "query":
                        if (field.ValueKind != JsonValueKind.String) return null;
                        var query = field.GetString();
                        if (action == "searchMessages" ? !ValidMessageSearchQuery(query) : !ValidText(query, HistoryFilterQueryLimit))
                            return null;
                        break;
                    case "location":
                        if (field.ValueKind != JsonValueKind.String || field.GetString() is not string location ||
                            (location != "all" && !IsMessageSearchField(location)))
                            return null;
                        break;
                    case "kind":
                        if (field.ValueKind != JsonValueKind.String ||
                            field.GetString() is not ("origin" or "directory" or "path")) return null;
                        break;
                    case "note":
                        if (field.ValueKind != JsonValueKind.String || !ValidText(field.GetString(), 4096)) return null;
                        break;
                    case "name":
                        if (field.ValueKind != JsonValueKind.String || !ValidHistoryFilterName(field.GetString())) return null;
                        break;
                    case "statusClass":
                        if (field.ValueKind != JsonValueKind.Null && (field.ValueKind != JsonValueKind.Number ||
                            !field.TryGetInt32(out int statusClass) || statusClass is < 1 or > 5)) return null;
                        break;
                    case "source":
                        if (field.ValueKind != JsonValueKind.String || field.GetString() is not ("recorded" or "har")) return null;
                        break;
                    case "rule":
                        if (field.ValueKind != JsonValueKind.Null &&
                            (field.ValueKind != JsonValueKind.String || PassiveRuleOccurrenceLimit(field.GetString()) == 0)) return null;
                        break;
                    case "exchangeId":
                        if (field.ValueKind != JsonValueKind.Null &&
                            (field.ValueKind != JsonValueKind.String || !IsIdentifier(field.GetString()))) return null;
                        break;
                    case "origin":
                    case "method":
                    case "path":
                    case "contentType":
                    case "bodyBase64":
                        if (field.ValueKind != JsonValueKind.String) return null;
                        var text = field.GetString();
                        bool valid = action switch
                        {
                            "apiCompare" => FitsUtf8(text, 1024),
                            _ when usesResourceSelection => item.Name == "origin"
                                ? ValidResourceSummaryOrigin(text)
                                : text == "" || ValidResourceSummaryPath(text, ResourceSummaryPathBytes),
                            _ => ValidText(text, ReplayLimit),
                        };
                        if (!valid) return null;
                        break;
                    case "prefix":
                        if (field.ValueKind != JsonValueKind.String || !FitsUtf8(field.GetString(), 1024)) return null;
                        break;
                    case "snapshot":
                    case "organizer":
                        if (field.ValueKind != JsonValueKind.String || !FitsUtf8(field.GetString(), WorkspaceSnapshotLimit)) return null;
                        break;
                    case "scope":
                        if (field.ValueKind != JsonValueKind.String || !FitsUtf8(field.GetString(), ScopeSnapshotLimit)) return null;
                        break;
                    case "settings":
                        if (field.ValueKind != JsonValueKind.String || !ValidListenerSettingsFrame(field.GetString())) return null;
                        break;
                    case "format":
                        if (field.ValueKind != JsonValueKind.String ||
                            (usesResourceReport ? field.GetString() is not ("html" or "json") :
                                field.GetString() is not ("har" or "json"))) return null;
                        break;
                    case "digest":
                    case "receipt":
                    case "sha256":
                        if (field.ValueKind != JsonValueKind.String || !IsDigest(field.GetString())) return null;
                        break;
                    case "entries":
                        if (!ValidHarEntries(field)) return null;
                        break;
                    case "headers":
                        if (action != "replay" || !ValidReplayHeaders(field)) return null;
                        break;
                    case "bookmarked":
                    case "bookmarkedOnly":
                    case "caseSensitive":
                    case "scopeOnly":
                    case "choose":
                        if (field.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return null;
                        break;
                    case "bindHost":
                        if (field.ValueKind != JsonValueKind.String) return null;
                        break;
                    case "port":
                        if (field.ValueKind != JsonValueKind.Number || !field.TryGetUInt16(out _)) return null;
                        break;
                    case "listenerIndex":
                        if (field.ValueKind != JsonValueKind.Number || !field.TryGetInt32(out int listenerIndex) ||
                            listenerIndex is < 0 or >= 8) return null;
                        break;
                }
                validated.Add(item.Name, field.Clone());
            }
            if (action == "setLocale" && locale is null) return null;
            if (action == "setPreference" && validated.Count != allowed.Length) return null;
            if (action == "history" && validated.TryGetValue("after", out var afterCursor) &&
                afterCursor.ValueKind != JsonValueKind.Null && validated.TryGetValue("before", out var beforeCursor) &&
                beforeCursor.ValueKind != JsonValueKind.Null) return null;
            IReadOnlyList<ResourceBranch>? branches = null;
            if (usesResourceSelection)
            {
                int missingOptionalFields = (action == "resourceReportSave" && locale is null ? 1 : 0) +
                                            (validated.ContainsKey("additionalBranches") ? 0 : 1);
                if (validated.Count != allowed.Length - missingOptionalFields ||
                    (branches = ParseResourceBranches(validated)) is null) return null;
            }
            IReadOnlyList<CaptureListener>? listeners = null;
            if (action == "captureStart" && (listeners = ParseCaptureListeners(validated)) is null) return null;
            if ((action is ("message" or "messageHead" or "messageChunk") && validated.Count != allowed.Length) ||
                (action == "annotate" && validated.Count != 4) ||
                (action == "searchMessages" && validated.Count != allowed.Length - (validated.ContainsKey("before") ? 0 : 1)) ||
                (action == "replay" && validated.Count != allowed.Length - (validated.ContainsKey("attempt") ? 0 : 1)
                    - (validated.ContainsKey("headers") ? 0 : 1)) ||
                (action is ("evidencePreview" or "reviewReportPreview") && validated.Count != allowed.Length) ||
                (action is ("evidenceSave" or "reviewReportSave") && validated.Count != allowed.Length - (locale is null ? 1 : 0)) ||
                (action == "harImport" && validated.Count != allowed.Length) ||
                (action is ("historyFilterSave" or "historyFilterDelete" or "passiveReview") && validated.Count != allowed.Length) ||
                (action == "apiCompare" && validated.Count != allowed.Length - (locale is null ? 1 : 0)) ||
                ((usesLargeWorkspaceFrame || action is ("browserOpen" or "cancelReplay" or "scopeLoad" or "scopeSave" or
                  "listenerSettingsLoad" or "listenerSettingsSave" or "caStatus" or "caEnsure" or "caExport")) &&
                 validated.Count != allowed.Length))
                return null;
            if (action is ("reviewReportPreview" or "reviewReportSave") &&
                validated["exchangeId"].ValueKind != JsonValueKind.Null && validated["rule"].ValueKind == JsonValueKind.Null)
                return null;
            return new BridgeRequest(id, action, locale, validated, listeners, branches);
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    private static IReadOnlyList<CaptureListener>? ParseCaptureListeners(Dictionary<string, JsonElement> fields)
    {
        if (!fields.TryGetValue("bindHost", out var host) || host.GetString() is not { } hostName ||
            CaptureListener.ParseAddress(hostName) is not { } address ||
            !fields.TryGetValue("port", out var port)) return null;
        var first = new CaptureListener(hostName, address, port.GetUInt16());
        if (!fields.TryGetValue("additionalListeners", out var entries)) return [first];
        if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() is < 1 or > 7) return null;

        var listeners = new List<CaptureListener> { first };
        var fixedPorts = new HashSet<ushort>();
        if (first.Port != 0) fixedPorts.Add(first.Port);
        foreach (var entry in entries.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object || entry.EnumerateObject().Count() != 2 ||
                !entry.TryGetProperty("bindHost", out var bindHost) || bindHost.ValueKind != JsonValueKind.String ||
                bindHost.GetString() is not { } extraHost || CaptureListener.ParseAddress(extraHost) is not { } extraAddress ||
                !entry.TryGetProperty("port", out var bindPort) || bindPort.ValueKind != JsonValueKind.Number ||
                !bindPort.TryGetUInt16(out var requested) || (requested != 0 && !fixedPorts.Add(requested)))
                return null;
            listeners.Add(new CaptureListener(extraHost, extraAddress, requested));
        }
        return listeners;
    }

    internal static bool IsIdentifier(string? value) =>
        value is { Length: > 0 and <= 19 } &&
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long number) && number > 0 &&
        number.ToString(CultureInfo.InvariantCulture) == value;

    private static bool IsDigest(string? value) =>
        value is { Length: 64 } && value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static bool ValidHarEntries(JsonElement field)
    {
        if (field.ValueKind != JsonValueKind.Array || field.GetArrayLength() is < 1 or > HarEntryLimit) return false;
        var seen = new HashSet<int>();
        foreach (var item in field.EnumerateArray())
            if (item.ValueKind != JsonValueKind.Number || !item.TryGetInt32(out int index) ||
                index is < 1 or > HarEntryLimit || !seen.Add(index)) return false;
        return true;
    }

    private static bool ValidReplayHeaders(JsonElement field)
    {
        if (field.ValueKind != JsonValueKind.Array || field.GetArrayLength() > 64) return false;
        foreach (var entry in field.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Array || entry.GetArrayLength() != 2) return false;
            using var parts = entry.EnumerateArray();
            if (!parts.MoveNext() || parts.Current.ValueKind != JsonValueKind.String ||
                parts.Current.GetString() is not { Length: > 0 and <= 256 }) return false;
            if (!parts.MoveNext() || parts.Current.ValueKind != JsonValueKind.String ||
                parts.Current.GetString() is not { Length: <= 8192 }) return false;
        }
        return true;
    }

    private static bool ValidText(string? value, int limit)
    {
        if (value is null || value.Length > limit * 2 || value.Contains('\0') || !FitsUtf8(value, limit * 4)) return false;
        int count = 0;
        foreach (var rune in value.EnumerateRunes())
            if (++count > limit) return false;
        return true;
    }

    private static bool ValidHistoryFilterName(string? value) =>
        ValidText(value, HistoryFilterNameLimit) && !string.IsNullOrWhiteSpace(value);

    private static bool ValidMessageSearchQuery(string? value) =>
        !string.IsNullOrWhiteSpace(value) && !value.Contains('\0') && FitsUtf8(value, MessageSearchQueryLimit);

    private static bool IsMessageSearchField(string? value) =>
        value is "requestHeaders" or "requestBody" or "responseHeaders" or "responseBody" or "notes";

    private static bool ValidResourceSummaryOrigin(string? origin) =>
        origin is { Length: > 0 and <= 512 } && origin.All(character => character is >= '!' and <= '~');

    private static bool ValidResourceSummaryPath(string? path, int bytes) =>
        path is { Length: > 0 } && path[0] == '/' && FitsUtf8(path, bytes) &&
        !path.Any(character => character is ' ' or '?' or '#' || char.IsControl(character));

    private static bool ValidResourceSummaryBranch(string? kind, string path) => kind switch
    {
        "origin" => path.Length == 0,
        "directory" => path.EndsWith('/') && ValidResourceSummaryPath(path, ResourceSummaryPathBytes),
        "path" => ValidResourceSummaryPath(path, ResourceSummaryPathBytes),
        _ => false,
    };

    private static IReadOnlyList<ResourceBranch>? ParseResourceBranches(Dictionary<string, JsonElement> fields)
    {
        var first = new ResourceBranch(fields["kind"].GetString()!, fields["origin"].GetString()!, fields["path"].GetString()!);
        if (!ValidResourceSummaryBranch(first.Kind, first.Path)) return null;
        if (!fields.TryGetValue("additionalBranches", out var extra)) return [first];
        if (extra.ValueKind != JsonValueKind.Array || extra.GetArrayLength() is < 1 or >= ResourceSummaryBranchLimit)
            return null;

        var branches = new List<ResourceBranch> { first };
        int pathBytes = StrictUtf8.GetByteCount(first.Path);
        foreach (var entry in extra.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object || entry.EnumerateObject().Count() != 3 ||
                !entry.TryGetProperty("kind", out var kind) || kind.ValueKind != JsonValueKind.String ||
                !entry.TryGetProperty("origin", out var origin) || origin.ValueKind != JsonValueKind.String ||
                !entry.TryGetProperty("path", out var path) || path.ValueKind != JsonValueKind.String)
                return null;
            var branch = new ResourceBranch(kind.GetString()!, origin.GetString()!, path.GetString()!);
            if (!ValidResourceSummaryOrigin(branch.Origin) || !ValidResourceSummaryBranch(branch.Kind, branch.Path) ||
                branches.Contains(branch)) return null;
            pathBytes += StrictUtf8.GetByteCount(branch.Path);
            if (pathBytes > ResourceSummaryPathBytes) return null;
            branches.Add(branch);
        }
        return branches;
    }

    internal static bool ValidListenerSettingsFrame(string? value) =>
        value is { Length: > 0 } && FitsUtf8(value, ListenerSettingsLimit);

    internal static bool ValidWorkbenchSnapshotFrame(string? value) =>
        value is not null && FitsUtf8(value, WorkspaceSnapshotLimit);

    private static bool FitsUtf8(string? value, int limit)
    {
        if (value is null || value.Length > limit) return false;
        try { return StrictUtf8.GetByteCount(value) <= limit; }
        catch (EncoderFallbackException) { return false; }
    }

    internal static bool ValidPassphrase(string? value)
    {
        if (value is not { Length: > 0 and <= 1024 } || value.Contains('\0')) return false;
        try { return StrictUtf8.GetByteCount(value) <= 1024; }
        catch (EncoderFallbackException) { return false; }
    }

    internal static string? String(JsonNode? value) =>
        value is JsonValue text && text.TryGetValue<string>(out var result) ? result : null;

    internal static JsonObject Failure(string error) => new() { ["ok"] = false, ["error"] = error };

    internal static string Fallback(string action) => action switch
    {
        "diagnostics" => "diagnostics_unavailable",
        "browserOpen" => "browser_launch_failed",
        "create" or "createTemporary" => "project_create_failed",
        "projectEncryptedCopy" => "project_copy_unconfirmed",
        "caStatus" => "ca_unavailable",
        "caEnsure" => "ca_invalid",
        "caExport" => "ca_export_unconfirmed",
        "annotate" => "annotation_save_unconfirmed",
        "replay" => "replay_failed",
        "workbenchLoad" => "workbench_load_failed",
        "workbenchSave" => "workbench_save_unconfirmed",
        "scopeLoad" => "scope_load_failed",
        "scopeSave" => "scope_save_unconfirmed",
        "listenerSettingsLoad" => "listener_settings_load_failed",
        "listenerSettingsSave" => "listener_settings_save_unconfirmed",
        "organizerLoad" => "organizer_load_failed",
        "organizerSave" => "organizer_save_unconfirmed",
        "evidencePreview" => "evidence_preview_failed",
        "evidenceSave" or "reviewReportSave" or "resourceReportSave" => "evidence_save_unconfirmed",
        "harPreview" => "har_invalid",
        "harImport" => "har_import_unconfirmed",
        "apiCompare" => "api_compare_failed",
        "passiveReview" => "passive_review_failed",
        "searchMessages" => "message_search_failed",
        "resourceSummary" => "resource_summary_failed",
        "resourceReportPreview" => "resource_report_failed",
        "reviewReportPreview" => "review_report_failed",
        "historyFilters" => "history_filters_failed",
        "historyFilterSave" or "historyFilterDelete" => "history_filter_save_unconfirmed",
        _ => "project_read_failed",
    };

    private static string QuoteUtf8(string value)
    {
        // Preserve valid supplementary characters as UTF-8 rather than doubling their byte budget.
        var text = new StringBuilder(value.Length + 2).Append('"');
        foreach (char character in value)
        {
            if (character is '"' or '\\') text.Append('\\').Append(character);
            else if (character < 0x20)
                text.Append(character switch
                {
                    '\b' => "\\b",
                    '\f' => "\\f",
                    '\n' => "\\n",
                    '\r' => "\\r",
                    '\t' => "\\t",
                    _ => "\\u" + ((int)character).ToString("x4", CultureInfo.InvariantCulture),
                });
            else text.Append(character);
        }
        return text.Append('"').ToString();
    }

    internal static string SerializeReply(int id, JsonObject result)
    {
        if (result["filters"] is JsonArray filters) return SerializeHistoryFilters(id, filters);
        if (result.Count == 5 && result["ok"] is JsonValue success && success.TryGetValue<bool>(out var ok) && ok &&
            String(result["format"]) is ("html" or "json") and { } format &&
            String(result["document"]) is { } document && String(result["digest"]) is { } digest &&
            String(result["receipt"]) is { } receipt)
        {
            // Preserve UTF-8 so escaping does not expand valid report content past the renderer frame limit.
            string reply = "{\"id\":" + id.ToString(CultureInfo.InvariantCulture) + ",\"result\":{\"ok\":true,\"format\":" +
                QuoteUtf8(format) + ",\"document\":" + QuoteUtf8(document) + ",\"digest\":" + QuoteUtf8(digest) +
                ",\"receipt\":" + QuoteUtf8(receipt) + "}}";
            if (StrictUtf8.GetByteCount(reply) <= ResponseLimit) return reply;
            result = Failure(Fallback("resourceReportPreview"));
        }
        string field = result.ContainsKey("snapshot") ? "snapshot" : result.ContainsKey("organizer") ? "organizer" : "scope";
        if (String(result[field]) is { } snapshot)
        {
            // Preserve UTF-8 so escaping does not expand a valid snapshot past its frame limit.
            string reply = "{\"id\":" + id.ToString(CultureInfo.InvariantCulture) +
                           ",\"result\":{\"ok\":true,\"" + field + "\":" + QuoteUtf8(snapshot) + "}}";
            if (StrictUtf8.GetByteCount(reply) <= (field == "scope" ? ResponseLimit : WorkspaceFrameLimit)) return reply;
            result = Failure(field switch
            {
                "snapshot" => "workbench_load_failed",
                "organizer" => "organizer_load_failed",
                _ => "scope_load_failed",
            });
        }
        return new JsonObject { ["id"] = id, ["result"] = result }.ToJsonString();
    }

    private static string SerializeHistoryFilters(int id, JsonArray filters)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartObject();
        writer.WriteNumber("id", id);
        writer.WriteStartObject("result");
        writer.WriteBoolean("ok", true);
        writer.WriteStartArray("filters");
        foreach (var filter in filters)
        {
            writer.WriteStartObject();
            foreach (var (key, value) in filter!.AsObject())
            {
                writer.WritePropertyName(key);
                if (String(value) is { } text) writer.WriteRawValue(QuoteUtf8(text));
                else if (value is null) writer.WriteNullValue();
                else value.WriteTo(writer);
            }
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
        writer.WriteEndObject();
        writer.Flush();
        return buffer.WrittenCount <= HistoryFilterFrameLimit ? StrictUtf8.GetString(buffer.WrittenSpan) :
            new JsonObject { ["id"] = id, ["result"] = Failure(Fallback("historyFilters")) }.ToJsonString();
    }

    internal static ArrayBufferWriter<byte> BuildCommand(
        BridgeRequest request, string? passphrase, Selection? captureProject = null, string? destination = null,
        string? source = null, string? sourceDigest = null, string? copyPassphrase = null,
        string? liveSettings = null)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartObject();
        writer.WriteString("action", request.Action);
        foreach (var (name, value) in request.Fields)
        {
            if (name is "action" or "locale" or "attempt" or "choose") continue;
            writer.WritePropertyName(name);
            if (value.ValueKind == JsonValueKind.String)
                writer.WriteRawValue(QuoteUtf8(value.GetString()!));
            else if (name == "additionalBranches")
            {
                writer.WriteStartArray();
                foreach (var branch in request.ResourceBranches!.Skip(1))
                {
                    writer.WriteStartObject();
                    writer.WriteString("kind", branch.Kind);
                    writer.WriteString("origin", branch.Origin);
                    writer.WritePropertyName("path");
                    writer.WriteRawValue(QuoteUtf8(branch.Path));
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
            }
            else
                value.WriteTo(writer);
        }
        if (captureProject is not null)
        {
            writer.WritePropertyName("_projectPath");
            writer.WriteRawValue(QuoteUtf8(captureProject.Path));
            writer.WriteString("_projectStamp", captureProject.Stamp);
        }
        if (passphrase is not null)
        {
            writer.WritePropertyName("_passphrase");
            writer.WriteRawValue(QuoteUtf8(passphrase));
        }
        if (destination is not null && (request.SavesReport || request.CopiesProject || request.ExportsCa))
        {
            writer.WritePropertyName("_destination");
            writer.WriteRawValue(QuoteUtf8(destination));
        }
        if (copyPassphrase is not null && request.CopiesProject)
        {
            writer.WritePropertyName("_copyPassphrase");
            writer.WriteRawValue(QuoteUtf8(copyPassphrase));
        }
        if (source is not null && (request.UsesHar || request.UsesApi))
        {
            writer.WritePropertyName("_source");
            writer.WriteRawValue(QuoteUtf8(source));
        }
        if (sourceDigest is not null && request.UsesApi && !request.Fields["choose"].GetBoolean())
            writer.WriteString("_digest", sourceDigest);
        if (liveSettings is not null && request.Action == "replay")
        {
            writer.WritePropertyName("_liveSettings");
            writer.WriteRawValue(QuoteUtf8(liveSettings));
        }
        writer.WriteEndObject();
        writer.Flush();
        return buffer;
    }

    internal static string HelperPath => Path.Combine(AppContext.BaseDirectory, "Runtime", "WireSiftProject.exe");

    internal static ProcessStartInfo StartHelper(string action)
    {
        var start = new ProcessStartInfo(HelperPath)
        {
            WorkingDirectory = Path.GetDirectoryName(HelperPath)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add(action);
        foreach (string key in start.Environment.Keys.ToArray())
            if (key.StartsWith("PYTHON", StringComparison.OrdinalIgnoreCase) || key.StartsWith("_PYI_", StringComparison.OrdinalIgnoreCase))
                start.Environment.Remove(key);
        return start;
    }

    internal static async Task<BridgeResult> RunAsync(
        BridgeRequest request, Selection? selection, CancellationToken lifetime, ReplayOperation? replay = null,
        string? destination = null, string? source = null, string? sourceDigest = null, string? copyPassphrase = null,
        string? liveSettings = null)
    {
        BridgeResult Complete(BridgeResult result) => replay?.Complete(result) ?? result;

        bool diagnostics = request.Action == "diagnostics";
        var fallback = Fallback(request.Action);
        var beforeDispatch = request.Action switch
        {
            "evidenceSave" or "reviewReportSave" or "resourceReportSave" => "evidence_save_failed",
            "projectEncryptedCopy" => "project_copy_failed",
            "caExport" => "ca_export_failed",
            "harImport" => "har_import_failed",
            "historyFilterSave" or "historyFilterDelete" => "history_filter_save_failed",
            "listenerSettingsSave" => "listener_settings_save_failed",
            _ => fallback,
        };
        if (selection is null) return Complete(new BridgeResult(Failure("no_project")));
        if (selection?.Stamp is null &&
            (request.Action is "replay" or "passiveReview" or "searchMessages" or "resourceSummary" or "diagnostics" ||
             request.UsesLargeWorkspaceFrame || request.UsesScope ||
             request.UsesEvidence || request.UsesReviewReport || request.UsesResourceReport || request.UsesHar || request.UsesApi ||
             request.UsesHistoryFilters || request.CopiesProject || request.UsesListenerSettings || request.ManagesCa))
            return Complete(new BridgeResult(Failure("no_project")));
        if (request.SavesReport && destination is null)
            return Complete(new BridgeResult(Failure("evidence_save_failed")));
        if (request.ExportsCa && destination is null)
            return Complete(new BridgeResult(Failure("ca_export_failed")));
        if (request.Action == "resourceReportSave" &&
            (selection?.Stamp is not { } reportStamp || !ResourceReportReceiptMatches(request, reportStamp)))
            return Complete(new BridgeResult(Failure("evidence_changed")));
        if (request.CopiesProject && (destination is null || !ValidPassphrase(copyPassphrase)))
            return Complete(new BridgeResult(Failure("project_copy_failed")));
        if (request.UsesHar && source is null)
            return Complete(new BridgeResult(Failure("har_source_changed")));
        if (request.UsesApi && (source is null || (!request.Fields["choose"].GetBoolean() && !IsDigest(sourceDigest))))
            return Complete(new BridgeResult(Failure("api_source_changed")));
        if (liveSettings is not null && (request.Action != "replay" || !ValidListenerSettingsFrame(liveSettings)))
            return Complete(new BridgeResult(Failure("replay_failed")));
        var command = BuildCommand(request, liveSettings is not null ? null : selection?.Passphrase,
                                   destination: destination, source: source, sourceDigest: sourceDigest,
                                   copyPassphrase: copyPassphrase, liveSettings: liveSettings);
        int limit = request.UsesLargeWorkspaceFrame ? WorkspaceFrameLimit : request.Action switch
        {
            "annotate" or "evidenceSave" or "reviewReportSave" or "projectEncryptedCopy" or "harPreview" or "harImport" or
                "apiCompare" or "historyFilterSave" or "listenerSettingsSave" => MutationLimit,
            "replay" when liveSettings is not null => LiveReplayLimit,
            "replay" => ReplayLimit,
            "history" or "resourceSummary" or "resourceReportPreview" or "resourceReportSave" => ExtendedReadCommandLimit,
            "scopeSave" => ScopeFrameLimit,
            _ => ControlLimit,
        };
        if (command.WrittenCount > limit)
        {
            command.Clear();
            return Complete(new BridgeResult(Failure("invalid_request")));
        }

        string mode = request.Action switch
        {
            "replay" when liveSettings is not null => "replay-live",
            "create" or "annotate" or "replay" => request.Action,
            "workbenchSave" => "workbench-save",
            "scopeSave" => "scope-save",
            "listenerSettingsSave" => "listener-settings-save",
            "organizerSave" => "organizer-save",
            "evidenceSave" or "reviewReportSave" or "resourceReportSave" => "evidence-save",
            "caEnsure" => "ca-ensure",
            "caExport" => "ca-export",
            "projectEncryptedCopy" => "encrypted-copy",
            "harImport" => "har-import",
            "historyFilterSave" or "historyFilterDelete" => "history-filter",
            _ => "read",
        };
        var start = StartHelper($"--desktop-project-{mode}");
        if (selection is not null)
        {
            start.ArgumentList.Add(selection.Path);
            if (selection.Stamp is not null) start.ArgumentList.Add(selection.Stamp);
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        // Windows process termination cannot let the helper clean up its encrypted staging file.
        // On normal close the host drains an approved copy before cancelling its lifetime.
        if (!request.CopiesProject) deadline.CancelAfter(TimeSpan.FromSeconds(8));
        using var process = new Process { StartInfo = start };
        bool dispatched = false;
        try
        {
            deadline.Token.ThrowIfCancellationRequested();
            dispatched = replay?.TryStart(process) ?? process.Start();
            if (!dispatched)
                return Complete(new BridgeResult(Failure(beforeDispatch)));
            using var terminate = deadline.Token.Register(() => Stop(process));
            var write = WriteInputAsync(process.StandardInput.BaseStream, command, deadline.Token);
            int replyLimit = request.UsesLargeWorkspaceFrame ? WorkspaceFrameLimit : request.Action == "historyFilters"
                ? HistoryFilterFrameLimit : ResponseLimit;
            var read = ReadOutputAsync(process.StandardOutput.BaseStream, replyLimit, deadline.Token);
            var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, 8192, deadline.Token);
            await Task.WhenAll(write, read, stderr, process.WaitForExitAsync(deadline.Token)).ConfigureAwait(false);
            if (process.ExitCode == 0 && JsonNode.Parse(await read.ConfigureAwait(false)) is JsonObject result &&
                result["ok"] is JsonValue success && success.TryGetValue<bool>(out bool ok))
            {
                if (diagnostics && ok) return new BridgeResult(VerifyDiagnostics(result));
                if (ok) return Complete(new BridgeResult(result));
                if ((request.Action is ("searchMessages" or "resourceSummary") || request.UsesResourceReport) && result.Count != 2)
                    return Complete(new BridgeResult(Failure(fallback)));
                string? code = String(result["error"]);
                return Complete(new BridgeResult(Failure(code is not null && Errors.Contains(code) ? code : fallback)));
            }
        }
        catch (Exception error) when (error is IOException or OperationCanceledException or JsonException or
                                      InvalidOperationException or ArgumentException or Win32Exception)
        {
            Stop(process);
        }
        finally
        {
            command.Clear();
        }
        if (request.Action == "replay" && deadline.IsCancellationRequested && !lifetime.IsCancellationRequested)
            return Complete(new BridgeResult(Failure("replay_timeout")));
        return Complete(new BridgeResult(Failure(dispatched ? fallback : beforeDispatch)));
    }

    private static readonly Dictionary<string, (string Module, string Severity)> DiagnosticEvents = new(StringComparer.Ordinal)
    {
        ["proxy_started"] = ("proxy", "info"), ["proxy_bind_failed"] = ("proxy", "error"),
        ["proxy_config_invalid"] = ("proxy", "warning"), ["proxy_network_failed"] = ("proxy", "warning"),
        ["tls_verification_failed"] = ("tls", "warning"), ["writer_failed"] = ("storage", "error"),
        ["relay_started"] = ("relay", "info"), ["relay_bind_failed"] = ("relay", "error"),
        ["relay_config_invalid"] = ("relay", "warning"), ["relay_network_failed"] = ("relay", "warning"),
        ["listener_dropped"] = ("capture", "warning"), ["queue_dropped"] = ("capture", "warning"),
        ["capture_stopped"] = ("capture", "info"),
        ["diagnostic_details_dropped"] = ("capture", "warning"),
    };

    internal static bool ValidDiagnostics(JsonObject result) => ReferenceEquals(VerifyDiagnostics(result), result);

    private static JsonObject VerifyDiagnostics(JsonObject result)
    {
        var unavailable = Failure("diagnostics_unavailable");
        if (result.Count != 2 || result["events"] is not JsonArray events || events.Count > 512) return unavailable;

        foreach (var item in events)
        {
            if (item is not JsonObject record || (record.Count != 6 && record.Count != 7) ||
                !record.TryGetPropertyValue("session", out var rawSession) ||
                String(record["event"]) is not { } code || !DiagnosticEvents.TryGetValue(code, out var metadata) ||
                String(record["severity"]) != metadata.Severity || String(record["module"]) != metadata.Module ||
                String(record["timeUtc"]) is not { Length: 24 } timestamp ||
                !DateTimeOffset.TryParseExact(timestamp, "yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture,
                                              DateTimeStyles.AssumeUniversal, out _) || !IsIdentifier(String(record["count"])))
                return unavailable;
            if (rawSession is not null && (String(rawSession) is not { Length: 36 } session ||
                !Guid.TryParseExact(session, "D", out var id) || id.ToString("D") != session)) return unavailable;
            if (record.Count == 7)
            {
                if (record["detail"] is not JsonObject detail || detail.Count != 4 ||
                    !ValidDetailText(detail, "code", 64, false) || !ValidDetailText(detail, "stage", 64, false) ||
                    !ValidDetailText(detail, "host", 255, true) || !ValidDetailText(detail, "reason", 256, false))
                    return unavailable;
            }
        }
        return result;
    }

    private static bool ValidDetailText(JsonObject detail, string key, int limit, bool host)
    {
        if (!detail.TryGetPropertyValue(key, out var value)) return false;
        if (value is null) return true;
        var text = String(value);
        return text is { Length: > 0 } && text.Length <= limit &&
            text.All(character => host
                ? character is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '.' or ':' or '[' or ']' or '-'
                : character is >= 'a' and <= 'z' or >= '0' and <= '9' or '_');
    }

    private static async Task WriteInputAsync(Stream input, ArrayBufferWriter<byte> command, CancellationToken cancellation)
    {
        try
        {
            await input.WriteAsync(command.WrittenMemory, cancellation).ConfigureAwait(false);
            await input.FlushAsync(cancellation).ConfigureAwait(false);
        }
        finally
        {
            command.Clear();
            await input.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task<byte[]> ReadOutputAsync(Stream output, int limit, CancellationToken cancellation)
    {
        using var bytes = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            int read = await output.ReadAsync(buffer, cancellation).ConfigureAwait(false);
            if (read == 0) return bytes.ToArray();
            if (bytes.Length + read > limit) throw new IOException("Project reply exceeded its limit.");
            bytes.Write(buffer, 0, read);
        }
    }

    internal static void Stop(Process process)
    {
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
        catch (Exception error) when (error is InvalidOperationException or Win32Exception or NotSupportedException)
        {
        }
    }

    internal static Selection? Approve(BridgeRequest request, Selection selection, BridgeResult result,
                                       string? sourceDigest = null)
    {
        if (!result.IsSuccess) return null;
        if (request.CopiesProject)
        {
            result.Value = result.Value.Count == 1 ? new JsonObject { ["ok"] = true } : Failure(Fallback(request.Action));
            return null;
        }
        if (request.ManagesCa)
        {
            result.Value = VerifyCaReply(request, result.Value);
            return null;
        }
        if (request.UsesReviewReport)
        {
            result.Value = VerifyReviewReport(request, result.Value);
            return null;
        }
        if (request.UsesResourceReport)
        {
            result.Value = VerifyResourceReport(request, selection.Stamp, result.Value);
            return null;
        }
        if (request.UsesListenerSettings)
        {
            bool saving = request.WritesProject;
            var settings = String(result.Value["settings"]);
            var confirmedStamp = String(result.Value["_projectStamp"]);
            if (result.Value.Count != (saving ? 3 : 2) || !ValidListenerSettingsFrame(settings) ||
                (saving && (confirmedStamp is not { Length: > 0 and <= 160 } ||
                            settings != request.Fields["settings"].GetString())))
            {
                result.Value = Failure(Fallback(request.Action));
                return null;
            }
            result.Value = new JsonObject { ["ok"] = true, ["settings"] = settings };
            return saving ? selection with { Stamp = confirmedStamp } : null;
        }
        if (request.Action == "searchMessages")
        {
            if (!ValidMessageSearchPage(request, result.Value)) result.Value = Failure(Fallback(request.Action));
            return null;
        }
        if (request.Action == "resourceSummary")
        {
            if (!ValidResourceSummary(request, result.Value)) result.Value = Failure(Fallback(request.Action));
            return null;
        }
        var stamp = String(result.Value["_projectStamp"]);
        result.Value.Remove("_projectStamp");
        result.Value.Remove("_passphrase");
        if (request.UsesEvidence)
        {
            result.Value = VerifyEvidence(request, result.Value);
            return null;
        }
        if (request.Action == "harPreview")
        {
            result.Value = VerifyHarPreview(result.Value);
            return null;
        }
        if (request.Action == "harImport")
        {
            result.Value = VerifyHarImport(request, result.Value, stamp);
            return result.IsSuccess ? selection with { Stamp = stamp } : null;
        }
        if (request.UsesApi)
        {
            result.Value = VerifyApiComparison(result.Value, sourceDigest);
            return null;
        }
        if (request.Action == "passiveReview")
        {
            result.Value = VerifyPassiveReview(result.Value);
            return null;
        }
        if (request.Action == "history")
        {
            if (!ValidHistoryPage(request, result.Value)) result.Value = Failure(Fallback(request.Action));
            return null;
        }
        if (request.UsesHistoryFilters)
        {
            result.Value = VerifyHistoryFilterReply(request, result.Value);
            if (!result.IsSuccess || !request.WritesProject) return null;
        }
        if (request.Action == "workbenchLoad")
        {
            var snapshot = String(result.Value["snapshot"]);
            result.Value = FitsUtf8(snapshot, WorkspaceSnapshotLimit)
                ? new JsonObject { ["ok"] = true, ["snapshot"] = snapshot }
                : Failure(Fallback(request.Action));
            return null;
        }
        if (request.UsesScope || request.Action is "organizerLoad" or "organizerSave")
        {
            string field = request.UsesScope ? "scope" : "organizer";
            var snapshot = String(result.Value[field]);
            int limit = request.UsesScope ? ScopeSnapshotLimit : WorkspaceSnapshotLimit;
            if (!FitsUtf8(snapshot, limit) || (request.Action == "organizerSave" && string.IsNullOrEmpty(snapshot)))
            {
                result.Value = Failure(Fallback(request.Action));
                return null;
            }
            result.Value = new JsonObject { ["ok"] = true, [field] = snapshot };
            if (!request.WritesProject) return null;
        }
        if (!request.SelectsProject && !request.WritesProject) return null;
        bool validReply = request.Action switch
        {
            "open" or "create" => String(result.Value["project"]) is { Length: > 0 } && result.Value["rows"] is JsonArray,
            "annotate" => String(result.Value["id"]) == request.Fields["id"].GetString() &&
                          result.Value["annotation"] is JsonObject annotation &&
                          String(annotation["note"]) == request.Fields["note"].GetString() &&
                          annotation["bookmarked"] is JsonValue flag && flag.TryGetValue<bool>(out var bookmarked) &&
                          bookmarked == request.Fields["bookmarked"].GetBoolean(),
            _ => true,
        };
        if (stamp is not { Length: > 0 and <= 160 } || !validReply)
        {
            result.Value = Failure(Fallback(request.Action));
            return null;
        }
        if (request.Action == "workbenchSave") result.Value = new JsonObject { ["ok"] = true };
        return selection with { Stamp = stamp };
    }

    private static JsonObject VerifyCaReply(BridgeRequest request, JsonObject reply)
    {
        var failed = Failure(Fallback(request.Action));
        if (reply["ok"] is not JsonValue success || !success.TryGetValue<bool>(out bool ok) || !ok)
            return failed;
        if (request.ExportsCa)
        {
            var digest = String(reply["sha256"]);
            return reply.Count == 2 && IsDigest(digest)
                ? new JsonObject { ["ok"] = true, ["sha256"] = digest } : failed;
        }
        if (reply["present"] is not JsonValue presence || !presence.TryGetValue<bool>(out bool present))
            return failed;
        if (!present)
            return request.Action == "caStatus" && reply.Count == 2
                ? new JsonObject { ["ok"] = true, ["present"] = false } : failed;
        var fingerprint = String(reply["sha256"]);
        return reply.Count == 3 && IsDigest(fingerprint)
            ? new JsonObject { ["ok"] = true, ["present"] = true, ["sha256"] = fingerprint } : failed;
    }

    private static JsonObject VerifyPassiveReview(JsonObject reply)
    {
        var failed = Failure("passive_review_failed");
        if (reply.Count != 6 || reply["version"] is not JsonValue version || !version.TryGetValue<int>(out int protocol) || protocol != 1 ||
            reply["scanned"] is not JsonValue scannedValue || !scannedValue.TryGetValue<int>(out int scanned) || scanned is < 0 or > 200 ||
            reply["skipped"] is not JsonValue skippedValue || !skippedValue.TryGetValue<int>(out int skipped) || skipped < 0 || skipped > 200 - scanned ||
            reply["limited"] is not JsonValue limited || !limited.TryGetValue<bool>(out _) ||
            reply["findings"] is not JsonArray findings || findings.Count > 4 * scanned)
            return failed;

        var exchanges = new HashSet<string>(StringComparer.Ordinal);
        var seen = new HashSet<(string Exchange, string Rule)>();
        foreach (var finding in findings)
        {
            if (finding is not JsonObject row || row.Count != 4 || String(row["exchangeId"]) is not string exchange ||
                !IsIdentifier(exchange) || String(row["rule"]) is not string rule ||
                String(row["source"]) is not ("recorded" or "har") ||
                row["occurrences"] is not JsonValue occurrences || !occurrences.TryGetValue<int>(out int count))
                return failed;
            int limit = PassiveRuleOccurrenceLimit(rule);
            if (count < 1 || count > limit || !seen.Add((exchange, rule))) return failed;
            exchanges.Add(exchange);
        }
        return exchanges.Count <= scanned ? reply : failed;
    }

    private static int PassiveRuleOccurrenceLimit(string? rule) => rule switch
    {
        "cookie_secure_missing" or "cookie_samesite_none_insecure" => 8192,
        "hsts_missing" or "nosniff_missing" => 1,
        _ => 0,
    };

    private static string ResourceReportReceipt(BridgeRequest request, string stamp, string digest)
    {
        var branches = request.ResourceBranches!;
        var first = branches[0];
        char scope = request.Fields["scopeOnly"].GetBoolean() ? '1' : '0';
        if (branches.Count == 1)
        {
            var single = $"wiresift-resource-report-v1\n{stamp}\n{first.Kind}\n{first.Origin}\n{first.Path}\n{scope}\n{request.ReportFormat}\n{digest}";
            return Convert.ToHexStringLower(SHA256.HashData(StrictUtf8.GetBytes(single)));
        }
        var input = new List<string>
        {
            "wiresift-resource-report-v2", stamp, scope.ToString(), branches.Count.ToString(CultureInfo.InvariantCulture),
        };
        foreach (var branch in branches)
            input.AddRange([branch.Kind, branch.Origin, branch.Path]);
        input.AddRange([request.ReportFormat, digest]);
        return Convert.ToHexStringLower(SHA256.HashData(StrictUtf8.GetBytes(string.Join('\n', input))));
    }

    internal static bool ResourceReportReceiptMatches(BridgeRequest request, string stamp) =>
        request.Fields["receipt"].GetString() == ResourceReportReceipt(request, stamp, request.Fields["digest"].GetString()!);

    private static JsonObject VerifyResourceReport(BridgeRequest request, string? stamp, JsonObject result)
    {
        var failed = Failure(Fallback(request.Action));
        if (String(result["digest"]) is not { } digest || !IsDigest(digest) || String(result["format"]) != request.ReportFormat)
            return failed;
        if (request.SavesReport)
            return result.Count == 3 && digest == request.Fields["digest"].GetString() ? result : failed;
        var document = String(result["document"]);
        if (result.Count != 5 || stamp is null || string.IsNullOrEmpty(document) || document.Contains('\0') ||
            !FitsUtf8(document, ResourceReportDocumentLimit) ||
            String(result["receipt"]) != ResourceReportReceipt(request, stamp, digest))
            return failed;
        return Convert.ToHexStringLower(SHA256.HashData(StrictUtf8.GetBytes(document))) == digest ? result : failed;
    }

    private static JsonObject VerifyReviewReport(BridgeRequest request, JsonObject result)
    {
        var failed = Failure(Fallback(request.Action));
        var digest = String(result["digest"]);
        if (!IsDigest(digest)) return failed;
        if (request.SavesReport)
            return result.Count == 2 && digest == request.Fields["digest"].GetString() ? result : failed;
        var document = String(result["document"]);
        if (result.Count != 4 || !ReadInt(result["count"], 0, 800, out int count) ||
            document is null || !document.EndsWith('\n') || !FitsUtf8(document, 256 * 1024) ||
            Convert.ToHexStringLower(SHA256.HashData(StrictUtf8.GetBytes(document))) != digest)
            return failed;
        // The schema uses nine fixed string tokens plus seven per finding. No escapes or duplicate keys are legal.
        if (document.Contains('\\') || document.Count(character => character == '"') != 18 + 14 * count)
            return failed;
        try
        {
            if (JsonNode.Parse(document, documentOptions: new JsonDocumentOptions { MaxDepth = 8 }) is not JsonObject report ||
                report.Count != 5 || String(report["format"]) != "wiresift-passive-review" ||
                report["scopeOnly"] is not JsonValue scope || !scope.TryGetValue<bool>(out bool scopeOnly) ||
                scopeOnly != request.Fields["scopeOnly"].GetBoolean() ||
                report["coverage"] is not JsonObject coverage || coverage.Count != 3 ||
                report["findings"] is not JsonArray findings || findings.Count != count)
                return failed;
            JsonObject summary = new() {
                ["ok"] = true, ["version"] = report["version"]?.DeepClone(),
                ["scanned"] = coverage["scanned"]?.DeepClone(), ["skipped"] = coverage["skipped"]?.DeepClone(),
                ["limited"] = coverage["limited"]?.DeepClone(), ["findings"] = findings.DeepClone(),
            };
            if (!ReferenceEquals(summary, VerifyPassiveReview(summary))) return failed;
            string? rule = request.Fields["rule"].GetString();
            string? exchange = request.Fields["exchangeId"].GetString();
            if ((rule is not null && findings.Any(row => String(row!["rule"]) != rule)) ||
                (exchange is not null && (count != 1 || String(findings[0]!["exchangeId"]) != exchange)))
                return failed;
            return result;
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or ArgumentException)
        {
            return failed;
        }
    }

    internal static bool ValidHistoryPage(BridgeRequest request, JsonObject reply)
    {
        if (reply.Count != 4 || String(reply["project"]) is not { Length: > 0 } ||
            reply["rows"] is not JsonArray rows || !reply.ContainsKey("nextBefore") ||
            (reply["nextBefore"] is not null && !IsIdentifier(String(reply["nextBefore"])))) return false;

        var source = request.Fields.TryGetValue("source", out var sourceField) ? sourceField.GetString() : null;
        foreach (var row in rows)
        {
            if (row is not JsonObject record) return false;
            var rowSource = String(record["source"]);
            if (rowSource is not ("recorded" or "har") || (source is not null && rowSource != source)) return false;
        }
        return true;
    }

    internal static bool ValidResourcePage(JsonObject reply) =>
        reply.Count == 5 && String(reply["project"]) is { Length: > 0 } &&
        reply["rows"] is JsonArray rows && rows.Count <= 200 && ReadInt(reply["omittedCount"], 0, 200 - rows.Count, out _) &&
        reply.ContainsKey("nextBefore") && (reply["nextBefore"] is null || IsIdentifier(String(reply["nextBefore"]))) &&
        rows.All(row => row is JsonObject);

    private static bool ValidMessageSearchPage(BridgeRequest request, JsonObject reply)
    {
        try
        {
            if (reply.Count != 5 || reply["rows"] is not JsonArray rows || rows.Count > MessageSearchPageLimit ||
                !reply.ContainsKey("nextBefore") || !ReadInt(reply["scanned"], rows.Count, MessageSearchScanLimit, out int scanned) ||
                !ReadInt(reply["incomplete"], 0, scanned, out _)) return false;

            var location = request.Fields["location"].GetString();
            long? before = request.Fields.TryGetValue("before", out var cursor)
                ? long.Parse(cursor.GetString()!, CultureInfo.InvariantCulture) : null;
            long? lastId = before;
            foreach (var item in rows)
            {
                if (item is not JsonObject row || row.Count != 5 || String(row["id"]) is not string id ||
                    !IsIdentifier(id) || !ValidText(String(row["method"]), 80) || !ValidText(String(row["url"]), 1024) ||
                    !ReadInt(row["status"], 100, 599, out _) || row["fields"] is not JsonArray fields ||
                    fields.Count is < 1 or > 5) return false;

                long number = long.Parse(id, CultureInfo.InvariantCulture);
                if (lastId is long upperBound && number >= upperBound) return false;
                lastId = number;
                var matchingFields = new HashSet<string>(StringComparer.Ordinal);
                foreach (var field in fields)
                    if (String(field) is not string name || !IsMessageSearchField(name) ||
                        (location != "all" && name != location) || !matchingFields.Add(name)) return false;
            }

            if (reply["nextBefore"] is null) return true;
            var nextBefore = String(reply["nextBefore"]);
            if ((scanned != MessageSearchScanLimit && rows.Count != MessageSearchPageLimit) || !IsIdentifier(nextBefore))
                return false;
            long next = long.Parse(nextBefore!, CultureInfo.InvariantCulture);
            return (before is null || next < before) && (lastId is null || next <= lastId);
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or ArgumentException)
        {
            return false;
        }
    }

    private static bool ValidResourceSummary(BridgeRequest request, JsonObject reply)
    {
        try
        {
            if (reply.Count != 12 || !ReadInt(reply["scanned"], 0, ResourceSummaryScanLimit, out int scanned) ||
                !ReadInt(reply["matched"], 0, scanned, out int matched) ||
                !ReadInt(reply["incomplete"], 0, matched, out _) ||
                reply["limited"] is not JsonValue limited || !limited.TryGetValue<bool>(out bool capped) ||
                (capped && scanned != ResourceSummaryScanLimit) ||
                !ReadInt(reply["urlsWithParameters"], 0, matched, out int withParameters) ||
                !ReadInt(reply["urlsWithoutParameters"], 0, matched - withParameters, out int withoutParameters) ||
                !ReadInt(reply["urlsUnknown"], 0, matched - withParameters - withoutParameters, out int unknown) ||
                reply["urls"] is not JsonArray urls ||
                reply["parameters"] is not JsonArray parameters || parameters.Count > ResourceSummaryParameterLimit ||
                !ReadInt(reply["parametersOmitted"], 0, matched * 64, out int parametersOmitted) ||
                (parametersOmitted > 0 && parameters.Count != ResourceSummaryParameterLimit))
                return false;

            int totalUrls = withParameters + withoutParameters + unknown;
            if (urls.Count != Math.Min(totalUrls, ResourceSummaryUrlLimit) ||
                !ReadInt(reply["urlsOmitted"], 0, totalUrls, out int urlsOmitted) || urls.Count + urlsOmitted != totalUrls)
                return false;

            int parameterizedUrls = withParameters;
            var branches = request.ResourceBranches!;
            var origins = branches.Count > 1 ? branches.Select(branch => branch.Origin).ToHashSet(StringComparer.Ordinal) : null;
            var urlIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var url in urls)
            {
                if (url is not JsonObject row || row.Count != (origins is null ? 3 : 4) ||
                    !ValidResourceSummaryReference(row, urlIds, origins)) return false;
                switch (String(row["state"]))
                {
                    case "with" when withParameters > 0: --withParameters; break;
                    case "without" when withoutParameters > 0: --withoutParameters; break;
                    case "unknown" when unknown > 0: --unknown; break;
                    default: return false;
                }
            }

            var names = new HashSet<(string Source, string Name)>();
            foreach (var item in parameters)
            {
                if (item is not JsonObject row || row.Count != 4) return false;
                var source = String(row["source"]);
                if (source is not ("query" or "form") ||
                    String(row["name"]) is not { Length: > 0 } name || !ValidText(name, 128) || name.Any(char.IsControl) ||
                    !names.Add((source, name)) ||
                    !ReadInt(row["count"], 1, parameterizedUrls, out int count) ||
                    row["witnesses"] is not JsonArray witnesses ||
                    witnesses.Count != Math.Min(count, ResourceSummaryWitnessLimit))
                    return false;

                var witnessIds = new HashSet<string>(StringComparer.Ordinal);
                foreach (var witness in witnesses)
                    if (witness is not JsonObject reference || reference.Count != (origins is null ? 2 : 3) ||
                        !ValidResourceSummaryReference(reference, witnessIds, origins))
                        return false;
            }
            return true;
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or ArgumentException)
        {
            return false;
        }
    }

    private static bool ValidResourceSummaryReference(JsonObject row, HashSet<string> ids, HashSet<string>? origins)
    {
        if (String(row["id"]) is not { } id || !IsIdentifier(id) || !ids.Add(id)) return false;
        int pathLimit = ResourceSummaryDisplayPathBytes;
        if (origins is not null)
        {
            if (String(row["origin"]) is not { } origin || !origins.Contains(origin)) return false;
            pathLimit -= Encoding.UTF8.GetByteCount(origin);
        }
        return ValidResourceSummaryPath(String(row["path"]), pathLimit);
    }

    private static JsonObject VerifyEvidence(BridgeRequest request, JsonObject result)
    {
        string id = request.Fields["id"].GetString()!;
        string format = request.Fields["format"].GetString()!;
        var digest = String(result["digest"]);
        var failure = Fallback(request.Action);
        if (String(result["id"]) != id || String(result["format"]) != format || !IsDigest(digest))
            return Failure(failure);
        var payload = new JsonObject { ["ok"] = true, ["id"] = id, ["format"] = format, ["digest"] = digest };
        if (request.SavesReport)
            return digest == request.Fields["digest"].GetString() ? payload : Failure(failure);
        var document = String(result["document"]);
        if (string.IsNullOrEmpty(document) || !FitsUtf8(document, EvidenceDocumentLimit) ||
            Convert.ToHexStringLower(SHA256.HashData(StrictUtf8.GetBytes(document))) != digest)
            return Failure(failure);
        payload["document"] = document;
        return payload;
    }

    private static bool ValidHistoryFilter(JsonObject value) =>
        value.Count == 5 && IsIdentifier(String(value["id"])) &&
        ValidHistoryFilterName(String(value["name"])) && ValidText(String(value["query"]), HistoryFilterQueryLimit) &&
        value.ContainsKey("statusClass") && (value["statusClass"] is null || ReadInt(value["statusClass"], 1, 5, out _)) &&
        value["bookmarkedOnly"] is JsonValue flag && flag.TryGetValue<bool>(out _);

    private static JsonObject VerifyHistoryFilterReply(BridgeRequest request, JsonObject result)
    {
        if (request.Action == "historyFilters" && result.Count == 2 &&
            result["filters"] is JsonArray filters && filters.Count <= HistoryFilterLimit)
        {
            var identifiers = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in filters)
                if (item is not JsonObject preset || !ValidHistoryFilter(preset) || !identifiers.Add(String(preset["id"])!))
                    return Failure(Fallback(request.Action));
            return result;
        }
        if (request.Action == "historyFilterSave" && result.Count == 2 &&
            result["filter"] is JsonObject savedFilter && ValidHistoryFilter(savedFilter))
        {
            var requestedStatus = request.Fields["statusClass"];
            bool matchingStatus = requestedStatus.ValueKind == JsonValueKind.Null ? savedFilter["statusClass"] is null :
                ReadInt(savedFilter["statusClass"], 1, 5, out int status) && status == requestedStatus.GetInt32();
            if (matchingStatus && savedFilter["bookmarkedOnly"]!.GetValue<bool>() == request.Fields["bookmarkedOnly"].GetBoolean())
                return result;
        }
        if (request.Action == "historyFilterDelete" && result.Count == 2 && String(result["id"]) == request.Fields["id"].GetString())
            return result;
        return Failure(Fallback(request.Action));
    }

    private static bool ReadInt(JsonNode? node, int minimum, int maximum, out int number)
    {
        number = 0;
        return node is JsonValue value && value.TryGetValue(out number) && number >= minimum && number <= maximum;
    }

    private static JsonObject VerifyHarPreview(JsonObject result)
    {
        var digest = String(result["digest"]);
        var name = String(result["name"]);
        if (!IsDigest(digest) || string.IsNullOrEmpty(name) || !FitsUtf8(name, 720) || name.Contains('/') || name.Contains('\\') ||
            result["rows"] is not JsonArray rows || rows.Count > HarEntryLimit ||
            !ReadInt(result["omittedCount"], 0, int.MaxValue, out int omitted))
            return Failure("har_invalid");
        var accepted = new JsonArray();
        var seen = new HashSet<int>();
        foreach (var item in rows)
        {
            if (item is not JsonObject row ||
                !ReadInt(row["index"], 1, HarEntryLimit, out int index) || !seen.Add(index) ||
                !ReadInt(row["status"], 100, 599, out int status) ||
                row["requestIncomplete"] is not JsonValue request || !request.TryGetValue<bool>(out bool requestIncomplete) ||
                row["responseIncomplete"] is not JsonValue response || !response.TryGetValue<bool>(out bool responseIncomplete))
                return Failure("har_invalid");
            var method = String(row["method"]);
            var url = String(row["url"]);
            if (method is not { Length: > 0 and <= 80 } || method.Any(character => !char.IsAscii(character)) ||
                string.IsNullOrEmpty(url) || !FitsUtf8(url, 2051))
                return Failure("har_invalid");
            accepted.Add(new JsonObject {
                ["index"] = index, ["method"] = method, ["url"] = url, ["status"] = status,
                ["requestIncomplete"] = requestIncomplete, ["responseIncomplete"] = responseIncomplete,
            });
        }
        return new JsonObject {
            ["ok"] = true, ["digest"] = digest, ["name"] = name, ["rows"] = accepted, ["omittedCount"] = omitted,
        };
    }

    private static JsonObject VerifyHarImport(BridgeRequest request, JsonObject result, string? stamp)
    {
        int selected = request.Fields["entries"].GetArrayLength();
        if (stamp is not { Length: > 0 and <= 160 } ||
            !ReadInt(result["imported"], 0, selected, out int imported) ||
            !ReadInt(result["duplicates"], 0, selected, out int duplicates) || imported + duplicates != selected)
            return Failure("har_import_unconfirmed");
        return new JsonObject { ["ok"] = true, ["imported"] = imported, ["duplicates"] = duplicates };
    }

    private static JsonObject VerifyApiComparison(JsonObject result, string? expectedDigest)
    {
        var digest = String(result["digest"]);
        var name = String(result["name"]);
        var version = String(result["version"]);
        var origin = String(result["origin"]);
        var prefix = String(result["prefix"]);
        if (!IsDigest(digest) || string.IsNullOrEmpty(name) || !FitsUtf8(name, 720) || name.Contains('/') || name.Contains('\\') ||
            version is not { Length: > 0 and <= 32 } || version.Any(character => !char.IsAscii(character)) ||
            origin is not { Length: <= 512 } || origin.Any(character => !char.IsAscii(character)) ||
            (origin.Length != 0 && !origin.StartsWith("http://", StringComparison.Ordinal) &&
             !origin.StartsWith("https://", StringComparison.Ordinal)) ||
            prefix is null || !FitsUtf8(prefix, 512) || (prefix.Length != 0 && !prefix.StartsWith('/')) ||
            result["rows"] is not JsonArray rows || rows.Count > ApiRowLimit ||
            !ReadInt(result["observedOmitted"], 0, int.MaxValue, out int observedOmitted) ||
            !ReadInt(result["operationsOmitted"], 0, int.MaxValue, out int operationsOmitted) ||
            result["capped"] is not JsonValue limit || !limit.TryGetValue<bool>(out bool capped))
            return Failure("api_compare_failed");
        if (expectedDigest is not null && digest != expectedDigest) return Failure("api_source_changed");

        var accepted = new JsonArray();
        foreach (var item in rows)
        {
            if (item is not JsonObject row || !ReadInt(row["count"], 0, 1000, out int count) || !row.ContainsKey("id"))
                return Failure("api_compare_failed");
            var method = String(row["method"]);
            var path = String(row["path"]);
            var state = String(row["state"]);
            var id = String(row["id"]);
            if (method is not { Length: > 0 and <= 80 } || method.Any(character => !char.IsAscii(character)) ||
                path is null || !FitsUtf8(path, 1024) || !path.StartsWith('/') ||
                state is not ("matched" or "declared" or "observed" or "ambiguous") ||
                (state == "declared" ? count != 0 || row["id"] is not null : count <= 0 || !IsIdentifier(id)))
                return Failure("api_compare_failed");
            accepted.Add(new JsonObject {
                ["method"] = method, ["path"] = path, ["state"] = state, ["count"] = count, ["id"] = id,
            });
        }
        return new JsonObject {
            ["ok"] = true, ["digest"] = digest, ["name"] = name, ["version"] = version, ["origin"] = origin, ["prefix"] = prefix,
            ["rows"] = accepted, ["observedOmitted"] = observedOmitted, ["capped"] = capped, ["operationsOmitted"] = operationsOmitted,
        };
    }
}
