using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace WireSiftDesktop;

internal sealed record BridgeRequest(int Id, string Action, string? Locale, Dictionary<string, JsonElement> Fields)
{
    internal bool SelectsProject => Action is "open" or "create";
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
}

internal static class ProjectBridge
{
    internal const int ResponseLimit = 512 * 1024;
    private const int ControlLimit = 8192;
    private const int MutationLimit = 32768;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly Dictionary<string, string[]> Fields = new(StringComparer.Ordinal)
    {
        ["open"] = ["action", "locale"],
        ["create"] = ["action", "locale"],
        ["history"] = ["action", "query", "before"],
        ["resources"] = ["action", "before"],
        ["message"] = ["action", "id"],
        ["annotate"] = ["action", "id", "note", "bookmarked"],
    };
    private static readonly HashSet<string> Errors = new(StringComparer.Ordinal) {
        "unsupported_project", "invalid_request", "project_read_failed", "not_found", "project_busy", "project_changed",
        "unlock_failed", "encryption_unavailable", "project_create_failed", "project_created_unavailable", "project_exists",
        "annotation_save_failed", "annotation_save_unconfirmed",
    };

    internal static BridgeRequest? Parse(string raw, out int id)
    {
        id = 0;
        if (raw.Length > MutationLimit * 2) return null;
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
                    case "id":
                    case "before":
                        if (item.Name == "before" && field.ValueKind == JsonValueKind.Null) break;
                        if (field.ValueKind != JsonValueKind.String || !IsIdentifier(field.GetString())) return null;
                        break;
                    case "query":
                    case "note":
                        if (field.ValueKind != JsonValueKind.String ||
                            !ValidText(field.GetString(), item.Name == "note" ? 4096 : 256)) return null;
                        break;
                    case "bookmarked":
                        if (field.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return null;
                        break;
                }
                validated.Add(item.Name, field.Clone());
            }
            if ((action == "message" && validated.Count != 2) || (action == "annotate" && validated.Count != 4))
                return null;
            return new BridgeRequest(id, action, locale, validated);
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    private static bool IsIdentifier(string? value) =>
        value is { Length: > 0 and <= 19 } &&
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long number) && number > 0 &&
        number.ToString(CultureInfo.InvariantCulture) == value;

    private static bool ValidText(string? value, int limit)
    {
        if (value is null || value.Length > limit * 2 || value.Contains('\0')) return false;
        StrictUtf8.GetByteCount(value);
        int count = 0;
        foreach (var rune in value.EnumerateRunes())
            if (++count > limit) return false;
        return true;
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
        "create" => "project_create_failed",
        "annotate" => "annotation_save_unconfirmed",
        _ => "project_read_failed",
    };

    private static string QuoteUtf8(string value)
    {
        // Preserve valid supplementary characters as UTF-8 rather than doubling their byte budget.
        var text = new StringBuilder(value.Length + 2).Append('"');
        foreach (char character in value)
        {
            if (character is '"' or '\\') text.Append('\\').Append(character);
            else if (character < 0x20) text.Append("\\u").Append(((int)character).ToString("x4", CultureInfo.InvariantCulture));
            else text.Append(character);
        }
        return text.Append('"').ToString();
    }

    private static ArrayBufferWriter<byte> BuildCommand(BridgeRequest request, string? passphrase)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartObject();
        foreach (var (name, value) in request.Fields)
        {
            if (name == "locale") continue;
            writer.WritePropertyName(name);
            if (value.ValueKind == JsonValueKind.String)
                writer.WriteRawValue(QuoteUtf8(value.GetString()!));
            else
                value.WriteTo(writer);
        }
        if (passphrase is not null)
        {
            writer.WritePropertyName("_passphrase");
            writer.WriteRawValue(QuoteUtf8(passphrase));
        }
        writer.WriteEndObject();
        writer.Flush();
        return buffer;
    }

    internal static async Task<BridgeResult> RunAsync(BridgeRequest request, Selection selection, CancellationToken lifetime)
    {
        var fallback = Fallback(request.Action);
        var command = BuildCommand(request, selection.Passphrase);
        if (command.WrittenCount > (request.Action == "annotate" ? MutationLimit : ControlLimit))
        {
            command.Clear();
            return new BridgeResult(Failure("invalid_request"));
        }

        string helper = Path.Combine(AppContext.BaseDirectory, "Runtime", "WireSiftProject.exe");
        string mode = request.Action is "create" or "annotate" ? request.Action : "read";
        var start = new ProcessStartInfo(helper)
        {
            WorkingDirectory = Path.GetDirectoryName(helper)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add($"--desktop-project-{mode}");
        start.ArgumentList.Add(selection.Path);
        if (selection.Stamp is not null) start.ArgumentList.Add(selection.Stamp);
        foreach (string key in start.Environment.Keys.ToArray())
            if (key.StartsWith("PYTHON", StringComparison.OrdinalIgnoreCase) || key.StartsWith("_PYI_", StringComparison.OrdinalIgnoreCase))
                start.Environment.Remove(key);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        using var process = new Process { StartInfo = start };
        try
        {
            deadline.Token.ThrowIfCancellationRequested();
            if (!process.Start()) return new BridgeResult(Failure(fallback));
            using var terminate = deadline.Token.Register(() => Stop(process));
            var write = WriteInputAsync(process.StandardInput.BaseStream, command, deadline.Token);
            var read = ReadOutputAsync(process.StandardOutput.BaseStream, deadline.Token);
            var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, 8192, deadline.Token);
            await Task.WhenAll(write, read, stderr, process.WaitForExitAsync(deadline.Token)).ConfigureAwait(false);
            if (process.ExitCode == 0 && JsonNode.Parse(await read.ConfigureAwait(false)) is JsonObject result &&
                result["ok"] is JsonValue success && success.TryGetValue<bool>(out bool ok))
            {
                if (ok) return new BridgeResult(result);
                string? code = String(result["error"]);
                return new BridgeResult(Failure(code is not null && Errors.Contains(code) ? code : fallback));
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
        return new BridgeResult(Failure(fallback));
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

    private static async Task<byte[]> ReadOutputAsync(Stream output, CancellationToken cancellation)
    {
        using var bytes = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            int read = await output.ReadAsync(buffer, cancellation).ConfigureAwait(false);
            if (read == 0) return bytes.ToArray();
            if (bytes.Length + read > ResponseLimit) throw new IOException("Project reply exceeded its limit.");
            bytes.Write(buffer, 0, read);
        }
    }

    private static void Stop(Process process)
    {
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
        catch (Exception error) when (error is InvalidOperationException or Win32Exception or NotSupportedException)
        {
        }
    }

    internal static Selection? Approve(BridgeRequest request, Selection selection, BridgeResult result)
    {
        if (!result.IsSuccess) return null;
        var stamp = String(result.Value["_projectStamp"]);
        result.Value.Remove("_projectStamp");
        result.Value.Remove("_passphrase");
        if (!request.SelectsProject && request.Action != "annotate") return null;
        bool validReply = request.SelectsProject
            ? String(result.Value["project"]) is { Length: > 0 } && result.Value["rows"] is JsonArray
            : String(result.Value["id"]) == request.Fields["id"].GetString() &&
              result.Value["annotation"] is JsonObject annotation &&
              String(annotation["note"]) == request.Fields["note"].GetString() &&
              annotation["bookmarked"] is JsonValue flag && flag.TryGetValue<bool>(out var bookmarked) &&
              bookmarked == request.Fields["bookmarked"].GetBoolean();
        if (stamp is not { Length: > 0 and <= 160 } || !validReply)
        {
            result.Value = Failure(Fallback(request.Action));
            return null;
        }
        return selection with { Stamp = stamp };
    }
}
