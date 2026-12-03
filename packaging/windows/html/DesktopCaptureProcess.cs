using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace WireSiftDesktop;

internal sealed record CaptureResult(JsonObject Value, string? SettledStamp = null);

// MainForm serializes each exchange and any subsequent close. The helper owns the
// approved project until it checkpoints; EOF also requests an orderly checkpoint.
internal sealed class DesktopCaptureProcess(IReadOnlyList<CaptureListener> listeners)
{
    internal readonly record struct Closure(bool Orderly, bool Alive);

    private static readonly TimeSpan ExchangeLimit = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan SettlementLimit = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan KillLimit = TimeSpan.FromSeconds(1);
    private const long MaximumJsInteger = 9_007_199_254_740_991L;
    private const int MaximumAddressLength = 53;

    private Process? process;
    private Stream? input;
    private Stream? output;
    private Task? diagnostics;
    private Task? pendingRead;
    private Task? pendingExchange;
    private Task? settlement;
    private Closure? completion;
    private string[]? boundAddresses;

    internal static bool IsAvailable()
    {
        var runtime = Path.GetDirectoryName(ProjectBridge.HelperPath)!;
        return File.Exists(ProjectBridge.HelperPath) &&
            File.Exists(Path.Combine(runtime, "_internal", "wiresift", "_native_capture.pyd"));
    }

    internal bool Alive => process is { HasExited: false };

    internal IPEndPoint? BrowserEndpoint(int listenerIndex)
    {
        if (!Alive || boundAddresses is not { } addresses || (uint)listenerIndex >= addresses.Length) return null;
        var endpoint = ValidateAddress(addresses[listenerIndex], listeners[listenerIndex]);
        return endpoint?.Address.Equals(IPAddress.Any) == true ? new IPEndPoint(IPAddress.Loopback, endpoint.Port) : endpoint;
    }

    internal static JsonObject IdleStatus() => new()
    {
        ["state"] = "stopped", ["address"] = "", ["saved"] = 0, ["skipped"] = 0, ["failed"] = 0,
        ["writerFailed"] = false, ["diagnosticDrops"] = 0,
    };

    internal static JsonObject StatusResponse(JsonObject status) => new()
    {
        ["ok"] = true, ["capture"] = status.DeepClone(),
    };

    internal async Task<CaptureResult> ExchangeAsync(
        BridgeRequest request, Selection? startingProject, CancellationToken lifetime)
    {
        try
        {
            lifetime.ThrowIfCancellationRequested();
            var command = ProjectBridge.BuildCommand(request, startingProject?.Passphrase, startingProject);
            int commandLimit = request.Action == "history" ? ProjectBridge.ExtendedReadCommandLimit : ProjectBridge.ControlLimit;
            if (command.WrittenCount >= commandLimit)
            {
                command.Clear();
                return Failure("invalid_request");
            }
            command.GetSpan(1)[0] = (byte)'\n';
            command.Advance(1);
            try
            {
                if (startingProject is not null) Start();
                if (input is null || output is null || !Alive) return await UnconfirmedAsync().ConfigureAwait(false);
                var reader = output;
                var writer = input;
                int replyLimit = request.Action == "workbenchLoad" ? ProjectBridge.WorkspaceFrameLimit :
                    request.ReadsCapture ? ProjectBridge.ResponseLimit : ProjectBridge.ControlLimit;
                var read = Task.Run(() => ReadFrameAsync(reader, replyLimit));
                pendingRead = read;
                pendingExchange = Task.WhenAll(Task.Run(() => WriteFrameAsync(writer, command)), read);
                // Windows anonymous pipes can still have pending IO after the caller
                // times out. Close sends EOF and drains their remaining output.
                await pendingExchange.WaitAsync(ExchangeLimit, lifetime).ConfigureAwait(false);
                pendingRead = pendingExchange = null;
                if (JsonNode.Parse(read.Result, documentOptions: new JsonDocumentOptions { MaxDepth = 12 })
                        is JsonObject reply &&
                    reply["ok"] is JsonValue success && success.TryGetValue<bool>(out var ok))
                    return await AcceptAsync(request, reply, ok).ConfigureAwait(false);
            }
            finally
            {
                if (pendingExchange is null) command.Clear();
            }
        }
        catch (Exception error) when (error is IOException or OperationCanceledException or TimeoutException or
                                      JsonException or InvalidOperationException or ArgumentException or Win32Exception)
        {
            if (request.Action == "captureStart" && process is null && completion is null)
                return Failure("capture_start_failed");
        }
        return await UnconfirmedAsync().ConfigureAwait(false);
    }

    private void Start()
    {
        var launch = new Process { StartInfo = ProjectBridge.StartHelper("--desktop-capture") };
        try
        {
            if (!launch.Start()) throw new IOException("The capture helper could not start.");
        }
        catch
        {
            launch.Dispose();
            throw;
        }
        process = launch;
        input = launch.StandardInput.BaseStream;
        output = launch.StandardOutput.BaseStream;
        var stderr = launch.StandardError.BaseStream;
        diagnostics = Task.Run(() => DrainAsync(stderr, null));
    }

    private async Task<CaptureResult> AcceptAsync(BridgeRequest request, JsonObject reply, bool ok)
    {
        var action = request.Action;
        if (!ok)
        {
            var code = ProjectBridge.String(reply["error"]);
            if (action == "captureStop" && code == "capture_stop_failed" && Alive)
                return Failure(code);
            if (request.ReadsCapture && code is ("busy" or "invalid_request" or "not_found" or "project_read_failed" or "diagnostics_unavailable" or
                                                "invalid_scope" or "scope_load_failed" or "workbench_load_failed" or "replay_failed") && Alive)
                return Failure(code);
            if ((request.ReadsCapture && code == "project_changed") ||
                (action == "captureStart" && code is ("capture_unavailable" or "capture_start_failed" or "project_busy" or
                    "project_changed" or "unlock_failed" or "encryption_unavailable" or "invalid_request")))
            {
                var settled = await CloseAsync().ConfigureAwait(false);
                if (!settled.Orderly) return Failure("capture_unconfirmed");
                if (action == "captureStart" && code == "capture_start_failed" &&
                    reply.Count == 3 && ProjectBridge.String(reply["_projectStamp"]) is { Length: > 0 and <= 160 } failureStamp)
                    return new CaptureResult(ProjectBridge.Failure(code), failureStamp);
                return Failure(code!);
            }
            return await UnconfirmedAsync().ConfigureAwait(false);
        }

        if (request.ReadsCapture)
            return Alive && ValidRead(request, reply) ? new CaptureResult(reply) : await UnconfirmedAsync().ConfigureAwait(false);
        bool stopped = action == "captureStop";
        bool starting = action == "captureStart";
        if (reply.Count != (stopped ? 3 : 2) || reply["capture"] is not JsonObject status ||
            ValidatedAddresses(status, stopped) is not { } addresses ||
            (!starting && (boundAddresses is null || !boundAddresses.SequenceEqual(addresses, StringComparer.Ordinal))))
            return await UnconfirmedAsync().ConfigureAwait(false);
        if (!stopped)
        {
            if (!Alive) return await UnconfirmedAsync().ConfigureAwait(false);
            if (starting) boundAddresses = addresses;
            return new CaptureResult(StatusResponse(status));
        }
        if (ProjectBridge.String(reply["_projectStamp"]) is not { Length: > 0 and <= 160 } stamp)
            return await UnconfirmedAsync().ConfigureAwait(false);

        return (await CloseAsync().ConfigureAwait(false)).Orderly
            ? new CaptureResult(StatusResponse(status), stamp) : Failure("capture_unconfirmed");
    }

    private static bool ValidRead(BridgeRequest request, JsonObject reply)
    {
        if (request.Action == "diagnostics") return ProjectBridge.ValidDiagnostics(reply);
        if (request.Action == "workbenchLoad")
            return reply.Count == 2 && ProjectBridge.ValidWorkbenchSnapshotFrame(ProjectBridge.String(reply["snapshot"]));
        if (request.Action == "replayPrepare")
            return reply.Count == 3 && ProjectBridge.String(reply["id"]) == request.Fields["id"].GetString() &&
                ProjectBridge.ValidListenerSettingsFrame(ProjectBridge.String(reply["settings"]));
        if (request.Action == "history")
            return ProjectBridge.ValidHistoryPage(request, reply);
        if (request.Action == "resources")
            return ProjectBridge.ValidResourcePage(reply);
        if (request.Action == "messageHead")
            return reply.Count == 6 && ProjectBridge.String(reply["id"]) == request.Fields["id"].GetString() &&
                ProjectBridge.String(reply["side"]) == request.Fields["side"].GetString() &&
                ProjectBridge.String(reply["firstLine"]) is not null && reply["headers"] is JsonArray &&
                reply["headComplete"] is JsonValue headComplete && headComplete.TryGetValue<bool>(out _);
        if (request.Action == "messageChunk")
            return reply.Count == 9 && ProjectBridge.String(reply["id"]) == request.Fields["id"].GetString() &&
                ProjectBridge.String(reply["side"]) == request.Fields["side"].GetString() &&
                reply["offset"] is JsonValue offset && offset.TryGetValue<long>(out long at) &&
                at == request.Fields["offset"].GetInt64() && ValidCount(reply["nextOffset"]) &&
                ValidCount(reply["availableBytes"]) && ValidCount(reply["totalBytes"]) &&
                reply["complete"] is JsonValue complete && complete.TryGetValue<bool>(out _) &&
                ProjectBridge.String(reply["bodyBase64"]) is not null;

        bool hasDetails = reply.ContainsKey("details");
        return reply.Count == (hasDetails ? 9 : 8) && (!hasDetails || reply["details"] is JsonObject) &&
            ProjectBridge.String(reply["id"]) == request.Fields["id"].GetString() &&
            ProjectBridge.String(reply["method"]) is not null && ProjectBridge.String(reply["url"]) is not null &&
            reply["status"] is JsonValue status && status.TryGetValue<int>(out int code) && code is >= 100 and <= 599 &&
            reply["request"] is JsonObject && reply["response"] is JsonObject &&
            reply.ContainsKey("annotation") && reply["annotation"] is (null or JsonObject);
    }

    private string[]? ValidatedAddresses(JsonObject status, bool stopped)
    {
        bool multiple = listeners.Count > 1;
        if (status.Count != (multiple ? 8 : 7) ||
            ProjectBridge.String(status["state"]) != (stopped ? "stopped" : "running") ||
            !ValidCount(status["saved"]) || !ValidCount(status["skipped"]) || !ValidCount(status["failed"]) ||
            !ValidCount(status["diagnosticDrops"]) ||
            status["writerFailed"] is not JsonValue failure || !failure.TryGetValue<bool>(out _) ||
            ProjectBridge.String(status["address"]) is not { Length: <= MaximumAddressLength } address)
            return null;

        if (!multiple) return ValidateAddress(address, listeners[0]) is not null ? [address] : null;
        if (status["addresses"] is not JsonArray addresses || addresses.Count != listeners.Count ||
            ProjectBridge.String(addresses[0]) != address)
            return null;
        var endpoints = new string[listeners.Count];
        var bound = new HashSet<IPEndPoint>();
        for (int index = 0; index < listeners.Count; index++)
        {
            if (ProjectBridge.String(addresses[index]) is not { Length: <= MaximumAddressLength } endpoint ||
                ValidateAddress(endpoint, listeners[index]) is not { } socket || !bound.Add(socket))
                return null;
            endpoints[index] = endpoint;
        }
        return endpoints;
    }

    private static IPEndPoint? ValidateAddress(string address, CaptureListener listener)
    {
        int separator = address.LastIndexOf(':');
        if (separator <= 0) return null;
        bool ipv6 = listener.Address.AddressFamily == AddressFamily.InterNetworkV6;
        var host = address.AsSpan(0, separator);
        if (ipv6)
        {
            if (host.Length < 3 || host[0] != '[' || host[^1] != ']') return null;
            host = host[1..^1];
        }
        var segment = address.AsSpan(separator + 1);
        if (CaptureListener.ParseAddress(host.ToString()) is not { } received || !listener.Address.Equals(received) ||
            !ushort.TryParse(segment, NumberStyles.None, CultureInfo.InvariantCulture, out var port) ||
            port == 0 || (listener.Port != 0 && port != listener.Port) ||
            !segment.SequenceEqual(port.ToString(CultureInfo.InvariantCulture)))
            return null;
        return new IPEndPoint(received, port);
    }

    private static bool ValidCount(JsonNode? value) =>
        value is JsonValue count && count.TryGetValue<long>(out var number) && number is >= 0 and <= MaximumJsInteger;

    private static CaptureResult Failure(string error) => new(ProjectBridge.Failure(error));

    private async Task<CaptureResult> UnconfirmedAsync()
    {
        await CloseAsync().ConfigureAwait(false);
        return Failure("capture_unconfirmed");
    }

    private static async Task WriteFrameAsync(Stream stream, ArrayBufferWriter<byte> command)
    {
        try
        {
            await stream.WriteAsync(command.WrittenMemory).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
        }
        finally
        {
            command.Clear();
        }
    }

    private static async Task<byte[]> ReadFrameAsync(Stream stream, int limit)
    {
        using var reply = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            int read = await stream.ReadAsync(buffer).ConfigureAwait(false);
            if (read == 0 || reply.Length + read > limit)
                throw new IOException("Invalid capture reply length.");
            int delimiter = Array.IndexOf(buffer, (byte)'\n', 0, read);
            if (delimiter < 0)
            {
                reply.Write(buffer, 0, read);
                continue;
            }
            if (delimiter != read - 1) throw new IOException("Multiple capture reply frames.");
            reply.Write(buffer, 0, delimiter);
            return reply.ToArray();
        }
    }

    internal async Task<Closure> CloseAsync()
    {
        if (process is not { } child) return completion ?? new Closure(true, false);
        if (settlement is null)
        {
            var writer = input;
            input = null;
            var closeInput = writer is null ? Task.CompletedTask : Task.Run(writer.Dispose);
            var reader = output;
            output = null;
            var read = pendingRead;
            var drain = reader is null ? Task.CompletedTask : Task.Run(() => DrainAsync(reader, read));
            settlement = Task.WhenAll(child.WaitForExitAsync(), IgnorePipeErrorAsync(closeInput), drain,
                                      diagnostics ?? Task.CompletedTask, IgnorePipeErrorAsync(pendingExchange));
        }
        bool orderly = await WaitWithinAsync(settlement, SettlementLimit).ConfigureAwait(false) && child.ExitCode == 0;
        if (!child.HasExited)
        {
            var terminate = Task.Run(() => ProjectBridge.Stop(child));
            await WaitWithinAsync(Task.WhenAll(settlement, terminate), KillLimit).ConfigureAwait(false);
        }
        if (!child.HasExited) return new Closure(false, true);
        child.Dispose();
        process = null;
        return (completion = new Closure(orderly, false)).Value;
    }

    private static async Task DrainAsync(Stream stream, Task? read)
    {
        await IgnorePipeErrorAsync(read).ConfigureAwait(false);
        await using var disposable = stream;
        await IgnorePipeErrorAsync(stream.CopyToAsync(Stream.Null, 8192)).ConfigureAwait(false);
    }

    private static async Task IgnorePipeErrorAsync(Task? task)
    {
        if (task is null) return;
        try { await task.ConfigureAwait(false); }
        catch (Exception error) when (error is IOException or ObjectDisposedException) { }
    }

    private static async Task<bool> WaitWithinAsync(Task task, TimeSpan duration)
    {
        try
        {
            await task.WaitAsync(duration).ConfigureAwait(false);
            return true;
        }
        catch (Exception error) when (error is TimeoutException or IOException or InvalidOperationException or Win32Exception)
        {
            return false;
        }
    }
}
