using System.Collections;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace WireSiftDesktop;

internal sealed record ProjectChoice(string Path, string? Passphrase = null)
{
    public override string ToString() => nameof(ProjectChoice);
}

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args is ["--mcp-native-approval"])
        {
            ConfigureApplication();
            return NativeMcp.Run();
        }
        SelfTest? selfTest;
        try
        {
            selfTest = SelfTest.Parse(args);
        }
        catch (Exception error) when (error is ArgumentException or IOException or InvalidOperationException)
        {
            Console.Error.WriteLine("Invalid WireSift desktop arguments.");
            return 1;
        }

        foreach (DictionaryEntry variable in Environment.GetEnvironmentVariables())
            if (variable.Key is string name && name.StartsWith("WEBVIEW2_", StringComparison.OrdinalIgnoreCase))
                Environment.SetEnvironmentVariable(name, null);
        ConfigureApplication();
        using var form = new MainForm(selfTest);
        Application.Run(form);
        return form.ExitCode;
    }

    private static void ConfigureApplication()
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
    }
}

internal sealed class MainForm : Form
{
    private sealed record HarApproval(Selection Selection, string Source, string Digest, HashSet<int> Entries);
    private sealed record ApiApproval(Selection Selection, string Source, string Digest);

    private const string Origin = "https://wiresift.invalid/";
    private const string TemporaryProjectFile = "Temporary project.wiresift";
    internal const string PageUri = Origin + "index.html";
    private const string Headers =
        "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; " +
        "connect-src 'none'; frame-src 'none'; child-src 'none'; frame-ancestors 'none'; " +
        "worker-src 'none'; object-src 'none'; img-src 'none'; base-uri 'none'; form-action 'none'\r\n" +
        "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n";
    private static readonly (string Name, string Mime)[] AssetNames =
        [("index.html", "text/html"), ("styles.css", "text/css"), ("app.js", "text/javascript"),
         ("locales.js", "text/javascript"), ("comparison.js", "text/javascript"), ("decoder.js", "text/javascript"),
         ("traffic-statistics.js", "text/javascript"), ("variations.js", "text/javascript")];

    // The adapter uses only WebView2's JSON message channel. It has no project data or native objects.
    private static string Adapter(bool captureAvailable, bool browserAvailable, string preferences) => $$"""
        (() => {
          "use strict";
          if (window !== window.top || location.href !== "{{PageUri}}") return;
          let sequence = 0;
          const pending = new Map();
          const transport = window.chrome.webview;
          transport.addEventListener("message", event => {
            const { id, result } = event.data || {};
            const resolve = pending.get(id);
            if (!resolve) return;
            pending.delete(id);
            resolve(result);
          });
          const bridge = Object.freeze({ postMessage(request) {
            if (pending.size >= 8) return Promise.resolve({ ok: false, error: "busy" });
            return new Promise((resolve, reject) => {
              const id = ++sequence;
              pending.set(id, resolve);
              try { transport.postMessage({ id, request }); }
              catch (error) { pending.delete(id); reject(error); }
            });
          } });
          Object.defineProperty(window, "webkit", {
            value: Object.freeze({ messageHandlers: Object.freeze({ wiresift: bridge }) })
          });
          Object.defineProperty(window, "wiresiftCapabilities", {
            value: Object.freeze({ capture: {{(captureAvailable ? "true" : "false")}} })
          });
          Object.defineProperty(window, "wiresiftBrowserAvailable", { value: {{(browserAvailable ? "true" : "false")}} });
          Object.defineProperty(window, "wiresiftPreferences", { value: Object.freeze({{preferences}}) });
        })();
        """;

    private readonly SelfTest? selfTest;
    private readonly bool captureAvailable = DesktopCaptureProcess.IsAvailable();
    private readonly DesktopBrowser browser = new(CreatePrivateBrowserProfile);
    private readonly WebView2 webView = new() { Dock = DockStyle.Fill };
    private readonly Dictionary<string, (byte[] Bytes, string Mime)> assets = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource lifetime = new();
    private readonly string profileDirectory = Path.Combine(Path.GetTempPath(), $"WireSift-HTML-{Guid.NewGuid():N}");
    private readonly DesktopPreferences preferences;
    private CoreWebView2Environment? environment;
    private Process? profileBrowser;
    private Selection? selected;
    private DirectoryInfo? temporaryProjectDirectory;
    private string? dialogLocale;
    private HarApproval? harApproval;
    private ApiApproval? apiApproval;
    private DesktopCaptureProcess? capture;
    private string? captureCaFingerprint;
    private JsonObject captureStatus = DesktopCaptureProcess.IdleStatus();
    private bool closingCapture;
    private bool ready;
    private bool closed;
    private bool disposed;
    private bool failed;
    private bool closeRequested;
    private bool confirmingTemporaryClose;
    private bool discardTemporaryOnClose;
    private string? inFlight;
    private ReplayOperation? replay;
    private bool writing;
    private ulong? initialNavigation;

    internal MainForm(SelfTest? selfTest)
    {
        this.selfTest = selfTest;
        preferences = new(selfTest is null ? DesktopPreferences.UserDirectory() : Path.Combine(profileDirectory, "preferences"));
        Text = "WireSift";
        Width = 1200;
        Height = 800;
        MinimumSize = new Size(720, 480);
        StartPosition = FormStartPosition.CenterScreen;
        Controls.Add(webView);
        Shown += ShownAsync;
        FormClosing += ClosingWindow;
    }

    internal CoreWebView2 View => webView.CoreWebView2;
    internal int ExitCode { get; private set; }

    private async void ShownAsync(object? sender, EventArgs args)
    {
        try
        {
            LoadAssets();
            var options = new CoreWebView2EnvironmentOptions("--disable-background-networking --disable-dns-prefetch");
            environment = await CoreWebView2Environment.CreateAsync(userDataFolder: profileDirectory, options: options);
            if (closed) return;
            // A managed WebView2 policy can override the explicitly requested profile directory.
            var actualProfile = CanonicalDirectory(environment.UserDataFolder);
            if (!StringComparer.OrdinalIgnoreCase.Equals(actualProfile, CanonicalDirectory(profileDirectory)))
            {
                FailStartup();
                return;
            }
            var controller = environment.CreateCoreWebView2ControllerOptions();
            controller.IsInPrivateModeEnabled = true;
            await webView.EnsureCoreWebView2Async(environment, controller);
            if (closed) return;
            try
            {
                profileBrowser = Process.GetProcessById(checked((int)View.BrowserProcessId));
            }
            catch (ArgumentException) { }

            var settings = View.Settings;
            settings.AreHostObjectsAllowed = false;
            settings.AreDevToolsEnabled = false;
            settings.AreDefaultContextMenusEnabled = false;
            settings.AreDefaultScriptDialogsEnabled = false;
            settings.AreBrowserAcceleratorKeysEnabled = false;
            settings.IsStatusBarEnabled = false;
            View.WebResourceRequested += ServeAsset;
            View.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All,
                CoreWebView2WebResourceRequestSourceKinds.All);
            View.NavigationStarting += NavigationStarting;
            View.NavigationCompleted += NavigationCompleted;
            View.FrameNavigationStarting += (_, navigation) => navigation.Cancel = true;
            View.NewWindowRequested += (_, window) => window.Handled = true;
            View.LaunchingExternalUriScheme += (_, request) => request.Cancel = true;
            View.PermissionRequested += (_, request) => request.State = CoreWebView2PermissionState.Deny;
            View.DownloadStarting += (_, download) => { download.Cancel = true; download.Handled = true; };
            View.ProcessFailed += (_, process) =>
            {
                if (process.ProcessFailedKind is CoreWebView2ProcessFailedKind.BrowserProcessExited or
                                                   CoreWebView2ProcessFailedKind.RenderProcessExited or
                                                   CoreWebView2ProcessFailedKind.RenderProcessUnresponsive)
                    FailStartup();
            };
            View.WebMessageReceived += MessageReceived;
            await View.AddScriptToExecuteOnDocumentCreatedAsync(Adapter(captureAvailable,
                captureAvailable && DesktopBrowser.IsAvailable(), preferences.Snapshot()));
            if (!closed) View.Navigate(PageUri);
        }
        catch (Exception error) when (error is COMException or IOException or ArgumentException or InvalidOperationException or WebView2RuntimeNotFoundException)
        {
            FailStartup();
        }
    }

    private static string CanonicalDirectory(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    private void LoadAssets()
    {
        var root = Path.Combine(AppContext.BaseDirectory, "Assets");
        foreach (var (name, mime) in AssetNames)
        {
            var path = Path.Combine(root, name);
            using var stream = File.OpenRead(path);
            if (stream.Length is < 1 or > ProjectBridge.ResponseLimit)
                throw new IOException("Invalid desktop asset length.");
            var bytes = new byte[checked((int)stream.Length)];
            stream.ReadExactly(bytes);
            assets.Add(Origin + name, (bytes, mime));
        }
    }

    private void ServeAsset(object? sender, CoreWebView2WebResourceRequestedEventArgs args)
    {
        if (!closed && args.Request.Method == "GET" &&
            args.RequestedSourceKind == CoreWebView2WebResourceRequestSourceKinds.Document &&
            assets.TryGetValue(args.Request.Uri, out var item))
        {
            args.Response = environment!.CreateWebResourceResponse(new MemoryStream(item.Bytes, writable: false),
                200, "OK", $"Content-Type: {item.Mime}; charset=UTF-8\r\n{Headers}");
        }
        else
        {
            args.Response = environment!.CreateWebResourceResponse(Stream.Null, 403, "Forbidden", Headers);
        }
    }

    private void NavigationStarting(object? sender, CoreWebView2NavigationStartingEventArgs args)
    {
        if (!closed && initialNavigation is null && !args.IsRedirected && args.Uri == PageUri)
            initialNavigation = args.NavigationId;
        else
            args.Cancel = true;
    }

    private void NavigationCompleted(object? sender, CoreWebView2NavigationCompletedEventArgs args)
    {
        if (closed || args.NavigationId != initialNavigation) return;
        if (!args.IsSuccess || View.Source != PageUri)
        {
            FailStartup();
            return;
        }
        ready = true;
        if (selfTest is not null) BeginInvoke((Action)(() => _ = RunSelfTestAsync()));
    }

    private async Task RunSelfTestAsync()
    {
        try
        {
            ExitCode = await selfTest!.RunAsync(this) ? 0 : 1;
        }
        catch (Exception)
        {
            ExitCode = 1;
        }
        Close();
    }

    private void FailStartup()
    {
        if (closed || closeRequested || failed) return;
        failed = true;
        ready = false;
        SetSelection(null);
        ExitCode = 1;
        BeginInvoke((Action)(() =>
        {
            if (closed) return;
            if (capture is null) ShowStartupError();
            Close();
        }));
    }

    private void ShowStartupError()
    {
        if (selfTest is null)
            MessageBox.Show(this, DialogCopy.For(null).StartupError, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    private void MessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        if (closed || closeRequested || failed || args.Source != PageUri || View.Source != PageUri) return;
        var request = ProjectBridge.Parse(args.WebMessageAsJson, out var id);
        if (id == 0) return;
        // The bundled script can announce its language before navigation completes.
        if (request?.Action == "setLocale")
        {
            dialogLocale = request.Locale;
            View.PostWebMessageAsJson(ProjectBridge.SerializeReply(id, new JsonObject { ["ok"] = true }));
            return;
        }
        if (request?.Action == "setPreference")
        {
            bool saved = preferences.Save(request.Fields["key"].GetString()!, request.Fields["value"].GetString()!);
            var result = saved ? new JsonObject { ["ok"] = true } : ProjectBridge.Failure("preference_save_failed");
            View.PostWebMessageAsJson(ProjectBridge.SerializeReply(id, result));
            return;
        }
        if (!ready) return;
        if (request is null)
        {
            Reply(id, ProjectBridge.Failure("invalid_request"));
            return;
        }
        if (request.Action == "cancelReplay")
        {
            bool cancelled = replay?.TryCancel(request.ReplayAttempt) == true;
            Reply(id, cancelled ? new JsonObject { ["ok"] = true } : ProjectBridge.Failure("not_found"));
            return;
        }
        if (confirmingTemporaryClose || inFlight is not null)
        {
            Reply(id, ProjectBridge.Failure("busy"));
            return;
        }
        inFlight = request.Action;
        writing = request.WritesProject && !request.SelectsProject && selected is { Stamp: not null } && capture is null;
        if (request.Action == "replay" && request.ReplayAttempt is { } attempt &&
            selected?.Stamp is not null)
            replay = new ReplayOperation(attempt);
        // The native file and unlock dialogs must run after WebView2 returns from this event.
        BeginInvoke((Action)(() => _ = HandleAsync(request)));
    }

    private async Task HandleAsync(BridgeRequest request)
    {
        DirectoryInfo? pendingTemporary = null;
        try
        {
            if (closed || (closeRequested && !writing)) return;
            if (request.Action == "diagnostics")
            {
                var lifetimeToken = lifetime.Token;
                var log = await Task.Run(() => ProjectBridge.RunAsync(request, null, lifetimeToken), lifetimeToken);
                Reply(request.Id, log.Value);
                return;
            }
            if (request.Action == "browserOpen")
            {
                Reply(request.Id, await OpenBrowserAsync(request.Fields["listenerIndex"].GetInt32()));
                return;
            }
            if (request.Action == "browserCaAcknowledge")
            {
                Reply(request.Id, AcknowledgeBrowserCa(request.Fields["sha256"].GetString()!));
                return;
            }
            if (request.Action == "replay" && capture is { } activeCapture)
            {
                Reply(request.Id, await ReplayDuringCaptureAsync(request, activeCapture));
                return;
            }
            if (request.ControlsCapture || (capture is not null && request.ReadsCapture))
            {
                Reply(request.Id, await HandleCaptureAsync(request));
                return;
            }
            if (capture is { } held)
            {
                if (selected is not null || !request.SelectsProject)
                {
                    Reply(request.Id, ProjectBridge.Failure(selected is null ? "capture_unconfirmed" : "project_busy"));
                    return;
                }
                var closure = await Task.Run(held.CloseAsync);
                if (closure.Alive || closeRequested)
                {
                    Reply(request.Id, ProjectBridge.Failure("capture_unconfirmed"));
                    return;
                }
                capture = null;
                await browser.CloseAsync();
            }
            var context = selected;
            var operation = request;
            if (request.Action == "createTemporary")
            {
                if (temporaryProjectDirectory is null)
                    pendingTemporary = CreatePrivateTemporaryDirectory("WireSift-Project-");
                var directory = temporaryProjectDirectory ?? pendingTemporary!;
                context = new Selection(Path.Combine(directory.FullName, TemporaryProjectFile), null, null);
                operation = request with { Action = pendingTemporary is null ? "open" : "create" };
            }
            else if (request.SelectsProject)
            {
                var choice = selfTest is { UseNativeChooser: false }
                    ? selfTest.ChooseProject(request.Action) : ChooseProject(request);
                if (choice is null)
                {
                    Reply(request.Id, new JsonObject { ["ok"] = true, ["cancelled"] = true });
                    return;
                }
                if (!ValidPath(choice.Path, request.Action, out var encrypted))
                {
                    Reply(request.Id, ProjectBridge.Failure("unsupported_project"));
                    return;
                }
                if (encrypted && !ProjectBridge.ValidPassphrase(choice.Passphrase))
                {
                    Reply(request.Id, ProjectBridge.Failure("unlock_failed"));
                    return;
                }
                context = new Selection(choice.Path, null, encrypted ? choice.Passphrase : null);
            }
            if (context is null)
            {
                Reply(request.Id, ProjectBridge.Failure("no_project"));
                return;
            }

            string? destination = null;
            string? copyPassphrase = null;
            if (request.SavesReport)
            {
                if (context.Stamp is not { } reportStamp)
                {
                    Reply(request.Id, ProjectBridge.Failure("no_project"));
                    return;
                }
                if (request.Action == "resourceReportSave" && !ProjectBridge.ResourceReportReceiptMatches(request, reportStamp))
                {
                    Reply(request.Id, ProjectBridge.Failure("evidence_changed"));
                    return;
                }
                destination = ChooseReportDestination(request);
                if (closed || closeRequested || failed) return;
                if (destination is null)
                {
                    Reply(request.Id, new JsonObject { ["ok"] = true, ["cancelled"] = true });
                    return;
                }
                if (!ValidTransferPath(destination, request.ReportFormat))
                {
                    Reply(request.Id, ProjectBridge.Failure("evidence_save_failed"));
                    return;
                }
            }
            else if (request.ExportsCa)
            {
                if (context.Stamp is null)
                {
                    Reply(request.Id, ProjectBridge.Failure("no_project"));
                    return;
                }
                destination = ChooseCaDestination();
                if (closed || closeRequested || failed) return;
                if (destination is null)
                {
                    Reply(request.Id, new JsonObject { ["ok"] = true, ["cancelled"] = true });
                    return;
                }
                if (!ValidTransferPath(destination, "pem"))
                {
                    Reply(request.Id, ProjectBridge.Failure("ca_export_failed"));
                    return;
                }
            }
            else if (request.CopiesProject)
            {
                if (context.Stamp is null)
                {
                    Reply(request.Id, ProjectBridge.Failure("no_project"));
                    return;
                }
                var labels = DialogCopy.For(request.Locale);
                using var picker = ProjectDialogs.SaveProjectPicker(labels.SaveEncryptedCopy, encrypted: true);
                if (picker.ShowDialog(this) != DialogResult.OK)
                {
                    Reply(request.Id, new JsonObject { ["ok"] = true, ["cancelled"] = true });
                    return;
                }
                if (closed || closeRequested || failed) return;
                destination = picker.FileName;
                if (!ValidTransferPath(destination, "wiresiftx"))
                {
                    Reply(request.Id, ProjectBridge.Failure("project_copy_failed"));
                    return;
                }
                copyPassphrase = ProjectDialogs.PromptPassphrase(this, labels.CopyPassphraseTitle, labels.CopyPassphrase,
                    labels.CopySave, labels.Cancel, labels.ConfirmCopyPassphrase, labels.CopyPassphraseMismatch);
                if (closed || closeRequested || failed) return;
                if (copyPassphrase is null)
                {
                    Reply(request.Id, new JsonObject { ["ok"] = true, ["cancelled"] = true });
                    return;
                }
                if (!ReferenceEquals(selected, context))
                {
                    Reply(request.Id, ProjectBridge.Failure("project_changed"));
                    return;
                }
            }

            string? source = null;
            string? sourceDigest = null;
            if (request.Action == "harPreview")
            {
                harApproval = null;
                if (context.Stamp is null)
                {
                    Reply(request.Id, ProjectBridge.Failure("no_project"));
                    return;
                }
                source = ChooseInputSource(DialogCopy.For(request.Locale).OpenHar, "HAR (*.har)|*.har", "har");
                if (closed || closeRequested || failed) return;
                if (source is null)
                {
                    Reply(request.Id, new JsonObject { ["ok"] = true, ["cancelled"] = true });
                    return;
                }
                if (!ValidTransferPath(source, "har"))
                {
                    Reply(request.Id, ProjectBridge.Failure("har_invalid"));
                    return;
                }
            }
            else if (request.Action == "harImport")
            {
                var approval = harApproval;
                if (approval is null || !ReferenceEquals(approval.Selection, context) ||
                    request.Fields["digest"].GetString() != approval.Digest ||
                    request.Fields["entries"].EnumerateArray().Any(item => !approval.Entries.Contains(item.GetInt32())))
                {
                    Reply(request.Id, ProjectBridge.Failure("har_source_changed"));
                    return;
                }
                source = approval.Source;
            }
            else if (request.UsesApi)
            {
                if (context.Stamp is null)
                {
                    Reply(request.Id, ProjectBridge.Failure("no_project"));
                    return;
                }
                if (request.Fields["choose"].GetBoolean())
                {
                    source = ChooseInputSource(
                        DialogCopy.For(request.Locale).OpenApi,
                        "OpenAPI (*.json;*.yaml;*.yml)|*.json;*.yaml;*.yml", "json");
                    if (closed || closeRequested || failed) return;
                    if (source is null)
                    {
                        Reply(request.Id, new JsonObject { ["ok"] = true, ["cancelled"] = true });
                        return;
                    }
                    var extension = Path.GetExtension(source).ToLowerInvariant();
                    if (extension is not (".json" or ".yaml" or ".yml") || !ValidTransferPath(source, extension[1..]))
                    {
                        Reply(request.Id, ProjectBridge.Failure("api_invalid"));
                        return;
                    }
                }
                else
                {
                    var approval = apiApproval;
                    if (approval is null || !ReferenceEquals(approval.Selection, context))
                    {
                        Reply(request.Id, ProjectBridge.Failure("api_source_changed"));
                        return;
                    }
                    source = approval.Source;
                    sourceDigest = approval.Digest;
                }
            }

            writing = operation.WritesProject || request.SavesReport || request.CopiesProject ||
                request.Action == "caEnsure" || request.ExportsCa;
            var token = lifetime.Token;
            var replayOperation = replay;
            var result = await Task.Run(
                () => ProjectBridge.RunAsync(operation, context, token, replayOperation, destination, source, sourceDigest,
                                            copyPassphrase), token);
            if (closed) return;
            var resultScope = ProjectBridge.Approve(operation, context, result, sourceDigest);
            if (resultScope is not null)
            {
                SetSelection(resultScope);
                if (pendingTemporary is not null)
                {
                    temporaryProjectDirectory = pendingTemporary;
                    pendingTemporary = null;
                }
                if (request.SelectsProject)
                {
                    captureStatus = DesktopCaptureProcess.IdleStatus();
                    if (temporaryProjectDirectory is { } directory &&
                        string.Equals(Path.Combine(directory.FullName, TemporaryProjectFile),
                            resultScope.Path, StringComparison.OrdinalIgnoreCase))
                    {
                        result.Value["project"] = TemporaryProjectFile;
                        result.Value["temporary"] = true;
                    }
                }
            }
            else if (!request.SelectsProject && result.SelectionUnconfirmed)
                SetSelection(null);
            else if (request.Action == "harPreview" && source is not null && result.IsSuccess)
            {
                var rows = result.Value["rows"]!.AsArray();
                harApproval = new HarApproval(context, source, ProjectBridge.String(result.Value["digest"])!,
                    rows.Select(row => row!["index"]!.GetValue<int>()).ToHashSet());
            }
            else if (request.Action == "harImport" && result.Error is ("har_source_changed" or "har_invalid" or "har_limit" or "not_found"))
                harApproval = null;
            else if (request.UsesApi)
            {
                if (source is not null && result.IsSuccess)
                    apiApproval = new ApiApproval(context, source, ProjectBridge.String(result.Value["digest"])!);
                else if (sourceDigest is not null && result.Error == "api_source_changed")
                    apiApproval = null;
            }
            Reply(request.Id, result.Value);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or COMException or Win32Exception or
                                      InvalidOperationException or ArgumentException or OperationCanceledException)
        {
            if (!closed)
            {
                if (!request.SelectsProject && request.WritesProject) SetSelection(null);
                var errorCode = !writing && request.CopiesProject ? "project_copy_failed"
                    : !writing && request.SavesReport ? "evidence_save_failed"
                    : !writing && request.ExportsCa ? "ca_export_failed" : ProjectBridge.Fallback(request.Action);
                Reply(request.Id, ProjectBridge.Failure(errorCode));
            }
        }
        finally
        {
            if (pendingTemporary is not null) TryDeleteTemporaryProject(pendingTemporary);
            writing = false;
            replay = null;
            inFlight = null;
            if (closeRequested && !closed) await FinishDeferredCloseAsync();
        }
    }

    private static DirectoryInfo CreatePrivateTemporaryDirectory(string prefix)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new UnauthorizedAccessException();
        var access = new DirectorySecurity();
        access.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        access.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
            AccessControlType.Allow));
        var directory = Directory.CreateTempSubdirectory(prefix);
        try
        {
            directory.SetAccessControl(access);
            return directory;
        }
        catch
        {
            try { directory.Delete(); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            throw;
        }
    }

    private static DirectoryInfo CreatePrivateBrowserProfile(string? caFingerprint)
    {
        if (caFingerprint is not null &&
            (caFingerprint.Length != 64 || !caFingerprint.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new InvalidDataException();
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!Path.IsPathFullyQualified(local) || local.StartsWith(@"\\", StringComparison.Ordinal))
            throw new UnauthorizedAccessException();
        var owner = new DirectoryInfo(Path.Combine(local, "WireSift"));
        var root = new DirectoryInfo(Path.Combine(owner.FullName, "Chromium"));
        var profile = new DirectoryInfo(Path.Combine(root.FullName, caFingerprint is null ? "plain" : "ca-" + caFingerprint));
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new UnauthorizedAccessException();
        var access = new DirectorySecurity();
        access.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        access.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
            AccessControlType.Allow));
        foreach (var directory in new[] { owner, root, profile })
        {
            directory.Create();
            directory.Refresh();
            if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new UnauthorizedAccessException();
            directory.SetAccessControl(access);
        }
        return profile;
    }

    private static bool TryDeleteTemporaryProject(DirectoryInfo directory)
    {
        try
        {
            var path = Path.Combine(directory.FullName, TemporaryProjectFile);
            File.Delete(path);
            File.Delete(path + "-wal");
            File.Delete(path + "-shm");
            File.Delete(path + "-journal");
        }
        catch (DirectoryNotFoundException) { return true; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
        // A user-owned file may keep the directory from being empty.
        try { directory.Delete(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        return true;
    }

    private void SetSelection(Selection? selection)
    {
        selected = selection;
        harApproval = null;
        apiApproval = null;
    }

    private async Task<JsonObject> OpenBrowserAsync(int listenerIndex)
    {
        if (!captureAvailable || !DesktopBrowser.IsAvailable()) return ProjectBridge.Failure("browser_unavailable");
        var child = capture;
        if (selected?.Stamp is null || ProjectBridge.String(captureStatus["state"]) != "running" ||
            child?.BrowserEndpoint(listenerIndex) is not { } endpoint)
            return ProjectBridge.Failure("browser_requires_capture");
        string? importPath = null;
        if (captureCaFingerprint is not null)
        {
            try { importPath = browser.CaImportPath(captureCaFingerprint); }
            catch (InvalidDataException) { return ProjectBridge.Failure("browser_ca_invalid"); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            { return ProjectBridge.Failure("browser_ca_unavailable"); }
        }
        var result = await browser.OpenAsync(endpoint, captureCaFingerprint, lifetime.Token);
        if (result is null && (capture != child || !endpoint.Equals(child.BrowserEndpoint(listenerIndex))))
        {
            await browser.CloseAsync();
            return ProjectBridge.Failure("browser_requires_capture");
        }
        if (result is not null) return ProjectBridge.Failure(result);
        return browser.RequiresCaSetup
            ? new JsonObject { ["ok"] = true, ["caSetupRequired"] = true,
                ["sha256"] = captureCaFingerprint, ["caImportPath"] = importPath }
            : new JsonObject { ["ok"] = true };
    }

    private JsonObject AcknowledgeBrowserCa(string fingerprint)
    {
        if (selected?.Stamp is null || capture is null ||
            ProjectBridge.String(captureStatus["state"]) != "running" ||
            captureCaFingerprint != fingerprint || !browser.AcknowledgeCa(fingerprint))
            return ProjectBridge.Failure("browser_ca_setup_required");
        return new JsonObject { ["ok"] = true };
    }

    private async Task<(string? Fingerprint, string? Error)> PrepareBrowserCaAsync(Selection project)
    {
        var load = new BridgeRequest(0, "listenerSettingsLoad", null, new());
        var settings = await ProjectBridge.RunAsync(load, project, lifetime.Token);
        ProjectBridge.Approve(load, project, settings);
        if (!settings.IsSuccess || ProjectBridge.String(settings.Value["settings"]) is not { } document)
            return (null, settings.Error ?? "listener_settings_load_failed");
        bool inspect;
        try
        {
            using var parsed = JsonDocument.Parse(document);
            inspect = parsed.RootElement.TryGetProperty("network", out var network) &&
                network.TryGetProperty("tlsInspection", out var value) && value.GetBoolean();
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException)
        { return (null, "listener_settings_load_failed"); }
        if (!inspect) return (null, null);
        var ensure = new BridgeRequest(0, "caEnsure", null, new());
        var created = await ProjectBridge.RunAsync(ensure, project, lifetime.Token);
        ProjectBridge.Approve(ensure, project, created);
        var fingerprint = ProjectBridge.String(created.Value["sha256"]);
        if (!created.IsSuccess || fingerprint is null) return (null, created.Error ?? "browser_ca_invalid");
        string destination;
        try { destination = browser.PrepareCaExport(fingerprint); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { return (null, "browser_ca_unavailable"); }
        var export = new BridgeRequest(0, "caExport", null, new());
        var copied = await ProjectBridge.RunAsync(export, project, lifetime.Token, destination: destination);
        ProjectBridge.Approve(export, project, copied);
        if (!copied.IsSuccess) return (null, copied.Error ?? "browser_ca_invalid");
        if (ProjectBridge.String(copied.Value["sha256"]) != fingerprint) return (null, "browser_ca_invalid");
        return (fingerprint, null);
    }

    private async Task<JsonObject> ReplayDuringCaptureAsync(BridgeRequest request, DesktopCaptureProcess child)
    {
        var project = selected;
        if (project?.Stamp is null || !child.Alive || ProjectBridge.String(captureStatus["state"]) != "running")
            return ProjectBridge.Failure("capture_unconfirmed");
        var sourceId = request.Fields["id"].GetString()!;
        var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal)
        {
            ["id"] = JsonSerializer.SerializeToElement(sourceId),
        };
        var prepare = new BridgeRequest(0, "replayPrepare", null, fields);
        var prepared = await HandleCaptureAsync(prepare);
        if (prepared["ok"] is not JsonValue success || !success.TryGetValue<bool>(out var ok) || !ok)
            return ProjectBridge.Failure(ProjectBridge.String(prepared["error"]) ?? "replay_failed");
        if (closed || closeRequested || failed || !ReferenceEquals(capture, child) || !ReferenceEquals(selected, project) ||
            !child.Alive || ProjectBridge.String(captureStatus["state"]) != "running" ||
            prepared.Count != 3 || ProjectBridge.String(prepared["id"]) != sourceId ||
            !ProjectBridge.ValidListenerSettingsFrame(ProjectBridge.String(prepared["settings"])))
            return ProjectBridge.Failure("capture_unconfirmed");

        var settings = ProjectBridge.String(prepared["settings"])!;
        var result = await Task.Run(() => ProjectBridge.RunAsync(request, project, lifetime.Token, replay,
                                                                 liveSettings: settings));
        if (closed || closeRequested || failed || !ReferenceEquals(capture, child) || !ReferenceEquals(selected, project))
            return ProjectBridge.Failure("capture_unconfirmed");
        return result.Value;
    }

    private async Task<JsonObject> HandleCaptureAsync(BridgeRequest request)
    {
        if (!captureAvailable) return ProjectBridge.Failure("capture_unavailable");
        if (request.Action == "captureStop") await browser.CloseAsync();
        var project = selected;
        var child = capture;
        Selection? starting = null;
        if (request.Action == "captureStart")
        {
            if (child is not null) return ProjectBridge.Failure(project is null ? "capture_unconfirmed" : "project_busy");
            if (project?.Stamp is null) return ProjectBridge.Failure("no_project");
            var ca = await PrepareBrowserCaAsync(project);
            if (ca.Error is not null) return ProjectBridge.Failure(ca.Error);
            captureCaFingerprint = ca.Fingerprint;
            starting = project;
            harApproval = null;
            apiApproval = null;
            child = new DesktopCaptureProcess(request.CaptureListeners!);
            capture = child;
        }
        else if (child is null)
        {
            return project is null ? ProjectBridge.Failure("no_project") : DesktopCaptureProcess.StatusResponse(captureStatus);
        }
        if (project is null)
        {
            await browser.CloseAsync();
            var closure = await Task.Run(child.CloseAsync);
            if (!closure.Alive && !closeRequested) capture = null;
            return ProjectBridge.Failure("capture_unconfirmed");
        }

        var token = lifetime.Token;
        var result = await Task.Run(() => child.ExchangeAsync(request, starting, token));
        if (!child.Alive)
        {
            await browser.CloseAsync();
            if (!closeRequested) capture = null;
            captureCaFingerprint = null;
        }
        if (closed || closeRequested || failed) return ProjectBridge.Failure("capture_unconfirmed");
        if (result.SettledStamp is { } stamp) SetSelection(project with { Stamp = stamp });
        if (result.Value["capture"] is JsonObject status) captureStatus = status;
        else if (ProjectBridge.String(result.Value["error"]) is "capture_unconfirmed" or "project_changed")
        {
            await browser.CloseAsync();
            SetSelection(null);
            captureStatus = DesktopCaptureProcess.IdleStatus();
        }
        return result.Value;
    }

    private void Reply(int id, JsonObject result)
    {
        if (!closed && !closeRequested && ready && View.Source == PageUri)
            View.PostWebMessageAsJson(ProjectBridge.SerializeReply(id, result));
    }

    private static bool ValidPath(string path, string action, out bool encrypted)
    {
        encrypted = Path.GetExtension(path).Equals(".wiresiftx", StringComparison.OrdinalIgnoreCase);
        return Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal) &&
            (Path.GetExtension(path).Equals(".wiresift", StringComparison.OrdinalIgnoreCase) || (encrypted && action == "open"));
    }

    private ProjectChoice? ChooseProject(BridgeRequest request)
    {
        var copy = DialogCopy.For(request.Locale);
        if (request.Action == "create")
        {
            using var dialog = ProjectDialogs.SaveProjectPicker(copy.New);
            selfTest?.PrepareNativePicker(dialog, request.Action);
            return dialog.ShowDialog(this) == DialogResult.OK ? new ProjectChoice(dialog.FileName) : null;
        }

        using var picker = ProjectDialogs.OpenPicker(copy.Open);
        selfTest?.PrepareNativePicker(picker, request.Action);
        if (picker.ShowDialog(this) != DialogResult.OK) return null;
        var path = picker.FileName;
        if (!ValidPath(path, request.Action, out var encrypted) || !encrypted) return new ProjectChoice(path);
        var passphrase = ProjectDialogs.PromptPassphrase(this, copy.UnlockTitle, copy.Passphrase, copy.Unlock, copy.Cancel);
        return passphrase is null ? null : new ProjectChoice(path, passphrase);
    }

    private static bool ValidTransferPath(string path, string format) =>
        Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal) &&
        path.AsSpan(2).IndexOf(':') < 0 && Path.GetExtension(path).Equals("." + format, StringComparison.OrdinalIgnoreCase);

    private string? ChooseReportDestination(BridgeRequest request)
    {
        string format = request.ReportFormat;
        var copy = DialogCopy.For(request.Locale);
        var (title, fileName) = request.Action switch
        {
            "reviewReportSave" => (copy.SaveReviewReport, "wiresift-passive-review.json"),
            "resourceReportSave" => (copy.SaveResourceReport, $"wiresift-resource-analysis.{format}"),
            _ => (copy.SaveEvidence, $"WireSift-evidence.{format}"),
        };
        using var picker = new SaveFileDialog
        {
            Title = title,
            Filter = $"{format.ToUpperInvariant()} (*.{format})|*.{format}",
            DefaultExt = format,
            AddExtension = true,
            FileName = fileName,
            CheckPathExists = true,
            OverwritePrompt = false,
            RestoreDirectory = true,
        };
        return picker.ShowDialog(this) == DialogResult.OK ? picker.FileName : null;
    }

    private string? ChooseCaDestination()
    {
        string title = dialogLocale switch
        {
            "pl" => "Eksportuj certyfikat CA",
            "de" => "CA-Zertifikat exportieren",
            "fr" => "Exporter le certificat de l’autorité",
            "pt-BR" => "Exportar certificado da CA",
            _ => "Export CA certificate",
        };
        using var picker = new SaveFileDialog
        {
            Title = title,
            Filter = "PEM (*.pem)|*.pem",
            DefaultExt = "pem",
            AddExtension = true,
            FileName = "wiresift-ca.pem",
            CheckPathExists = true,
            OverwritePrompt = false,
            RestoreDirectory = true,
        };
        return picker.ShowDialog(this) == DialogResult.OK ? picker.FileName : null;
    }

    private string? ChooseInputSource(string title, string filter, string extension)
    {
        using var picker = new OpenFileDialog
        {
            Title = title,
            Filter = filter,
            DefaultExt = extension,
            AddExtension = true,
            CheckFileExists = true,
            RestoreDirectory = true,
        };
        return picker.ShowDialog(this) == DialogResult.OK ? picker.FileName : null;
    }

    private void ClosingWindow(object? sender, FormClosingEventArgs args)
    {
        if (closed) return;
        bool userClosing = args.CloseReason == CloseReason.UserClosing;
        if (confirmingTemporaryClose)
        {
            args.Cancel = true;
            return;
        }
        if (userClosing && !failed && !discardTemporaryOnClose &&
            (temporaryProjectDirectory is not null || inFlight == "createTemporary"))
        {
            confirmingTemporaryClose = true;
            try
            {
                discardTemporaryOnClose = ProjectDialogs.ConfirmTemporaryDiscard(this, DialogCopy.For(dialogLocale));
            }
            finally { confirmingTemporaryClose = false; }
            if (!discardTemporaryOnClose)
            {
                args.Cancel = true;
                return;
            }
        }
        if (capture is not null || browser.RequiresClose ||
            (userClosing && (writing || (discardTemporaryOnClose && inFlight is not null))))
        {
            args.Cancel = true;
            closeRequested = true;
            Enabled = false;
            if (capture is not null || browser.RequiresClose)
            {
                lifetime.Cancel();
                if (inFlight is null && !closingCapture)
                    BeginInvoke((Action)(() => _ = FinishDeferredCloseAsync()));
            }
            return;
        }
        closed = true;
        ready = false;
        SetSelection(null);
        lifetime.Cancel();
        if (discardTemporaryOnClose && temporaryProjectDirectory is { } directory)
        {
            if (TryDeleteTemporaryProject(directory))
                temporaryProjectDirectory = null;
            else
            {
                ExitCode = 1;
                var error = DialogCopy.For(dialogLocale).DiscardTemporaryError;
                if (selfTest is null)
                    MessageBox.Show(this, error, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                else
                    Console.Error.WriteLine(error);
            }
        }
    }

    private async Task FinishDeferredCloseAsync()
    {
        if (closingCapture || closed) return;
        closingCapture = true;
        await browser.CloseAsync();
        if (capture is { } child)
        {
            var closure = await Task.Run(child.CloseAsync);
            if (!closure.Orderly) ExitCode = 1;
            if (closure.Alive)
            {
                closingCapture = false;
                webView.Enabled = false;
                Enabled = true;
                var error = DialogCopy.For(dialogLocale).CaptureCloseError;
                if (selfTest is null)
                    MessageBox.Show(this, error, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                else
                    Console.Error.WriteLine(error);
                return;
            }
            capture = null;
            if (failed) ShowStartupError();
        }
        Close();
    }

    protected override void Dispose(bool disposing)
    {
        if (!disposing || disposed)
        {
            base.Dispose(disposing);
            return;
        }
        disposed = true;
        lifetime.Cancel();
        browser.Dispose();
        webView.Dispose();
        base.Dispose(true);
        var stopped = profileBrowser is null;
        try
        {
            if (profileBrowser is not null) stopped = profileBrowser.WaitForExit(2500);
        }
        catch (InvalidOperationException) { }
        profileBrowser?.Dispose();
        if (stopped)
        {
            try { Directory.Delete(profileDirectory, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        lifetime.Dispose();
    }
}

internal sealed record DialogCopy(string Open, string New, string UnlockTitle, string Passphrase, string Unlock,
    string Cancel, string StartupError, string CaptureCloseError, string SaveEvidence, string OpenHar, string OpenApi,
    string SaveReviewReport, string SaveResourceReport, string SaveEncryptedCopy, string CopyPassphraseTitle, string CopyPassphrase,
    string ConfirmCopyPassphrase, string CopySave, string CopyPassphraseMismatch, string DiscardTemporary,
    string DiscardTemporaryMessage, string DiscardTemporaryError)
{
    private static readonly Dictionary<string, DialogCopy> Labels = new(StringComparer.Ordinal)
    {
        ["en"] = new("Open project", "New project", "Unlock encrypted project", "Project passphrase", "Unlock", "Cancel",
            "The WireSift workspace could not start. Check that the WebView2 Runtime is installed.",
            "The capture process is still running. Close this window again to retry.", "Save redacted evidence",
            "Choose a HAR file", "Choose an OpenAPI definition", "Save passive review report",
            "Save resource analysis report", "Save encrypted copy",
            "Set the copy’s passphrase", "New passphrase", "Confirm new passphrase", "Save",
            "Enter the same passphrase in both fields (up to 1,024 UTF-8 bytes).", "Discard and quit",
            "Quitting deletes the temporary project. Cancel to save a copy or keep working.",
            "WireSift could not delete all files for the temporary project. Some files remain in the temporary folder."),
        ["pl"] = new("Otwórz projekt", "Nowy projekt", "Odblokuj zaszyfrowany projekt", "Hasło projektu", "Odblokuj", "Anuluj",
            "Nie udało się uruchomić WireSift. Sprawdź, czy środowisko WebView2 jest zainstalowane.",
            "Proces przechwytywania nadal działa. Zamknij okno ponownie, aby ponowić próbę.", "Zapisz zredagowany dowód",
            "Wybierz plik HAR", "Wybierz definicję OpenAPI", "Zapisz raport przeglądu pasywnego",
            "Zapisz raport analizy zasobów", "Zapisz zaszyfrowaną kopię",
            "Ustaw hasło kopii", "Nowe hasło", "Potwierdź nowe hasło", "Zapisz",
            "Wpisz to samo hasło w obu polach (do 1024 bajtów UTF-8).", "Usuń i zamknij",
            "Zamknięcie aplikacji usuwa projekt tymczasowy. Wybierz Anuluj, aby zapisać kopię lub dalej pracować.",
            "WireSift nie usunął wszystkich plików projektu tymczasowego. Część plików pozostała w katalogu tymczasowym."),
        ["de"] = new("Projekt öffnen", "Neues Projekt", "Verschlüsseltes Projekt entsperren", "Projektpassphrase", "Entsperren", "Abbrechen",
            "WireSift konnte nicht gestartet werden. Prüfen Sie, ob die WebView2-Laufzeit installiert ist.",
            "Der Aufzeichnungsprozess läuft noch. Schließen Sie dieses Fenster erneut.", "Redigierte Belege speichern",
            "HAR-Datei auswählen", "OpenAPI-Definition auswählen", "Bericht zur passiven Prüfung speichern",
            "Ressourcenanalysebericht speichern", "Verschlüsselte Kopie speichern",
            "Passphrase für die Kopie festlegen", "Neue Passphrase",
            "Neue Passphrase bestätigen", "Speichern",
            "Geben Sie in beide Felder dieselbe Passphrase ein (bis zu 1024 UTF-8-Bytes).", "Verwerfen und beenden",
            "Beim Beenden wird das temporäre Projekt gelöscht. Wählen Sie Abbrechen, um eine Kopie zu speichern oder weiterzuarbeiten.",
            "WireSift konnte nicht alle Dateien des temporären Projekts löschen. Einige Dateien verbleiben im temporären Ordner."),
        ["fr"] = new("Ouvrir un projet", "Nouveau projet", "Déverrouiller le projet chiffré", "Phrase secrète du projet", "Déverrouiller", "Annuler",
            "WireSift n’a pas pu démarrer. Vérifiez que le runtime WebView2 est installé.",
            "Le processus de capture est toujours en cours. Fermez à nouveau cette fenêtre.", "Enregistrer les éléments expurgés",
            "Sélectionner un fichier HAR", "Sélectionner une définition OpenAPI", "Enregistrer le rapport d’analyse passive",
            "Enregistrer le rapport d’analyse des ressources", "Enregistrer une copie chiffrée",
            "Définir la phrase secrète de la copie", "Nouvelle phrase secrète",
            "Confirmer la nouvelle phrase secrète", "Enregistrer",
            "Saisissez la même phrase dans les deux champs (1 024 octets UTF-8 au maximum).", "Supprimer et quitter",
            "Quitter supprime le projet temporaire. Sélectionnez Annuler pour enregistrer une copie ou continuer à travailler.",
            "WireSift n’a pas pu supprimer tous les fichiers du projet temporaire. Certains fichiers restent dans le dossier temporaire."),
        ["pt-BR"] = new("Abrir projeto", "Novo projeto", "Desbloquear projeto criptografado", "Senha do projeto", "Desbloquear", "Cancelar",
            "Não foi possível iniciar o WireSift. Verifique se o ambiente de execução do WebView2 está instalado.",
            "O processo de captura ainda está em execução. Feche esta janela novamente.", "Salvar evidência com supressões",
            "Selecionar um arquivo HAR", "Selecionar uma definição OpenAPI", "Salvar relatório da análise passiva",
            "Salvar relatório da análise de recursos", "Salvar uma cópia criptografada",
            "Definir a senha da cópia", "Nova senha", "Confirmar a nova senha", "Salvar",
            "Digite a mesma senha nos dois campos (até 1.024 bytes UTF-8).", "Descartar e sair",
            "Sair exclui o projeto temporário. Selecione Cancelar para salvar uma cópia ou continuar trabalhando.",
            "O WireSift não conseguiu excluir todos os arquivos do projeto temporário. Alguns arquivos permanecem na pasta temporária."),
    };

    internal static bool Supports(string locale) => Labels.ContainsKey(locale);

    internal static DialogCopy For(string? locale)
    {
        if (locale is not null && Labels.TryGetValue(locale, out var chosen)) return chosen;
        var language = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
        return Labels.GetValueOrDefault(language == "pt" ? "pt-BR" : language) ?? Labels["en"];
    }
}
