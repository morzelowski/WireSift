using System.Collections;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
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
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using var form = new MainForm(selfTest);
        Application.Run(form);
        return form.ExitCode;
    }
}

internal sealed class MainForm : Form
{
    private const string Origin = "https://wiresift.invalid/";
    internal const string PageUri = Origin + "index.html";
    private const string Headers =
        "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; " +
        "connect-src 'none'; frame-src 'none'; child-src 'none'; frame-ancestors 'none'; " +
        "worker-src 'none'; object-src 'none'; img-src 'none'; base-uri 'none'; form-action 'none'\r\n" +
        "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n";
    private static readonly (string Name, string Mime)[] AssetNames =
        [("index.html", "text/html"), ("styles.css", "text/css"), ("app.js", "text/javascript"), ("locales.js", "text/javascript")];

    // The adapter uses only WebView2's JSON message channel. It has no project data or native objects.
    private const string Adapter = $$"""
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
        })();
        """;

    private readonly SelfTest? selfTest;
    private readonly WebView2 webView = new() { Dock = DockStyle.Fill };
    private readonly Dictionary<string, (byte[] Bytes, string Mime)> assets = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource lifetime = new();
    private readonly string profileDirectory = Path.Combine(Path.GetTempPath(), $"WireSift-HTML-{Guid.NewGuid():N}");
    private CoreWebView2Environment? environment;
    private Process? profileBrowser;
    private Selection? selected;
    private bool ready;
    private bool closed;
    private bool disposed;
    private bool failed;
    private bool closeRequested;
    private string? inFlight;
    private bool writing;
    private ulong? initialNavigation;

    internal MainForm(SelfTest? selfTest)
    {
        this.selfTest = selfTest;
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
            await View.AddScriptToExecuteOnDocumentCreatedAsync(Adapter);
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
        selected = null;
        ExitCode = 1;
        BeginInvoke((Action)(() =>
        {
            if (closed) return;
            if (selfTest is null)
                MessageBox.Show(this, DialogCopy.For(null).StartupError, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            Close();
        }));
    }

    private void MessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        if (closed || !ready || args.Source != PageUri || View.Source != PageUri) return;
        var request = ProjectBridge.Parse(args.WebMessageAsJson, out var id);
        if (id == 0) return;
        if (request is null)
        {
            Reply(id, ProjectBridge.Failure("invalid_request"));
            return;
        }
        if (inFlight is not null)
        {
            Reply(id, ProjectBridge.Failure("busy"));
            return;
        }
        inFlight = request.Action;
        // The native file and unlock dialogs must run after WebView2 returns from this event.
        BeginInvoke((Action)(() => _ = HandleAsync(request)));
    }

    private async Task HandleAsync(BridgeRequest request)
    {
        try
        {
            if (closed) return;
            var context = selected;
            if (request.SelectsProject)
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

            writing = request.Action is "create" or "annotate";
            var token = lifetime.Token;
            var result = await Task.Run(() => ProjectBridge.RunAsync(request, context, token), token);
            if (closed) return;
            var resultScope = ProjectBridge.Approve(request, context, result);
            if (resultScope is not null)
                selected = resultScope;
            else if (!request.SelectsProject && (result.Error is "project_changed" or "annotation_save_unconfirmed"))
                selected = null;
            Reply(request.Id, result.Value);
        }
        catch (Exception error) when (error is IOException or COMException or InvalidOperationException or ArgumentException or OperationCanceledException)
        {
            if (!closed)
            {
                if (request.Action == "annotate") selected = null;
                Reply(request.Id, ProjectBridge.Failure(ProjectBridge.Fallback(request.Action)));
            }
        }
        finally
        {
            writing = false;
            inFlight = null;
            if (closeRequested && !closed) Close();
        }
    }

    private void Reply(int id, JsonObject result)
    {
        if (!closed && ready && View.Source == PageUri)
            View.PostWebMessageAsJson(new JsonObject { ["id"] = id, ["result"] = result }.ToJsonString());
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
            using var dialog = new SaveFileDialog
            {
                Title = copy.New,
                Filter = "WireSift (*.wiresift)|*.wiresift",
                DefaultExt = "wiresift",
                AddExtension = true,
                FileName = "WireSift.wiresift",
                CheckPathExists = true,
                OverwritePrompt = false,
                RestoreDirectory = true,
            };
            selfTest?.PrepareNativePicker(dialog, request.Action);
            return dialog.ShowDialog(this) == DialogResult.OK ? new ProjectChoice(dialog.FileName) : null;
        }

        using var picker = new OpenFileDialog
        {
            Title = copy.Open,
            Filter = "WireSift (*.wiresift;*.wiresiftx)|*.wiresift;*.wiresiftx",
            CheckFileExists = true,
            CheckPathExists = true,
            Multiselect = false,
            RestoreDirectory = true,
        };
        selfTest?.PrepareNativePicker(picker, request.Action);
        if (picker.ShowDialog(this) != DialogResult.OK) return null;
        var path = picker.FileName;
        if (!ValidPath(path, request.Action, out var encrypted) || !encrypted) return new ProjectChoice(path);
        var passphrase = PromptPassphrase(copy);
        return passphrase is null ? null : new ProjectChoice(path, passphrase);
    }

    private string? PromptPassphrase(DialogCopy copy)
    {
        using var dialog = new Form
        {
            Text = copy.UnlockTitle,
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            ShowInTaskbar = false,
            AutoScaleMode = AutoScaleMode.Font,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12),
        };
        using var layout = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 1 };
        using var input = new TextBox
        {
            UseSystemPasswordChar = true,
            MaxLength = 1025,
            Width = 320,
            AccessibleName = copy.Passphrase,
            Dock = DockStyle.Top,
        };
        using var actions = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Dock = DockStyle.Fill };
        using var unlock = new Button { Text = copy.Unlock, DialogResult = DialogResult.OK, AutoSize = true };
        using var cancel = new Button { Text = copy.Cancel, DialogResult = DialogResult.Cancel, AutoSize = true };
        layout.Controls.Add(new Label { Text = copy.Passphrase, AutoSize = true });
        layout.Controls.Add(input);
        actions.Controls.Add(unlock);
        actions.Controls.Add(cancel);
        layout.Controls.Add(actions);
        dialog.Controls.Add(layout);
        dialog.AcceptButton = unlock;
        dialog.CancelButton = cancel;
        dialog.ActiveControl = input;
        var accepted = dialog.ShowDialog(this) == DialogResult.OK;
        var passphrase = accepted ? input.Text : null;
        input.Clear();
        return passphrase;
    }

    private void ClosingWindow(object? sender, FormClosingEventArgs args)
    {
        if (writing && args.CloseReason == CloseReason.UserClosing)
        {
            args.Cancel = true;
            closeRequested = true;
            Enabled = false;
            return;
        }
        closed = true;
        ready = false;
        selected = null;
        lifetime.Cancel();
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

internal sealed record DialogCopy(string Open, string New, string UnlockTitle, string Passphrase, string Unlock, string Cancel, string StartupError)
{
    private static readonly Dictionary<string, DialogCopy> Labels = new(StringComparer.Ordinal)
    {
        ["en"] = new("Open project", "New project", "Unlock encrypted project", "Project passphrase", "Unlock", "Cancel",
            "The WireSift workspace could not start. Check that the WebView2 Runtime is installed."),
        ["pl"] = new("Otwórz projekt", "Nowy projekt", "Odblokuj zaszyfrowany projekt", "Hasło projektu", "Odblokuj", "Anuluj",
            "Nie udało się uruchomić WireSift. Sprawdź, czy środowisko WebView2 jest zainstalowane."),
        ["de"] = new("Projekt öffnen", "Neues Projekt", "Verschlüsseltes Projekt entsperren", "Projektpassphrase", "Entsperren", "Abbrechen",
            "WireSift konnte nicht gestartet werden. Prüfen Sie, ob die WebView2-Laufzeit installiert ist."),
        ["fr"] = new("Ouvrir un projet", "Nouveau projet", "Déverrouiller le projet chiffré", "Phrase secrète du projet", "Déverrouiller", "Annuler",
            "WireSift n’a pas pu démarrer. Vérifiez que le runtime WebView2 est installé."),
        ["pt-BR"] = new("Abrir projeto", "Novo projeto", "Desbloquear projeto criptografado", "Senha do projeto", "Desbloquear", "Cancelar",
            "Não foi possível iniciar o WireSift. Verifique se o ambiente de execução do WebView2 está instalado."),
    };

    internal static bool Supports(string locale) => Labels.ContainsKey(locale);

    internal static DialogCopy For(string? locale)
    {
        if (locale is not null && Labels.TryGetValue(locale, out var chosen)) return chosen;
        var language = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
        return Labels.GetValueOrDefault(language == "pt" ? "pt-BR" : language) ?? Labels["en"];
    }
}
