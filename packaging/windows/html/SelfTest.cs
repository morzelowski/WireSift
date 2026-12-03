using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace WireSiftDesktop;

internal sealed class SelfTest(
    string mode, string? project, string? passphrase, string? expectedError, bool nativeChooser = false,
    int originPort = 0)
{
    private const string Note = "  Synthetic note żółć 🧪\n<review> & details  ";
    private const string NoProject = """
        document.querySelector('#project-name').textContent ===
        window.wiresiftLocales[document.querySelector('#locale').value].noProject
        """;

    internal bool UseNativeChooser => nativeChooser || mode == "chooser";

    internal static SelfTest? Parse(string[] args)
    {
        if (args.Length == 0) return null;
        if (args is ["--self-test", "chooser"]) return new SelfTest("chooser", null, null, null);
        if (args is ["--self-test", "capture" or "capture-close", _, "--origin-port", _] &&
            int.TryParse(args[4], NumberStyles.None, CultureInfo.InvariantCulture, out int port) && port is > 0 and <= 65535)
            return new SelfTest(args[1], FixturePath(args[2]), null, null, nativeChooser: true, originPort: port);
        if (args.Length < 3 || args[0] != "--self-test" ||
            args[1] is not ("open" or "create" or "annotate" or "read-note"))
            throw InvalidArguments();

        string mode = args[1];
        string project = FixturePath(args[2]);
        bool encrypted = Path.GetExtension(project).Equals(".wiresiftx", StringComparison.OrdinalIgnoreCase);
        if (args is [_, _, _, "--native-chooser"] && (mode == "create" && !encrypted || mode == "open" && encrypted))
            return new SelfTest(mode, project, null, null, nativeChooser: true);

        string? error = null;
        int next = 3;
        if (args.Length >= 5 && args[3] == "--expect-error")
        {
            error = args[4];
            next = 5;
            if (!((mode == "open" && encrypted && error == "unlock_failed") ||
                  (mode == "create" && !encrypted && error == "project_exists")))
                throw InvalidArguments();
        }

        if (encrypted && mode != "create" && args.Length == next + 1 && args[next] == "--passphrase-stdin")
            return new SelfTest(mode, project, ReadPassphrase(), error);
        if (encrypted || args.Length != next) throw InvalidArguments();
        return new SelfTest(mode, project, null, error);
    }

    private static ArgumentException InvalidArguments() => new("Invalid WireSift HTML self-test arguments.");

    private static string FixturePath(string argument)
    {
        if (!Path.IsPathFullyQualified(argument)) throw InvalidArguments();
        string path = Path.GetFullPath(argument);
        string? folder = Path.GetDirectoryName(path);
        if (folder is null || !Path.GetFileName(folder).StartsWith("wiresift-windows-html-smoke-", StringComparison.Ordinal) ||
            !string.Equals(Path.GetDirectoryName(folder), Path.TrimEndingDirectorySeparator(Path.GetTempPath()),
                StringComparison.OrdinalIgnoreCase) ||
            Path.GetExtension(path).ToLowerInvariant() is not (".wiresift" or ".wiresiftx") ||
            !Directory.Exists(folder) || File.GetAttributes(folder).HasFlag(FileAttributes.ReparsePoint) ||
            (File.Exists(path) && File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)))
            throw InvalidArguments();
        return path;
    }

    private static string ReadPassphrase()
    {
        if (!Console.IsInputRedirected) throw InvalidArguments();
        using Stream input = Console.OpenStandardInput();
        byte[] bytes = new byte[1025];
        try
        {
            int count = input.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            if (count == 0 || count == bytes.Length || Array.IndexOf(bytes, (byte)0, 0, count) >= 0)
                throw InvalidArguments();
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes, 0, count);
        }
        finally
        {
            Array.Clear(bytes);
        }
    }

    internal ProjectChoice? ChooseProject(string action) =>
        project is not null && action == (mode == "create" ? "create" : "open")
            ? new ProjectChoice(project, passphrase) : null;

    internal void PrepareNativePicker(FileDialog dialog, string action)
    {
        if (!nativeChooser || project is null || action != (mode == "create" ? "create" : "open")) return;
        dialog.InitialDirectory = Path.GetDirectoryName(project)!;
        dialog.FileName = Path.GetFileName(project);
        dialog.FileOk += (_, result) =>
        {
            if (!string.Equals(dialog.FileName, project, StringComparison.OrdinalIgnoreCase))
                result.Cancel = true;
        };
    }

    internal async Task<bool> RunAsync(MainForm form)
    {
        // Installed capture now exercises live Workbench replay before Chromium and the large exchange.
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var clock = Stopwatch.StartNew();
        long chromiumLaunchMs = -1;
        string stage = "workspace";

        Task<string> Script(string js) => form.View.ExecuteScriptAsync(js).WaitAsync(limit.Token);

        Task<string> Search(string query) => Script($$"""
            (() => {
                const search = document.querySelector('#search');
                search.value = {{JsonSerializer.Serialize(query)}};
                search.dispatchEvent(new Event('input', { bubbles: true }));
                search.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
            })()
            """);

        async Task Wait(string description, string condition)
        {
            stage = description;
            while (await Script(condition) != "true")
                await Task.Delay(50, limit.Token);
        }

        async Task Capture()
        {
            const string running = "document.querySelector('#capture-status').dataset.state === 'running'";
            const string firstButton = """document.querySelector('#history-rows tr[data-row-id="3"] .row-button')""";
            const string newestButton = """document.querySelector('#history-rows tr[data-row-id="4"] .row-button')""";
            const string newestSelected = """
                document.querySelector('#search').value === 'inventory' &&
                document.querySelector('#history-rows tr[data-selected="true"]')?.dataset.rowId === '4' &&
                document.querySelector('#request-message').textContent.includes('capture-two') &&
                document.querySelector('#request-message').textContent.includes('large-live-request') &&
                document.querySelector('#response-message').textContent.includes('large-live-response') &&
                document.querySelector('#request-message').textContent.includes('q'.repeat(9216)) &&
                document.querySelector('#response-message').textContent.includes('r'.repeat(9216)) &&
                document.querySelector('#request-notice').hidden &&
                document.querySelector('#response-notice').hidden
                """;
            await Wait("capture capability", "window.wiresiftCapabilities?.capture === true");
            await Script("document.querySelector('#proxy-settings-toggle').click()");
            await Wait("capture settings", """
                document.querySelector('#capture-port').getClientRects().length > 0 &&
                !document.querySelector('#capture-port').disabled
                """);
            await Script("""
                (() => {
                    document.querySelector('#capture-host').value = '127.0.0.1';
                    document.querySelector('#capture-port').value = '0';
                    document.querySelector('#proxy-settings-toggle').click();
                })()
                """);
            await Wait("capture controls", "!document.querySelector('#capture-start').disabled");
            await Script("document.querySelector('#capture-start').click()");
            await Wait("listener started", $$"""
                {{running}} && !document.querySelector('#search').disabled &&
                ['#new-project', '#open-project'].every(id => document.querySelector(id).disabled) &&
                ['#workspace-target', '#workspace-proxy'].every(id => !document.querySelector(id).disabled)
                """);
            const string loopback = "127.0.0.1:";
            var address = JsonSerializer.Deserialize<string>(await Script("document.querySelector('#capture-address').textContent"));
            if (address is null || !address.StartsWith(loopback, StringComparison.Ordinal) ||
                !int.TryParse(address.AsSpan(loopback.Length), NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
                port is < 1 or > 65535 || port == originPort)
                throw new InvalidDataException();
            Console.WriteLine($"WireSift HTML self-test loopback port {port}.");

            await Search("synthetic-live-no-match");
            await Wait("live search excludes history", "document.querySelectorAll('#history-rows tr').length === 0");
            await Search("inventory");
            await Wait("live search restores history", """
                document.querySelectorAll('#history-rows tr').length === 1 &&
                document.querySelector('#history-rows tr[data-selected="true"]')?.dataset.rowId === '1'
                """);
            using var client = new HttpClient(new HttpClientHandler
            {
                Proxy = new WebProxy($"http://{loopback}{port}", BypassOnLocal: false),
                AllowAutoRedirect = false,
            }) { MaxResponseContentBufferSize = 16 * 1024 };
            async Task Request(bool large)
            {
                string payload = large
                    ? "{\"fixture\":\"large-live-request\",\"padding\":\"" + new string('q', 9216) + "\"}"
                    : "{\"fixture\":\"wire-check-request\"}";
                using var request = new HttpRequestMessage(HttpMethod.Post, $"http://{loopback}{originPort}/synthetic/inventory-check")
                {
                    Content = new StringContent(payload, Encoding.UTF8, "application/json"),
                };
                request.Headers.Add("X-Fixture", large ? "capture-two" : "capture-one");
                using var response = await client.SendAsync(request, limit.Token);
                if (response.StatusCode != HttpStatusCode.Created) throw new InvalidDataException();
            }
            stage = "first synthetic request";
            await Request(large: false);
            await Wait("first committed exchange", $$"""
                {{running}} && {{firstButton}}?.matches(':enabled') &&
                document.querySelector('#history-rows tr')?.dataset.rowId === '3'
                """);
            await Script($$"""{{firstButton}}.click()""");
            await Wait("first live inspection", """
                document.querySelector('#request-message').textContent.includes('capture-one') &&
                document.querySelector('#response-message').textContent.includes('wire-check-response')
                """);
            await Script("document.querySelector('#request-workbench').click()");
            await Wait("live Workbench draft", """
                document.querySelector('#workspace-workbench').getAttribute('aria-current') === 'page' &&
                document.querySelector('#workbench-request-message').value.includes('capture-one') &&
                !document.querySelector('#workbench-send').disabled &&
                !document.querySelector('#workbench-duplicate').disabled &&
                document.querySelector('#workbench-save').disabled
                """);
            await Script("document.querySelector('#workbench-duplicate').click()");
            await Wait("live Workbench variant", """
                document.querySelector('#workbench-tabs button[aria-pressed="true"]')?.dataset.draft.startsWith('variant-') &&
                !document.querySelector('#workbench-send').disabled
                """);
            await Script("document.querySelector('#workbench-send').click()");
            await Wait("live Workbench response", """
                document.querySelector('#workbench-response-message').value.includes('wire-check-response') &&
                document.querySelector('#workbench-storage-status').textContent.includes(
                    window.wiresiftLocales[document.querySelector('#locale').value].workbenchSaveAfterCapture) &&
                document.querySelector('#workbench-save').disabled
                """);
            await Script("document.querySelector('#workbench-back').click()");
            await Wait("return from live Workbench", """
                document.querySelector('#workspace-proxy').getAttribute('aria-current') === 'page' &&
                document.querySelector('#history-rows tr[data-selected="true"]')?.dataset.rowId === '3'
                """);
            if (await Script("window.wiresiftBrowserAvailable") == "true")
            {
                await Wait("Chromium action", "document.querySelector('#browser-open').matches(':enabled')");
                long browserStartMs = clock.ElapsedMilliseconds;
                await Script("document.querySelector('#browser-open').click()");
                await Wait("Chromium launch", "document.querySelector('#browser-status').dataset.state === 'opened'");
                chromiumLaunchMs = clock.ElapsedMilliseconds - browserStartMs;
            }
            if (mode == "capture-close") return;

            await Script($$"""{{firstButton}}.focus()""");
            await Wait("first live row focus", $$"""document.activeElement === {{firstButton}}""");
            stage = "large synthetic request";
            await Request(large: true);
            await Wait("focused live refresh", $$"""
                {{running}} && document.querySelector('#history-rows tr')?.dataset.rowId === '4' &&
                document.querySelectorAll('#history-rows tr').length === 3 &&
                document.querySelector('#search').value === 'inventory' &&
                document.querySelector('#history-rows tr[data-selected="true"]')?.dataset.rowId === '3' &&
                document.activeElement === {{firstButton}} &&
                document.querySelector('#request-message').textContent.includes('capture-one')
                """);
            await Script($$"""{{newestButton}}.click()""");
            await Wait("large live inspection", $$"""
                {{running}} && ({{newestSelected}}) && document.querySelector('#annotation-note').readOnly &&
                document.querySelector('#annotation-bookmarked').disabled && document.querySelector('#annotation-save').disabled
                """);
            await Script("document.querySelector('#workspace-target').click()");
            await Wait("live Target site map", $$"""
                document.querySelector('#workspace-target').getAttribute('aria-current') === 'page' &&
                [...document.querySelectorAll('#resource-tree button[data-resource-kind="origin"]')]
                    .some(button => button.dataset.resourceLabel.includes('127.0.0.1:{{originPort}}'))
                """);
            await Script("document.querySelector('#workspace-proxy').click()");
            await Wait("return to live Proxy history", $$"""
                {{running}} && ({{newestSelected}}) && document.querySelector('#workspace-proxy').getAttribute('aria-current') === 'page'
                """);
            await Script("document.querySelector('#capture-stop').click()");
            await Wait("closed project inspection", $$"""
                document.querySelector('#capture-status').dataset.state === 'stopped' && ({{newestSelected}}) &&
                ['#new-project', '#open-project', '#workspace-target', '#annotation-bookmarked'].every(
                    id => !document.querySelector(id).disabled) && !document.querySelector('#annotation-note').readOnly
                """);
            await Script("document.querySelector('#workspace-workbench').click()");
            await Wait("Workbench save after capture", """
                !document.querySelector('#workbench-save').disabled &&
                document.querySelector('#workbench-response-message').value.includes('wire-check-response')
                """);
            await Script("document.querySelector('#workbench-save').click()");
            await Wait("saved Workbench variant response", """
                document.querySelector('#workbench-storage-status').dataset.state === 'saved'
                """);
            stage = "stopped listener released";
            using var listenerProbe = new TcpClient();
            try { await listenerProbe.ConnectAsync(IPAddress.Loopback, port, limit.Token); }
            catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionRefused) { return; }
            throw new InvalidDataException();
        }

        try
        {
            await Wait("workspace", """
                document.readyState === 'complete' &&
                typeof window.webkit?.messageHandlers?.wiresift?.postMessage === 'function' &&
                typeof window.wiresiftBrowserAvailable === 'boolean' &&
                typeof window.wiresiftLocales === 'object' &&
                !!document.querySelector('#status-text')?.textContent
                """);
            if (!string.Equals(form.View.Source, MainForm.PageUri, StringComparison.Ordinal)) return false;
            await Script("""
                void (async () => {
                    const bridge = window.webkit.messageHandlers.wiresift;
                    const invalid = [{}, {listenerIndex: true}, {listenerIndex: -1}, {listenerIndex: 8},
                                     {listenerIndex: 1.5}, {listenerIndex: '0'}, {listenerIndex: 0, url: 'about:blank'}];
                    for (const fields of invalid) {
                        if ((await bridge.postMessage({ action: 'browserOpen', ...fields })).error !== 'invalid_request') {
                            document.documentElement.dataset.browserProbe = 'failed';
                            return;
                        }
                    }
                    const result = await bridge.postMessage({ action: 'browserOpen', listenerIndex: 0 });
                    const expected = window.wiresiftBrowserAvailable ? 'browser_requires_capture' : 'browser_unavailable';
                    document.documentElement.dataset.browserProbe = result.error === expected ? 'passed' : 'failed';
                })()
                """);
            await Wait("Chromium bridge validation", "Boolean(document.documentElement.dataset.browserProbe)");
            if (await Script("document.documentElement.dataset.browserProbe === 'passed'") != "true") return false;
            await Script("document.querySelector('#project-menu-toggle').click()");
            await Wait("project menu", "document.querySelector('#project-menu').open");
            stage = "project action";
            await Script(mode == "create"
                ? "document.querySelector('#new-project').click()"
                : "document.querySelector('#open-project').click()");

            if (mode == "chooser")
            {
                await Wait("chooser cancellation", $$"""
                    !document.querySelector('#open-project').disabled &&
                    !document.querySelector('#project-menu').open &&
                    document.querySelector('#status-indicator').dataset.state === 'idle' &&
                    ({{NoProject}})
                    """);
                return true;
            }

            if (expectedError is not null)
            {
                await Wait("project error", $$"""
                    !document.querySelector('#open-project').disabled &&
                    document.querySelector('#status-text').textContent ===
                    window.wiresiftLocales[document.querySelector('#locale').value][{{JsonSerializer.Serialize(expectedError)}}]
                    && ({{NoProject}})
                    """);
                return true;
            }

            int rows = mode == "create" ? 0 : 2;
            await Wait("project history", $$"""
                document.querySelector('#project-name').textContent === {{JsonSerializer.Serialize(Path.GetFileName(project))}} &&
                document.querySelectorAll('#history-rows tr').length === {{rows}}
                """);
            if (mode == "create") return true;
            if (originPort != 0)
            {
                await Capture();
                return true;
            }

            stage = "history search";
            await Search("inventory");
            await Wait("filtered exchange", """
                document.querySelectorAll('#history-rows tr').length === 1 &&
                !!document.querySelector('#history-rows tr[data-row-id="1"] .row-button')
                """);
            stage = "exchange selection";
            await Script("""document.querySelector('#history-rows tr[data-row-id="1"] .row-button').click()""");
            await Wait("exchange inspection", """
                document.querySelector('#response-message').textContent.includes('"fixture": "inventory"') &&
                !document.querySelector('#annotation-editor').hidden
                """);
            if (mode == "open") return true;

            await Script("document.querySelector('#details-notes-view').click()");
            await Wait("notes view", "!document.querySelector('#details-notes').hidden");
            if (mode == "annotate")
            {
                stage = "annotation input";
                await Script($$"""
                    (() => {
                        const editor = document.querySelector('#annotation-editor');
                        if (!editor.open) editor.querySelector('summary').click();
                        const note = document.querySelector('#annotation-note');
                        note.value = {{JsonSerializer.Serialize(Note)}};
                        note.dispatchEvent(new Event('input', { bubbles: true }));
                        document.querySelector('#annotation-bookmarked').click();
                    })()
                    """);
                await Wait("annotation action", "!document.querySelector('#annotation-save').disabled");
                await Script("document.querySelector('#annotation-save').click()");
                await Wait("annotation saved", """
                    document.querySelector('#annotation-status').textContent ===
                    window.wiresiftLocales[document.querySelector('#locale').value].annotationSaved
                    """);
            }

            await Wait("annotation readback", $$"""
                document.querySelector('#annotation-note').value === {{JsonSerializer.Serialize(Note)}} &&
                document.querySelector('#annotation-bookmarked').checked &&
                document.querySelector('#annotation-save').disabled
                """);
            if (mode == "read-note")
            {
                const string SelectedHistory = """
                    document.querySelector('#search').value === 'other' &&
                    document.querySelectorAll('#history-rows tr').length === 1 &&
                    document.activeElement ===
                        document.querySelector('#history-rows tr[data-row-id="2"][data-selected="true"] .row-button')
                    """;
                await Wait("comparison baseline", "!document.querySelector('#compare-set-baseline').disabled");
                await Script("document.querySelector('#compare-set-baseline').click()");
                stage = "comparison search";
                await Search("other");
                await Wait("comparison selection", """
                    document.querySelectorAll('#history-rows tr').length === 1 &&
                    document.querySelector('#history-rows tr[data-selected="true"]')?.dataset.rowId === '2' &&
                    !document.querySelector('#compare-open').disabled
                    """);
                await Script("document.querySelector('#compare-open').click()");
                await Wait("comparison requests", """
                    !document.querySelector('#comparison-pair').hidden &&
                    document.querySelector('#baseline-message').textContent.includes('/inventory?synthetic=1') &&
                    document.querySelector('#selected-message').textContent.includes('/other')
                    """);
                await Script("""document.querySelector('[data-comparison-side="response"]').click()""");
                await Wait("comparison responses", """
                    document.querySelector('#baseline-message').textContent.includes('{"fixture":"inventory"}') &&
                    document.querySelector('#selected-message').textContent.includes('{"fixture":"other"}')
                    """);
                await Script("document.querySelector('#compare-back').click()");
                await Wait("comparison return", $$"""
                    document.querySelector('#comparison-panel').hidden &&
                    ({{SelectedHistory}})
                    """);

                await Script("document.querySelector('#workspace-settings').click()");
                await Wait("global settings", """
                    document.querySelector('#workspace-settings').getAttribute('aria-current') === 'page' &&
                    document.querySelector('#settings-appearance').getClientRects().length > 0 &&
                    document.activeElement === document.querySelector('#settings-theme') &&
                    document.querySelector('#settings-listeners-nav').hidden === (window.wiresiftCapabilities?.capture !== true) &&
                    document.querySelector('#capture-host').getClientRects().length === 0 &&
                    (window.wiresiftCapabilities?.capture === true || document.querySelector('#proxy-settings-toggle').hidden) &&
                    document.querySelector('#capture-controls').hidden
                    """);
                stage = "appearance theme";
                await Script("""
                    (() => {
                        const theme = document.querySelector('#settings-theme');
                        theme.value = 'light';
                        theme.dispatchEvent(new Event('change', { bubbles: true }));
                    })()
                    """);
                await Wait("appearance applied", """
                    document.body.dataset.theme === 'light' &&
                    document.querySelector('#theme').value === 'light'
                    """);
                await Script("document.querySelector('#settings-back').click()");
                await Wait("settings return", $$"""
                    document.querySelector('#proxy-settings-panel').hidden &&
                    document.querySelector('#workspace-proxy').getAttribute('aria-current') === 'page' &&
                    ({{SelectedHistory}})
                    """);
            }
            return true;
        }
        catch (Exception error)
        {
            if (stage == "large live inspection")
            {
                try
                {
                    string details = await form.View.ExecuteScriptAsync("""
                        (() => {
                            const q = selector => document.querySelector(selector);
                            const request = q('#request-message')?.textContent ?? '';
                            const response = q('#response-message')?.textContent ?? '';
                            return {
                                searchMatches: q('#search')?.value === 'inventory',
                                selectedRow: q('#history-rows tr[data-selected="true"]')?.dataset.rowId ?? null,
                                rowCount: document.querySelectorAll('#history-rows tr').length,
                                hasRequestMarker: request.includes('capture-two'),
                                hasRequestBody: request.includes('large-live-request'),
                                hasResponseBody: response.includes('large-live-response'),
                                requestNoticeVisible: q('#request-notice')?.hidden === false,
                                responseNoticeVisible: q('#response-notice')?.hidden === false,
                                requestPreviewLength: request.length,
                                responsePreviewLength: response.length,
                                captureState: q('#capture-status')?.dataset.state ?? null,
                                browserState: q('#browser-status')?.dataset.state ?? null,
                                statusText: (q('#status-text')?.textContent ?? '').slice(0, 200),
                            };
                        })()
                        """).WaitAsync(TimeSpan.FromSeconds(2));
                    Console.Error.WriteLine($"WireSift HTML large inspection diagnostics: {details}");
                }
                catch (Exception probeError)
                {
                    Console.Error.WriteLine($"WireSift HTML large inspection diagnostics unavailable: {probeError.GetType().Name}.");
                }
            }
            Console.Error.WriteLine($"WireSift HTML self-test timing: total={clock.ElapsedMilliseconds} ms, " +
                                    $"Chromium={chromiumLaunchMs} ms, exception={error.GetType().Name}.");
            Console.Error.WriteLine($"WireSift HTML self-test failed at {stage}.");
            return false;
        }
    }
}
