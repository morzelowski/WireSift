using System.Text;
using System.Text.Json;

namespace WireSiftDesktop;

internal sealed class SelfTest(
    string mode, string? project, string? passphrase, string? expectedError, bool nativeChooser = false)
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
        if (!nativeChooser || project is null || action != mode) return;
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
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(35));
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

        try
        {
            await Wait("workspace", """
                document.readyState === 'complete' &&
                typeof window.webkit?.messageHandlers?.wiresift?.postMessage === 'function' &&
                typeof window.wiresiftLocales === 'object' &&
                !!document.querySelector('#status-text')?.textContent
                """);
            if (!string.Equals(form.View.Source, MainForm.PageUri, StringComparison.Ordinal)) return false;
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
                    document.querySelector('#settings-listeners-nav').hidden &&
                    document.querySelector('#capture-host').getClientRects().length === 0 &&
                    document.querySelector('#proxy-settings-toggle').hidden &&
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
        catch (Exception)
        {
            Console.Error.WriteLine($"WireSift HTML self-test failed at {stage}.");
            return false;
        }
    }
}
