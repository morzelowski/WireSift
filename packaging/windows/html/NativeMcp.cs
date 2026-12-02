using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;

namespace WireSiftDesktop;

internal static class NativeMcp
{
    private const int FrameLimit = 16_384;
    private const int FileIdInfo = 18;

    internal static int Run()
    {
        try
        {
            using var parent = InstalledConsoleParent();
            if (parent is null || !Console.IsInputRedirected || !Console.IsOutputRedirected) return 1;
            parent.Exited += (_, _) => Environment.Exit(0);
            parent.EnableRaisingEvents = true;
            if (parent.HasExited) return 1;

            using var input = Console.OpenStandardInput();
            using var output = Console.OpenStandardOutput();
            var context = ReadFrame(input);
            if (context?["client"] is not JsonValue clientValue ||
                !clientValue.TryGetValue<string>(out var client) ||
                context["labels"] is not JsonObject labels)
                return 1;
            string Copy(string key) => labels[key]?.GetValue<string>() ?? throw new InvalidDataException();
            return Share(input, output, client, Copy);
        }
        catch (Exception error) when (error is IOException or ArgumentException or
                                      InvalidOperationException or JsonException or Win32Exception)
        {
            return 1;
        }
    }

    private static int Share(Stream input, Stream output, string client, Func<string, string> copy)
    {
        using var consent = Window(copy("mcp_approval_title"), out var layout);
        AddText(layout, copy("mcp_approval_scope"));
        AddText(layout, copy("mcp_client_reported"));
        AddText(layout, client);
        AddText(layout, copy("project"));
        var selectedLabel = AddText(layout, "—");
        var errorLabel = AddText(layout, "");
        var actions = Buttons(layout);
        var choose = new Button { Text = copy("mcp_choose_project"), AutoSize = true };
        var allow = new Button { Text = copy("mcp_allow"), AutoSize = true, Enabled = false };
        var deny = new Button { Text = copy("mcp_deny"), AutoSize = true, DialogResult = DialogResult.Cancel };
        actions.Controls.AddRange([deny, allow, choose]);
        consent.CancelButton = deny;
        consent.ActiveControl = choose;

        ProjectPin? pinned = null;
        string? passphrase = null;
        choose.Click += (_, _) =>
        {
            using var picker = ProjectDialogs.OpenPicker(copy("project_open"));
            if (picker.ShowDialog(consent) != DialogResult.OK) return;
            pinned?.Dispose();
            pinned = null;
            try
            {
                pinned = ProjectPin.Open(picker.FileName);
                selectedLabel.Text = VisibleName(Path.GetFileName(pinned.Path));
                errorLabel.Text = "";
                allow.Enabled = true;
            }
            catch (Exception error) when (error is IOException or ArgumentException or
                                          UnauthorizedAccessException or Win32Exception)
            {
                selectedLabel.Text = "—";
                errorLabel.Text = copy("project_invalid");
                allow.Enabled = false;
            }
        };
        allow.Click += (_, _) =>
        {
            if (pinned is null) return;
            if (pinned.Path.EndsWith(".wiresiftx", StringComparison.OrdinalIgnoreCase))
            {
                passphrase = ProjectDialogs.PromptPassphrase(consent, copy("encrypted_unlock"),
                    copy("encrypted_password"), copy("encrypted_unlock_action"), copy("mcp_deny"));
                if (passphrase is null) return;
                if (!ProjectBridge.ValidPassphrase(passphrase))
                {
                    passphrase = null;
                    errorLabel.Text = copy("encrypted_unlock_failed");
                    return;
                }
            }
            consent.DialogResult = DialogResult.OK;
        };

        string projectName;
        try
        {
            if (consent.ShowDialog() != DialogResult.OK || pinned is null) return 0;
            WriteFrame(output, new { path = pinned.Path, identity = pinned.Identity, password = passphrase });
            passphrase = null;
            var reply = ReadFrame(input);
            if (reply?["approved"]?.GetValue<bool>() != true)
            {
                if (reply?["error"] is JsonValue error && error.TryGetValue<string>(out var key) &&
                    key is "encrypted_unavailable" or "encrypted_unlock_failed" or "project_invalid" or "project_error")
                    MessageBox.Show(copy(key), copy("mcp_approval_title"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
            projectName = VisibleName(Path.GetFileName(pinned.Path));
        }
        finally
        {
            pinned?.Dispose();
        }

        using var sharing = Window(copy("mcp_sharing_title"), out var status);
        sharing.TopMost = true;
        AddText(status, copy("mcp_sharing_status"));
        AddText(status, copy("mcp_client_reported"));
        AddText(status, client);
        AddText(status, copy("mcp_shared_project").Replace("{name}", projectName, StringComparison.Ordinal));
        var stop = new Button { Text = copy("mcp_stop_sharing"), AutoSize = true, DialogResult = DialogResult.Cancel };
        Buttons(status).Controls.Add(stop);
        sharing.CancelButton = stop;
        sharing.Shown += (_, _) =>
        {
            try { WriteFrame(output, new { sharing = true }); }
            catch (IOException) { sharing.Close(); }
        };
        sharing.ShowDialog();
        return 0;
    }

    private static Form Window(string title, out TableLayoutPanel layout)
    {
        var dialog = new Form
        {
            Text = title,
            StartPosition = FormStartPosition.CenterScreen,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            AutoScaleMode = AutoScaleMode.Font,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12),
        };
        layout = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 1 };
        dialog.Controls.Add(layout);
        return dialog;
    }

    private static Label AddText(TableLayoutPanel layout, string text)
    {
        var label = new Label { Text = text, AutoSize = true, MaximumSize = new Size(460, 0), UseMnemonic = false };
        layout.Controls.Add(label);
        return label;
    }

    private static FlowLayoutPanel Buttons(TableLayoutPanel layout)
    {
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, FlowDirection = FlowDirection.RightToLeft };
        layout.Controls.Add(actions);
        return actions;
    }

    private static string VisibleName(string name)
    {
        var result = new StringBuilder();
        foreach (var rune in name.EnumerateRunes())
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format or
                UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
                result.Append($"\\u{{{rune.Value:x}}}");
            else
                result.Append(rune.ToString());
        return result.ToString();
    }

    private static JsonObject? ReadFrame(Stream input)
    {
        using var frame = new MemoryStream();
        while (frame.Length < FrameLimit)
        {
            var value = input.ReadByte();
            if (value < 0) return null;
            if (value == '\n') return JsonNode.Parse(frame.ToArray()) as JsonObject;
            frame.WriteByte((byte)value);
        }
        return null;
    }

    private static void WriteFrame<T>(Stream output, T value)
    {
        var frame = JsonSerializer.SerializeToUtf8Bytes(value);
        if (frame.Length >= FrameLimit) throw new InvalidDataException();
        output.Write(frame);
        output.WriteByte((byte)'\n');
        output.Flush();
    }

    private static Process? InstalledConsoleParent()
    {
        using var snapshot = CreateToolhelp32Snapshot(2, 0);
        if (snapshot.IsInvalid) return null;
        var entry = new ProcessEntry { Size = (uint)Marshal.SizeOf<ProcessEntry>(), Name = "" };
        if (!Process32FirstW(snapshot, ref entry)) return null;
        do
        {
            if (entry.ProcessId != Environment.ProcessId) continue;
            var parent = Process.GetProcessById(checked((int)entry.ParentProcessId));
            using var current = Process.GetCurrentProcess();
            try
            {
                var expected = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "Runtime", "WireSiftProject.exe"));
                if (parent.StartTime <= current.StartTime &&
                    StringComparer.OrdinalIgnoreCase.Equals(parent.MainModule?.FileName, expected))
                    return parent;
            }
            catch
            {
                parent.Dispose();
                throw;
            }
            parent.Dispose();
            return null;
        } while (Process32NextW(snapshot, ref entry));
        return null;
    }

    private sealed class ProjectPin(FileStream stream, string path, string[] identity) : IDisposable
    {
        internal string Path { get; } = path;
        internal string[] Identity { get; } = identity;

        internal static ProjectPin Open(string path)
        {
            if (!System.IO.Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
                throw new IOException("A local project file is required.");
            // Exclude delete sharing while the user confirms the file. The
            // console helper also checks the same volume and 128-bit file ID.
            var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            try
            {
                var handle = stream.SafeFileHandle;
                var resolved = new StringBuilder(32_768);
                var length = GetFinalPathNameByHandleW(handle, resolved, (uint)resolved.Capacity, 0);
                if (length == 0 || length >= resolved.Capacity)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                var finalPath = resolved.ToString();
                if (!finalPath.StartsWith(@"\\?\", StringComparison.Ordinal) || finalPath.Length < 7 ||
                    !char.IsAsciiLetter(finalPath[4]) || finalPath[5] != ':' || finalPath[6] != '\\')
                    throw new IOException("A local project file is required.");
                finalPath = finalPath[4..];
                var extension = System.IO.Path.GetExtension(finalPath);
                if (!extension.Equals(".wiresift", StringComparison.OrdinalIgnoreCase) &&
                    !extension.Equals(".wiresiftx", StringComparison.OrdinalIgnoreCase))
                    throw new IOException("A WireSift project is required.");
                if (!GetFileInformationByHandleEx(handle, FileIdInfo, out var file, (uint)Marshal.SizeOf<FileIdentity>()) ||
                    (file.Low == 0 && file.High == 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return new ProjectPin(stream, finalPath, [
                    file.Volume.ToString(CultureInfo.InvariantCulture),
                    file.Low.ToString("x16", CultureInfo.InvariantCulture) + file.High.ToString("x16", CultureInfo.InvariantCulture),
                ]);
            }
            catch
            {
                stream.Dispose();
                throw;
            }
        }

        public void Dispose() => stream.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdentity { public ulong Volume, Low, High; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry
    {
        public uint Size, Usage, ProcessId;
        public nuint DefaultHeap;
        public uint ModuleId, Threads, ParentProcessId;
        public int Priority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
    }

    [DllImport("kernel32", SetLastError = true)]
    private static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags, uint process);

    [DllImport("kernel32", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(SafeFileHandle snapshot, ref ProcessEntry entry);

    [DllImport("kernel32", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(SafeFileHandle snapshot, ref ProcessEntry entry);

    [DllImport("kernel32", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);

    [DllImport("kernel32", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass, out FileIdentity info, uint size);
}
