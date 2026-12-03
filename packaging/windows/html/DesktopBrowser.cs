using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace WireSiftDesktop;

// MainForm owns this session on the UI thread, including asynchronous exit handling.
internal sealed class DesktopBrowser(Func<string?, DirectoryInfo> createProfile) : IDisposable
{
    private sealed record Session(string Proxy, SafeFileHandle Job, Process Process, Task Exited,
        DirectoryInfo Profile, string? CaFingerprint, bool CaSetupRequired);

    private static readonly string InstallDirectory = Path.Combine(AppContext.BaseDirectory, "Chromium");
    private static readonly string Executable = Path.Combine(InstallDirectory, "chrome.exe");
    private static readonly string BrowserCore = Path.Combine(InstallDirectory, "chrome.dll");
    private static readonly string Payload = Path.Combine(AppContext.BaseDirectory, "licenses", "Chromium", "Payload.json");
    private static readonly HashSet<string> ManagedOverrides = new(StringComparer.OrdinalIgnoreCase)
    {
        "UserDataDir", "RoamingProfileLocation", "ProxySettings", "ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxyBypassList",
    };
    private Session? session;
    private Task cleanup = Task.CompletedTask;

    internal static bool IsAvailable()
    {
        try
        {
            return Directory.Exists(InstallDirectory) && File.Exists(Payload) && File.Exists(Executable) && File.Exists(BrowserCore) &&
                !File.GetAttributes(InstallDirectory).HasFlag(FileAttributes.ReparsePoint) &&
                !File.GetAttributes(Executable).HasFlag(FileAttributes.ReparsePoint) &&
                !File.GetAttributes(BrowserCore).HasFlag(FileAttributes.ReparsePoint);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
    }

    internal bool RequiresClose => session is not null || !cleanup.IsCompleted;
    internal bool RequiresCaSetup => session is { Exited.IsCompleted: false, CaSetupRequired: true } active &&
        !CaAcknowledged(active.CaFingerprint, active.Profile);

    internal string PrepareCaExport(string fingerprint)
    {
        var path = Path.Combine(createProfile(fingerprint).FullName, "WireSift-CA.pem");
        if (File.Exists(path)) File.Delete(path);
        return path;
    }

    internal string CaImportPath(string fingerprint)
    {
        var path = Path.Combine(createProfile(fingerprint).FullName, "WireSift-CA.pem");
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("Public CA export is unavailable.");
        if (info.Length is < 1 or > 16_384 ||
            info.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException();
        const string begin = "-----BEGIN CERTIFICATE-----";
        const string end = "-----END CERTIFICATE-----";
        var pem = File.ReadAllText(path, Encoding.ASCII);
        var stop = pem.IndexOf(end, begin.Length, StringComparison.Ordinal);
        if (!pem.StartsWith(begin, StringComparison.Ordinal) || stop <= begin.Length ||
            !string.IsNullOrWhiteSpace(pem[(stop + end.Length)..])) throw new InvalidDataException();
        try
        {
            var encoded = new string(pem[begin.Length..stop].Where(character => !char.IsWhiteSpace(character)).ToArray());
            var der = Convert.FromBase64String(encoded);
            if (!Convert.ToHexString(SHA256.HashData(der)).Equals(fingerprint, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException();
        }
        catch (FormatException) { throw new InvalidDataException(); }
        return path;
    }

    internal async Task<string?> OpenAsync(IPEndPoint endpoint, string? caFingerprint, CancellationToken cancellation)
    {
        string proxy = endpoint.ToString();
        if (session is { Exited.IsCompleted: false } current)
        {
            if (current.Proxy != proxy || current.CaFingerprint != caFingerprint) return "browser_listener_in_use";
            current.Process.Refresh();
            nint window = current.Process.MainWindowHandle;
            if (window != 0)
            {
                if (IsIconic(window)) ShowWindow(window, 9); // SW_RESTORE
                SetForegroundWindow(window);
            }
            return null;
        }

        await CloseAsync();
        cancellation.ThrowIfCancellationRequested();
        if (!IsAvailable()) return "browser_unavailable";
        if (HasManagedOverrides()) return "browser_launch_failed";
        var profile = createProfile(caFingerprint);
        bool caTrusted = caFingerprint is not null && await TrustCaAsync(profile, caFingerprint, cancellation);
        cancellation.ThrowIfCancellationRequested();
        var active = Start(profile, proxy, caFingerprint, caTrusted);
        session = active;
        _ = ObserveExitAsync(active);
        try
        {
            await Task.Delay(150, cancellation);
            return ReferenceEquals(session, active) && !active.Exited.IsCompleted ? null : "browser_launch_failed";
        }
        catch (OperationCanceledException)
        {
            await CloseAsync();
            throw;
        }
    }

    private static bool HasManagedOverrides()
    {
        // Chromium can give enterprise profile and proxy policies priority over command-line options.
        const string policyPath = @"SOFTWARE\Policies\Chromium";
        try
        {
            foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
            foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var policies = root.OpenSubKey(policyPath);
                if (policies is null) continue;
                if (policies.GetValueNames().Any(ManagedOverrides.Contains) ||
                    policies.GetSubKeyNames().Any(ManagedOverrides.Contains) ||
                    policies.GetValue("IncognitoModeAvailability") is not null ||
                    Equals(policies.GetValue("RoamingProfileSupportEnabled"), 1)) return true;
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException) { return true; }
        return false;
    }

    private static async Task<bool> TrustCaAsync(DirectoryInfo profile, string fingerprint, CancellationToken cancellation)
    {
        try
        {
            using var manifest = JsonDocument.Parse(File.ReadAllText(Payload));
            const string version = "158.0.8127.88-1.1";
            if (manifest.RootElement.GetProperty("version").GetString() != version) return false;
            var start = ProjectBridge.StartHelper("--desktop-browser-ca-trust");
            start.ArgumentList.Add(profile.FullName);
            start.ArgumentList.Add(Path.Combine(profile.FullName, "WireSift-CA.pem"));
            start.ArgumentList.Add(fingerprint);
            start.ArgumentList.Add(version);
            using var child = new Process { StartInfo = start };
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            bool started = false;
            try
            {
                if (!child.Start()) return false;
                started = true;
                child.StandardInput.Close();
                var output = child.StandardOutput.ReadToEndAsync(timeout.Token);
                await child.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
                await child.WaitForExitAsync(timeout.Token);
                return child.ExitCode == 0 && await output == fingerprint;
            }
            catch (Exception error) when (error is IOException or OperationCanceledException or Win32Exception)
            {
                if (started)
                {
                    try { if (!child.HasExited) child.Kill(entireProcessTree: true); }
                    catch (Exception cleanupError) when (cleanupError is InvalidOperationException or Win32Exception) { }
                }
                return false;
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or
                                      InvalidOperationException or KeyNotFoundException)
        { return false; }
    }

    internal Task CloseAsync()
    {
        if (session is { } active)
        {
            session = null;
            cleanup = CleanAsync(active);
        }
        return cleanup;
    }

    private async Task ObserveExitAsync(Session active)
    {
        try { await active.Exited; }
        catch (Exception error) when (error is InvalidOperationException or Win32Exception) { }
        if (ReferenceEquals(session, active)) await CloseAsync();
    }

    private static async Task CleanAsync(Session active)
    {
        active.Job.Dispose(); // The job kills the entire browser process group.
        try { await active.Exited.WaitAsync(TimeSpan.FromSeconds(2)); }
        catch (Exception error) when (error is InvalidOperationException or Win32Exception or TimeoutException) { }
        finally { active.Process.Dispose(); }
    }

    internal bool AcknowledgeCa(string fingerprint)
    {
        if (session is not { Exited.IsCompleted: false, CaSetupRequired: true } active ||
            active.CaFingerprint != fingerprint) return false;
        // This records a user's import confirmation; Chromium still verifies every TLS certificate.
        var marker = Path.Combine(active.Profile.FullName, "wiresift-ca-confirmed.sha256");
        var temporary = marker + $".{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(temporary, fingerprint, Encoding.ASCII);
            File.Move(temporary, marker, overwrite: true);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            try { File.Delete(temporary); }
            catch (Exception cleanupError) when (cleanupError is IOException or UnauthorizedAccessException) { }
            return false;
        }
    }

    private static bool CaAcknowledged(string? fingerprint, DirectoryInfo profile)
    {
        if (fingerprint is null) return false;
        try
        {
            var marker = Path.Combine(profile.FullName, "wiresift-ca-confirmed.sha256");
            var info = new FileInfo(marker);
            if (!info.Exists || info.Length != 64 || info.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
            return File.ReadAllText(marker, Encoding.ASCII) == fingerprint;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
    }

    public void Dispose()
    {
        if (session is not { } active) return;
        session = null;
        active.Job.Dispose();
        active.Process.Dispose();
    }

    private static Session Start(DirectoryInfo profile, string proxy, string? caFingerprint, bool caTrusted)
    {
        // A prior acknowledgment is only a user assertion; recheck real profile trust on every launch.
        bool caSetupRequired = caFingerprint is not null && !caTrusted;
        SafeFileHandle job = CreateJobObject(0, null);
        Process? process = null;
        try
        {
            if (job.IsInvalid) throw new Win32Exception();
            var limits = new ExtendedLimitInformation
            {
                Basic = new BasicLimitInformation { Flags = KillOnJobClose },
            };
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, in limits,
                (uint)Marshal.SizeOf<ExtendedLimitInformation>())) throw new Win32Exception();

            // These fixed arguments contain an app-owned profile path and a validated numeric endpoint.
            var command = new StringBuilder($"\"{Executable}\" \"--user-data-dir={profile.FullName}\" " +
                $"--proxy-server=http://{proxy} --proxy-bypass-list=<-loopback> --disable-background-networking " +
                "--incognito --no-first-run --no-default-browser-check --new-window " +
                (caSetupRequired ? "chrome://certificate-manager/localcerts/usercerts" : "about:blank"));
            var startup = new StartupInformation { Size = (uint)Marshal.SizeOf<StartupInformation>() };
            if (!CreateProcess(Executable, command, 0, 0, false, CreateSuspended, 0, InstallDirectory,
                in startup, out var created)) throw new Win32Exception();
            using var running = new SafeProcessHandle(created.Process, ownsHandle: true);
            using var thread = new SafeWaitHandle(created.Thread, ownsHandle: true);
            if (!AssignProcessToJobObject(job, running))
            {
                var error = new Win32Exception();
                TerminateProcess(running, 1);
                throw error;
            }
            process = Process.GetProcessById(checked((int)created.ProcessId));
            var exited = process.WaitForExitAsync();
            if (ResumeThread(thread) == uint.MaxValue) throw new Win32Exception();
            return new Session(proxy, job, process, exited, profile, caFingerprint, caSetupRequired);
        }
        catch
        {
            job.Dispose();
            process?.Dispose();
            throw;
        }
    }

    private const uint CreateSuspended = 4;
    private const uint KillOnJobClose = 0x2000;
    private const int JobObjectExtendedLimitInformation = 9;

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimitInformation
    {
        public long ProcessUserTime, JobUserTime;
        public uint Flags;
        public nuint MinimumWorkingSet, MaximumWorkingSet;
        public uint ActiveProcesses;
        public nuint Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimitInformation
    {
        public BasicLimitInformation Basic;
        public IoCounters Io;
        public nuint ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInformation
    {
        public uint Size;
        public nint Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public ushort ShowWindow, ReservedSize;
        public nint ReservedBuffer, StandardInput, StandardOutput, StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateJobObjectW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateJobObject(nint attributes, string? name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int informationClass,
        in ExtendedLimitInformation limits, uint length);

    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcess(string application, StringBuilder command, nint processAttributes,
        nint threadAttributes, bool inheritHandles, uint flags, nint environment, string directory,
        in StartupInformation startup, out ProcessInformation process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeProcessHandle process, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(SafeWaitHandle thread);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(nint window);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(nint window, int command);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint window);
}
