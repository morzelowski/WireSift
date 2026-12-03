using System.Text;
using System.Text.Json.Nodes;

namespace WireSiftDesktop;

internal sealed class DesktopPreferences(string? directory)
{
    private const int ValueLimit = 256;
    private static readonly string[] Keys =
    [
        "theme", "locale", "editor-text-size", "table-density", "history-hidden-columns",
        "split-work-area", "split-workspace-body", "split-message-pair", "split-message-area",
        "split-project-search-layout", "split-project-search-pair", "split-comparison-pair",
        "split-resource-analysis-layout", "split-resource-analysis-pair",
        "split-decoder-pair", "split-workbench-pair", "split-workbench-layout", "split-organizer-workspace", "split-organizer-main",
        "split-organizer-pair", "split-activity-split", "split-review-split",
    ];

    internal static string? UserDirectory()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return local.Length == 0 ? null : Path.Combine(local, "WireSift", "html-preferences");
    }

    internal static bool ValidKey(string? key) => Keys.Contains(key, StringComparer.Ordinal);

    internal static bool ValidValue(string? value) =>
        value is { Length: <= ValueLimit } && value.All(character => character is >= ' ' and <= '~');

    internal string Snapshot()
    {
        var preferences = new JsonObject();
        if (directory is null) return preferences.ToJsonString();
        foreach (var key in Keys)
        {
            try
            {
                using var input = new FileStream(Path.Combine(directory, key), FileMode.Open, FileAccess.Read,
                    FileShare.Read | FileShare.Delete);
                if (input.Length > ValueLimit) continue;
                var bytes = new byte[checked((int)input.Length)];
                input.ReadExactly(bytes);
                if (bytes.All(value => value is >= 0x20 and <= 0x7e)) preferences[key] = Encoding.ASCII.GetString(bytes);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
        return preferences.ToJsonString();
    }

    internal bool Save(string key, string value)
    {
        if (directory is null || !ValidKey(key) || !ValidValue(value)) return false;
        var target = Path.Combine(directory, key);
        var temporary = Path.Combine(directory, $".preference-{Guid.NewGuid():N}.tmp");
        bool created = false;
        try
        {
            Directory.CreateDirectory(directory);
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                output.Write(Encoding.ASCII.GetBytes(value));
                output.Flush(flushToDisk: true);
            }
            File.Move(temporary, target, overwrite: true);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            if (created)
            {
                try { File.Delete(temporary); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            }
        }
    }
}
