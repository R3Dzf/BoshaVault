using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using BoshaVault.Core;

namespace BoshaVault.Windows;

public sealed class DesktopPreferences
{
    public int Version { get; set; } = 1;
    public int AutoLockMinutes { get; set; } = 2;
    public bool TrayTipShown { get; set; }
    public bool BrowserAutofillEnabled { get; set; } = true;
    // Off only when the user explicitly chooses "Don't notify me again".
    // Manual update checks remain available in Settings.
    public bool UpdateNotificationsEnabled { get; set; } = true;
    // New service notices are silent until the user opts in locally.
    public bool AnnouncementAlertsEnabled { get; set; }
    public List<string> SeenAnnouncementNotifications { get; set; } = [];
    public PasswordOptions Generator { get; set; } = new();
    // Optional user-chosen label for this PC when cloud session visibility is opted in.
    public string DeviceName { get; set; } = "";
    // Public hostnames only (no credentials). Stored locally, outside the encrypted vault.
    public List<DomainAliasGroup> DomainGroups { get; set; } = [];
    private static readonly JsonSerializerOptions Options = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8 };
    public static bool ValidTimeout(int minutes) => minutes is 1 or 2 or 5 or 10;
    public static string NormalizeDeviceName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "";
        string trimmed = value.Trim();
        if (trimmed.Length > 64 || trimmed.Any(char.IsControl))
            throw new ArgumentException("Use a short PC name up to 64 characters without control characters.");
        return trimmed;
    }

    public static DesktopPreferences Load(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > 131072) return new();
            var preferences = JsonSerializer.Deserialize<DesktopPreferences>(stream, Options);
            if (preferences is not { Version: 1 } || !ValidTimeout(preferences.AutoLockMinutes)) return new();
            try { PasswordGenerator.Validate(preferences.Generator); }
            catch (Exception ex) when (ex is VaultException or NullReferenceException) { preferences.Generator = new(); }
            if (preferences.SeenAnnouncementNotifications == null)
                preferences.SeenAnnouncementNotifications = [];
            preferences.SeenAnnouncementNotifications = preferences.SeenAnnouncementNotifications
                .Where(id => Guid.TryParseExact(id, "D", out _)).Distinct(StringComparer.Ordinal)
                .Take(200).ToList();
            try { preferences.DeviceName = NormalizeDeviceName(preferences.DeviceName); }
            catch (ArgumentException) { preferences.DeviceName = ""; }
            try { OriginPolicy.ValidateGroups(preferences.DomainGroups); }
            catch (VaultException) { preferences.DomainGroups = []; }
            return preferences;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { return new(); }
    }

    public void Save(string path)
    {
        if (Version != 1 || !ValidTimeout(AutoLockMinutes)) throw new ArgumentException("Invalid desktop preferences.");
        PasswordGenerator.Validate(Generator);
        DeviceName = NormalizeDeviceName(DeviceName);
        OriginPolicy.ValidateGroups(DomainGroups);
        if (SeenAnnouncementNotifications == null || SeenAnnouncementNotifications.Count > 200 ||
            SeenAnnouncementNotifications.Any(id => !Guid.TryParseExact(id, "D", out _)))
            throw new ArgumentException("Invalid local announcement history.");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { JsonSerializer.Serialize(stream, this, Options); stream.Flush(true); }
            File.Move(temp, path, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}
