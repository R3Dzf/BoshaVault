using System.Security.Cryptography;
using System.Text.Json;

namespace BoshaVault.Core;

public sealed class VaultSession : IDisposable
{
    private byte[]? key;
    private byte[] fileHash;
    private VaultEnvelope envelope;
    public VaultData Data { get; private set; }
    public string DeviceId { get; }
    public string Path { get; }
    public bool IsOpen => key != null;

    private VaultSession(string path, string deviceId, VaultEnvelope env, VaultData data, byte[] secret, byte[] hash)
    { Path = path; DeviceId = deviceId; envelope = env; Data = data; key = secret; fileHash = hash; }

    public static async Task<VaultSession> Create(string path, string password, string deviceId)
    {
        VaultCodec.ValidateNewPassword(password);
        if (!VaultCodec.IsId(deviceId)) throw new VaultException("Invalid device ID.");
        if (File.Exists(path)) throw new VaultException("A vault already exists.");
        var env = new VaultEnvelope { VaultId = Guid.NewGuid().ToString(), Kdf = new() { Salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)) } };
        var secret = RandomNumberGenerator.GetBytes(32);
        byte[] kek = await VaultCodec.DeriveKey(password, env.Kdf);
        try { env.Wrap = VaultCodec.Encrypt(kek, secret, VaultCodec.WrapAad(env)); }
        finally { CryptographicOperations.ZeroMemory(kek); }
        var data = new VaultData { VaultId = env.VaultId, Folders = [.. FolderCatalog.Defaults] };
        var bytes = VaultCodec.Seal(env, data, secret);
        try { AtomicWrite(path, bytes, null, false); }
        catch { CryptographicOperations.ZeroMemory(secret); throw; }
        return new(path, deviceId, env, data, secret, SHA256.HashData(bytes));
    }

    public static async Task<VaultSession> Open(string path, string password, string deviceId)
    {
        byte[] bytes = ReadBounded(path);
        var env = VaultCodec.Parse(bytes);
        byte[] kek = await VaultCodec.DeriveKey(password, env.Kdf);
        byte[]? secret = null;
        try
        {
            secret = VaultCodec.Decrypt(kek, env.Wrap, VaultCodec.WrapAad(env));
            var data = VaultCodec.OpenBody(env, secret);
            return new(path, deviceId, env, data, secret, SHA256.HashData(bytes));
        }
        catch { if (secret != null) CryptographicOperations.ZeroMemory(secret); throw; }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    public void Upsert(VaultEntry entry)
    {
        EnsureOpen();
        var candidate = CloneData();
        var old = candidate.Entries.FirstOrDefault(e => e.Id == entry.Id);
        var copy = entry.Clone();
        if (copy.Purged || old?.Purged == true) throw new VaultException("A permanently deleted login cannot be restored.");
        copy.Folder = FolderCatalog.Empty(copy.Folder) ? "Personal" : FolderCatalog.Normalize(copy.Folder);
        FolderCatalog.Add(candidate, copy.Folder);
        copy.Folder = candidate.Folders.First(f => string.Equals(f, copy.Folder, StringComparison.OrdinalIgnoreCase));
        if (old != null && (old.Password != copy.Password || old.Username != copy.Username)) copy.ReviewAcknowledgement = "";
        copy.Clock = old == null ? [] : new(old.Clock);
        MergeEngine.Tick(copy.Clock, DeviceId);
        copy.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O");
        if (old != null) candidate.Entries.Remove(old);
        candidate.Entries.Add(copy); candidate.Revision++;
        Commit(candidate);
    }

    public void AddFolder(string name)
    {
        EnsureOpen(); var candidate = CloneData();
        FolderCatalog.Add(candidate, name); candidate.Revision++; Commit(candidate);
    }
    public void AcknowledgeReview(string entryId)
    {
        EnsureOpen();
        var entry = Data.Entries.FirstOrDefault(e => e.Id == entryId && !e.Deleted) ?? throw new VaultException("Login not found.");
        var finding = PasswordHealth.Audit(Data.Entries, true).Findings.FirstOrDefault(f => f.EntryId == entryId)
            ?? throw new VaultException("This login has no current review warnings.");
        var copy = entry.Clone(); copy.ReviewAcknowledgement = finding.Fingerprint; Upsert(copy);
    }
    public void DeletePermanently(string entryId)
    {
        EnsureOpen(); var candidate = CloneData();
        var entry = candidate.Entries.FirstOrDefault(e => e.Id == entryId && e.Deleted && !e.Purged)
            ?? throw new VaultException("Only a login in Trash can be permanently deleted.");
        entry.Title = "Deleted login"; entry.Username = entry.Password = entry.Url = entry.Notes = entry.Folder = entry.ReviewAcknowledgement = "";
        entry.Favorite = false; entry.Purged = true;
        MergeEngine.Tick(entry.Clock, DeviceId); entry.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O"); candidate.Revision++;
        Commit(candidate, false);
        if (File.Exists(Path + ".previous")) File.Delete(Path + ".previous");
    }

    /// <summary>Imports validated entries using one atomic encrypted update, never a partial CSV import.</summary>
    public int ImportEntries(IReadOnlyCollection<VaultEntry> incoming)
    {
        EnsureOpen();
        if (incoming.Count == 0) return 0;
        if (incoming.Count > CredentialCsvImport.MaxRows ||
            (long)Data.Entries.Count + incoming.Count > VaultCodec.MaxEntries)
            throw new VaultException("Import exceeds the vault entry limit.");
        var candidate = CloneData();
        var existingIds = candidate.Entries.Select(e => e.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var entry in incoming)
        {
            if (!VaultCodec.IsId(entry.Id) || !existingIds.Add(entry.Id) ||
                entry.Deleted || entry.Username.Length > 2000 || entry.Password.Length is 0 or > 4096)
                throw new VaultException("Invalid import item; no entries were saved.");
            var copy = entry.Clone();
            if (copy.Purged) throw new VaultException("Cannot import a permanent deletion marker as a login.");
            copy.Folder = FolderCatalog.Empty(copy.Folder) ? "Personal" : FolderCatalog.Normalize(copy.Folder);
            FolderCatalog.Add(candidate, copy.Folder);
            copy.Clock = [];
            MergeEngine.Tick(copy.Clock, DeviceId);
            copy.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O");
            candidate.Entries.Add(copy);
        }
        candidate.Revision++;
        Commit(candidate);
        return incoming.Count;
    }

    public int MergeEncrypted(byte[] bytes)
    {
        EnsureOpen();
        var remoteEnv = VaultCodec.Parse(bytes);
        if (remoteEnv.VaultId != envelope.VaultId) throw new VaultException("This file belongs to a different vault.");
        if (remoteEnv.KeyEpoch != envelope.KeyEpoch) throw new VaultException("This backup uses a rotated vault key. Merge it using its master passphrase.");
        var remote = VaultCodec.OpenBody(remoteEnv, key!);
        var candidate = CloneData();
        int conflicts = MergeEngine.Merge(candidate, remote, DeviceId);
        Commit(candidate);
        ClearData(remote);
        return conflicts;
    }

    public bool NeedsPassphrase(byte[] bytes) { EnsureOpen(); return VaultCodec.Parse(bytes).KeyEpoch != envelope.KeyEpoch; }

    /// <summary>Authenticate every cloud input before one atomic local commit.</summary>
    public int MergeCloudSnapshots(IReadOnlyCollection<byte[]> snapshots)
    {
        EnsureOpen();
        if (snapshots.Count > 64) throw new VaultException("Too many cloud devices.");
        if (snapshots.Count == 0) return 0;
        var candidate = CloneData();
        int conflicts = 0;
        try
        {
            foreach (byte[] bytes in snapshots)
            {
                var remoteEnv = VaultCodec.Parse(bytes);
                if (remoteEnv.VaultId != envelope.VaultId) throw new VaultException("Cloud backup belongs to a different vault.");
                if (remoteEnv.KeyEpoch != envelope.KeyEpoch)
                    throw new VaultException("A device changed the master passphrase. Merge all devices over Wi-Fi or encrypted backups first. Then disconnect cloud on both devices, start a new cloud vault on one, and rejoin with its new code. No cloud changes were applied.");
                var remote = VaultCodec.OpenBody(remoteEnv, key!);
                try { conflicts += MergeEngine.Merge(candidate, remote, DeviceId); }
                finally { ClearData(remote); }
            }
            // A metadata poll must not create a new encrypted revision and wake
            // the other device when every authenticated entry is already known.
            long revision = candidate.Revision; candidate.Revision = Data.Revision;
            byte[] before = JsonSerializer.SerializeToUtf8Bytes(Data, JsonOptions.Strict);
            byte[] after = JsonSerializer.SerializeToUtf8Bytes(candidate, JsonOptions.Strict);
            bool changed;
            try { changed = !before.AsSpan().SequenceEqual(after); }
            finally { CryptographicOperations.ZeroMemory(before); CryptographicOperations.ZeroMemory(after); }
            candidate.Revision = revision;
            if (changed) Commit(candidate); else ClearData(candidate);
            return conflicts;
        }
        catch { ClearData(candidate); throw; }
    }
    public async Task<int> MergeUsingPassword(byte[] bytes, string incomingPassword)
    {
        EnsureOpen();
        var remoteEnv = VaultCodec.Parse(bytes);
        if (remoteEnv.VaultId != envelope.VaultId) throw new VaultException("This file belongs to a different vault.");
        byte[] kek = await VaultCodec.DeriveKey(incomingPassword, remoteEnv.Kdf).ConfigureAwait(false);
        byte[]? remoteKey = null;
        try
        {
            remoteKey = VaultCodec.Decrypt(kek, remoteEnv.Wrap, VaultCodec.WrapAad(remoteEnv));
            var remote = VaultCodec.OpenBody(remoteEnv, remoteKey); EnsureOpen();
            if (remoteEnv.KeyEpoch == envelope.KeyEpoch && !CryptographicOperations.FixedTimeEquals(remoteKey, key!))
                throw new VaultException("Both devices rotated their key independently. Export both backups and recover them separately.");
            var candidate = CloneData(); int conflicts = MergeEngine.Merge(candidate, remote, DeviceId);
            if (remoteEnv.KeyEpoch > envelope.KeyEpoch)
            {
                byte[] merged = VaultCodec.Seal(remoteEnv, candidate, remoteKey);
                AtomicWrite(Path, merged, fileHash, false);
                if (File.Exists(Path + ".previous")) File.Delete(Path + ".previous");
                CryptographicOperations.ZeroMemory(key!); key = remoteKey; remoteKey = null;
                ClearData(Data); Data = candidate; envelope = remoteEnv; fileHash = SHA256.HashData(merged);
            }
            else Commit(candidate);
            ClearData(remote); return conflicts;
        }
        finally { CryptographicOperations.ZeroMemory(kek); if (remoteKey != null) CryptographicOperations.ZeroMemory(remoteKey); }
    }

    public async Task VerifyPasswordAsync(string password)
    {
        EnsureOpen();
        if (string.IsNullOrEmpty(password)) throw new VaultException("Enter your vault master passphrase.");
        byte[] kek = await VaultCodec.DeriveKey(password, envelope.Kdf).ConfigureAwait(false);
        byte[]? checkedKey = null;
        try
        {
            EnsureOpen();
            checkedKey = VaultCodec.Decrypt(kek, envelope.Wrap, VaultCodec.WrapAad(envelope));
            if (!CryptographicOperations.FixedTimeEquals(key!, checkedKey))
                throw new VaultException("Incorrect vault master passphrase.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            if (checkedKey != null) CryptographicOperations.ZeroMemory(checkedKey);
        }
    }

    public async Task ChangePassword(string current, string next)
    {
        EnsureOpen(); VaultCodec.ValidateNewPassword(next);
        // The caller must reauthenticate with the CURRENT passphrase.
        byte[] currentKek = await VaultCodec.DeriveKey(current, envelope.Kdf);
        byte[]? checkedKey = null;
        try { checkedKey = VaultCodec.Decrypt(currentKek, envelope.Wrap, VaultCodec.WrapAad(envelope)); if (!CryptographicOperations.FixedTimeEquals(key!, checkedKey)) throw new VaultException("Incorrect current passphrase."); }
        finally { CryptographicOperations.ZeroMemory(currentKek); if (checkedKey != null) CryptographicOperations.ZeroMemory(checkedKey); }
        var env = JsonSerializer.Deserialize<VaultEnvelope>(JsonSerializer.Serialize(envelope, JsonOptions.Strict), JsonOptions.Strict)!;
        env.KeyEpoch = checked(env.KeyEpoch + 1);
        env.Kdf.Salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        byte[] nextKey = RandomNumberGenerator.GetBytes(32);
        byte[] kek = await VaultCodec.DeriveKey(next, env.Kdf);
        try
        {
            EnsureOpen(); env.Wrap = VaultCodec.Encrypt(kek, nextKey, VaultCodec.WrapAad(env));
            var candidate = CloneData(); candidate.Revision++;
            var bytes = VaultCodec.Seal(env, candidate, nextKey);
            AtomicWrite(Path, bytes, fileHash, false);
            if (File.Exists(Path + ".previous")) File.Delete(Path + ".previous");
            CryptographicOperations.ZeroMemory(key!); key = nextKey; nextKey = [];
            ClearData(Data); envelope = env; fileHash = SHA256.HashData(bytes); Data = candidate;
        }
        finally { CryptographicOperations.ZeroMemory(kek); CryptographicOperations.ZeroMemory(nextKey); }
    }

    public byte[] ExportEncrypted()
    {
        EnsureOpen(); var bytes = ReadBounded(Path);
        if (!CryptographicOperations.FixedTimeEquals(fileHash, SHA256.HashData(bytes))) throw new VaultException("The vault changed outside this session. Lock and reopen it.");
        return bytes;
    }
    public static Task<VaultSession> RestoreCloudNew(string path, byte[] bytes, string password, string deviceId) =>
        RestoreCloudNew(path, [bytes], password, deviceId);

    public static async Task<VaultSession> RestoreCloudNew(string path, IReadOnlyList<byte[]> snapshots, string password, string deviceId)
    {
        if (File.Exists(path)) throw new VaultException("A local vault already exists. Unlock it and connect that vault instead.");
        if (snapshots == null || snapshots.Count is 0 or > 64)
            throw new VaultException("No valid cloud snapshots were provided.");
        string staged = path + "." + Guid.NewGuid().ToString("N") + ".import";
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        try
        {
            AtomicWrite(staged, snapshots[0], null, false);
            using (var checkedVault = await Open(staged, password, deviceId))
            {
                var candidate = checkedVault.CloneData(); candidate.TrustedApps.Clear();
                checkedVault.Commit(candidate, false);
                if (snapshots.Count > 1)
                    checkedVault.MergeCloudSnapshots(snapshots.Skip(1).ToList());
                byte[] verified = checkedVault.ExportEncrypted();
                try { AtomicWrite(path, verified, null, false); }
                finally { CryptographicOperations.ZeroMemory(verified); }
            }
            return await Open(path, password, deviceId);
        }
        finally { foreach (string file in new[] { staged, staged + ".lock", staged + ".previous" }) if (File.Exists(file)) File.Delete(file); }
    }

    public sealed record SwitchResult(VaultSession Session, int ImportedEntries, string BackupPath);

    /// <summary>
    /// Safely unifies a split local vault into the account's primary cloud vault:
    /// backs up the previous local file, merges all target cloud snapshots, optionally
    /// imports any unique active logins from the old local vault without duplicates,
    /// and atomically replaces the vault file only after full verification.
    /// </summary>
    public static async Task<SwitchResult> SwitchToUnifiedCloudVaultAsync(
        string path, VaultSession currentSession, IReadOnlyList<byte[]> targetSnapshots,
        string targetPassword, string deviceId, bool importCurrentLogins = true)
    {
        if (targetSnapshots == null || targetSnapshots.Count is 0 or > 64)
            throw new VaultException("No valid cloud snapshots were provided.");
        byte[] oldEncrypted = currentSession.ExportEncrypted();
        var oldEntries = importCurrentLogins
            ? currentSession.Data.Entries.Where(e => !e.Deleted && !e.Purged).Select(e => e.Clone()).ToList()
            : [];
        var oldFolders = importCurrentLogins ? currentSession.Data.Folders.ToList() : [];
        string staged = path + "." + Guid.NewGuid().ToString("N") + ".unify";
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        try
        {
            AtomicWrite(staged, targetSnapshots[0], null, false);
            int imported = 0;
            byte[] verified;
            using (var target = await Open(staged, targetPassword, deviceId))
            {
                var candidate = target.CloneData(); candidate.TrustedApps.Clear();
                target.Commit(candidate, false);
                if (targetSnapshots.Count > 1)
                    target.MergeCloudSnapshots(targetSnapshots.Skip(1).ToList());
                if (importCurrentLogins && (oldEntries.Count > 0 || oldFolders.Count > 0))
                {
                    var merged = target.CloneData();
                    foreach (string folder in oldFolders)
                    {
                        try { FolderCatalog.Add(merged, folder); } catch (VaultException) { }
                    }
                    foreach (var old in oldEntries)
                    {
                        bool exists = merged.Entries.Any(e => !e.Deleted && !e.Purged &&
                            string.Equals(e.Title, old.Title, StringComparison.Ordinal) &&
                            string.Equals(e.Username, old.Username, StringComparison.Ordinal) &&
                            string.Equals(e.Password, old.Password, StringComparison.Ordinal) &&
                            string.Equals(e.Url, old.Url, StringComparison.Ordinal) &&
                            string.Equals(e.Notes, old.Notes, StringComparison.Ordinal));
                        if (exists) continue;
                        if (merged.Entries.Count >= VaultCodec.MaxEntries)
                            throw new VaultException("Unified vault exceeds the maximum number of entries.");
                        var copy = old.Clone();
                        copy.Id = Guid.NewGuid().ToString();
                        copy.Clock = new Dictionary<string, long> { [deviceId] = 1 };
                        copy.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O");
                        copy.Deleted = false;
                        copy.Purged = false;
                        copy.ReviewAcknowledgement = "";
                        if (copy.Folder.Length > 0) FolderCatalog.Add(merged, copy.Folder);
                        merged.Entries.Add(copy);
                        imported++;
                    }
                    merged.Revision++;
                    target.Commit(merged, false);
                }
                verified = target.ExportEncrypted();
            }
            string backupPath = path + ".before-switch-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + ".boshavault";
            try
            {
                AtomicWrite(backupPath, oldEncrypted, null, false);
                AtomicWrite(path, verified, currentSession.fileHash, false);
                if (File.Exists(path + ".previous")) File.Delete(path + ".previous");
            }
            finally { CryptographicOperations.ZeroMemory(verified); }
            var opened = await Open(path, targetPassword, deviceId);
            return new SwitchResult(opened, imported, backupPath);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldEncrypted);
            foreach (var e in oldEntries) { e.Password = ""; e.Username = ""; e.Notes = ""; e.Title = ""; e.Url = ""; }
            foreach (string file in new[] { staged, staged + ".lock", staged + ".previous" })
                if (File.Exists(file)) File.Delete(file);
        }
    }

    public sealed record RestoreResult(VaultSession Session, int ActiveLogins, string SafetyBackupPath);

    /// <summary>Lists automatic local backups (pre-switch, pre-restore, and .previous) newest first.</summary>
    public static IReadOnlyList<FileInfo> ListAutomaticBackups(string path)
    {
        string full = System.IO.Path.GetFullPath(path);
        string? dir = System.IO.Path.GetDirectoryName(full);
        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return [];
        string fileName = System.IO.Path.GetFileName(full);
        var results = new List<FileInfo>();
        foreach (string candidate in Directory.EnumerateFiles(dir))
        {
            string name = System.IO.Path.GetFileName(candidate);
            bool match = name.Equals(fileName + ".previous", StringComparison.OrdinalIgnoreCase)
                || (name.Contains(".before-switch-", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".boshavault", StringComparison.OrdinalIgnoreCase))
                || (name.Contains(".before-restore-", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".boshavault", StringComparison.OrdinalIgnoreCase));
            if (match) results.Add(new FileInfo(candidate));
        }
        return results.OrderByDescending(f => f.LastWriteTimeUtc).ToList();
    }

    /// <summary>Re-seals this vault under a fresh vaultId with the same master passphrase so stale devices cannot merge old data back in.</summary>
    public async Task RotateVaultIdentityAsync(string password)
    {
        EnsureOpen();
        await VerifyPasswordAsync(password);
        var nextEnv = new VaultEnvelope
        {
            VaultId = Guid.NewGuid().ToString(),
            KeyEpoch = 1,
            Kdf = new() { Salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)) }
        };
        byte[] nextSecret = RandomNumberGenerator.GetBytes(32);
        byte[] kek = await VaultCodec.DeriveKey(password, nextEnv.Kdf);
        try
        {
            nextEnv.Wrap = VaultCodec.Encrypt(kek, nextSecret, VaultCodec.WrapAad(nextEnv));
            var candidate = CloneData();
            candidate.VaultId = nextEnv.VaultId;
            candidate.Revision++;
            byte[] bytes = VaultCodec.Seal(nextEnv, candidate, nextSecret);
            AtomicWrite(Path, bytes, fileHash, false);
            if (File.Exists(Path + ".previous")) File.Delete(Path + ".previous");
            CryptographicOperations.ZeroMemory(key!);
            key = nextSecret; nextSecret = [];
            envelope = nextEnv;
            var prev = Data; Data = candidate; fileHash = SHA256.HashData(bytes);
            ClearData(prev);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            if (nextSecret.Length > 0) CryptographicOperations.ZeroMemory(nextSecret);
        }
    }

    /// <summary>Restores a verified encrypted backup over the active vault after saving a safety copy of the current vault.</summary>
    public static async Task<RestoreResult> RestoreFromBackupFileAsync(
        string path, VaultSession currentSession, string backupPath, string backupPassword,
        string deviceId, bool freshVaultId = false)
    {
        if (!File.Exists(backupPath)) throw new VaultException("Backup file was not found.");
        byte[] oldEncrypted = currentSession.ExportEncrypted();
        byte[] backupBytes = ReadBounded(backupPath);
        string staged = path + "." + Guid.NewGuid().ToString("N") + ".restore";
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        try
        {
            AtomicWrite(staged, backupBytes, null, false);
            int activeCount;
            byte[] verified;
            using (var check = await Open(staged, backupPassword, deviceId))
            {
                if (freshVaultId) await check.RotateVaultIdentityAsync(backupPassword);
                activeCount = check.Data.Entries.Count(e => !e.Deleted && !e.Purged);
                verified = check.ExportEncrypted();
            }
            string safetyPath = path + ".before-restore-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + ".boshavault";
            try
            {
                AtomicWrite(safetyPath, oldEncrypted, null, false);
                AtomicWrite(path, verified, currentSession.fileHash, false);
                if (File.Exists(path + ".previous")) File.Delete(path + ".previous");
            }
            finally { CryptographicOperations.ZeroMemory(verified); }
            var reopened = await Open(path, backupPassword, deviceId);
            return new RestoreResult(reopened, activeCount, safetyPath);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldEncrypted);
            CryptographicOperations.ZeroMemory(backupBytes);
            foreach (string file in new[] { staged, staged + ".lock", staged + ".previous" })
                if (File.Exists(file)) File.Delete(file);
        }
    }
    private VaultData CloneData() => JsonSerializer.Deserialize<VaultData>(JsonSerializer.Serialize(Data, JsonOptions.Strict), JsonOptions.Strict)!;
    private void Commit(VaultData candidate, bool keepPrevious = true)
    {
        candidate.Schema = 2;
        var purged = candidate.Entries.Where(e => e.Purged).Select(e => e.Id).ToHashSet(StringComparer.Ordinal);
        bool newPurge = purged.Except(Data.Entries.Where(e => e.Purged).Select(e => e.Id)).Any();
        foreach (var app in candidate.TrustedApps) app.EntryIds.RemoveAll(purged.Contains);
        var bytes = VaultCodec.Seal(envelope, candidate, key!);
        AtomicWrite(Path, bytes, fileHash, keepPrevious && !newPurge);
        var previousData = Data; Data = candidate; fileHash = SHA256.HashData(bytes); ClearData(previousData);
        if (newPurge && File.Exists(Path + ".previous")) File.Delete(Path + ".previous");
    }
    private void EnsureOpen() { if (key == null) throw new VaultException("Vault is locked."); }

    public static byte[] ReadBounded(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 100 or > VaultCodec.MaxFileBytes) throw new VaultException("Invalid vault file size.");
        var bytes = new byte[(int)stream.Length]; stream.ReadExactly(bytes); return bytes;
    }

    public static void AtomicWrite(string path, byte[] bytes, byte[]? expectedHash, bool previous)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        // A separate lock file serializes writers; no secrets are stored in it.
        using var writeLock = new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (expectedHash == null && File.Exists(path)) throw new VaultException("Refusing to replace an existing vault.");
        if (expectedHash != null && (!File.Exists(path) || !CryptographicOperations.FixedTimeEquals(expectedHash, SHA256.HashData(ReadBounded(path)))))
            throw new VaultException("Another session changed this vault. Lock and reopen it.");
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                stream.Write(bytes); stream.Flush(true);
            }
            if (File.Exists(path)) File.Replace(temp, path, previous ? path + ".previous" : null);
            else File.Move(temp, path);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    private static void ClearData(VaultData data)
    { foreach (var e in data.Entries) { e.Password = ""; e.Username = ""; e.Notes = ""; e.Title = ""; e.Url = ""; e.Folder = ""; e.ReviewAcknowledgement = ""; } data.Entries.Clear(); data.TrustedApps.Clear(); data.Folders.Clear(); }
    public void Dispose()
    { if (key != null) { CryptographicOperations.ZeroMemory(key); key = null; } ClearData(Data); }
}
