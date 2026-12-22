using System.Net;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using BoshaVault.Core;

public static class CloudAccountTests
{
    private sealed class Handler(Guid owner) : HttpMessageHandler
    {
        public bool Rejected, InvalidSession, Oversized;
        public string LastBody = "", ErrorCode = "";
        public readonly List<string> Paths = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Paths.Add(request.RequestUri!.PathAndQuery);
            LastBody = await request.Content!.ReadAsStringAsync(ct);
            if (request.RequestUri.Scheme != "https" || request.Headers.GetValues("apikey").Single() != CloudProject.PublishableKey)
                throw new Exception("Unsafe cloud account request.");
            if (Oversized) return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(new string('x',65537)) };
            return new HttpResponseMessage(Rejected ? HttpStatusCode.BadRequest : HttpStatusCode.OK)
            { Content = new StringContent(Rejected ? (ErrorCode.Length == 0 ? "server-error-with-private-token-never-echo" : JsonSerializer.Serialize(new { code = ErrorCode, message = "server-private-token-never-echo" })) : JsonSerializer.Serialize(new
                { user = new { id = owner }, access_token = InvalidSession ? "bad\r\ntoken" : CloudMfaTests.Token(owner,"aal1"), refresh_token = "synthetic-refresh-token-0123456789" })) };
        }
    }
    public static async Task Run()
    {
        await CloudMfaTests.Run();
        int passed=0;
        void Check(bool value,string name){if(!value)throw new Exception("FAIL "+name);Console.WriteLine("PASS "+name);passed++;}
        async Task Reject(Func<Task> action,string name){bool refused=false;try{await action();}catch(VaultException e){if(e.Message.Contains("private-token"))throw new Exception("Server credentials leaked into error.");refused=true;}Check(refused,name);}
        Guid owner=Guid.NewGuid(),vault=Guid.NewGuid();
        var handler=new Handler(owner);using var http=new HttpClient(handler);var account=new SupabaseCloudAccount(http);
        var signedIn=await account.SignIn("synthetic@example.invalid","not-a-real-password-123");
        Check(signedIn.OwnerId==owner,"cloud password sign-in reads server-issued owner identity");
        await account.Refresh(signedIn.RefreshToken);await account.SignOut(signedIn.AccessToken);
        Check(handler.Paths.Any(p=>p.Contains("grant_type=refresh_token"))&&handler.Paths.Any(p=>p.Contains("scope=local")),"cloud refresh and local session revocation use correct Auth endpoints");
        handler.Rejected=true;await Reject(()=>account.SignIn("synthetic@example.invalid","not-a-real-password-123"),"cloud error does not echo untrusted server secrets");handler.Rejected=false;
        handler.InvalidSession=true;await Reject(()=>account.SignIn("synthetic@example.invalid","not-a-real-password-123"),"cloud session rejects control characters in tokens");
        await Reject(()=>account.SignUp("synthetic@example.invalid","short"),"cloud account signup requires a long separate password");
        handler.InvalidSession=false;
        await account.SignUp("synthetic@example.invalid","synthetic separate signup password");
        using(var request=JsonDocument.Parse(handler.LastBody))Check(request.RootElement.GetProperty("code_challenge_method").GetString()=="s256"&&request.RootElement.GetProperty("code_challenge").GetString()!.Length==43&&!request.RootElement.TryGetProperty("code_verifier",out _),"cloud confirmation uses PKCE and sends no verifier");
        await account.ResendConfirmation("synthetic@example.invalid");
        using(var request=JsonDocument.Parse(handler.LastBody))Check(handler.Paths.Last().EndsWith("/resend")&&request.RootElement.GetProperty("type").GetString()=="signup"&&request.RootElement.GetProperty("code_challenge_method").GetString()=="s256"&&!request.RootElement.TryGetProperty("password",out _)&&!request.RootElement.TryGetProperty("code_verifier",out _),"confirmation resend uses signup type and PKCE without password or verifier");
        handler.Rejected=true;handler.ErrorCode="email_address_not_authorized";
        try{await account.SignUp("synthetic@example.invalid","synthetic separate signup password");throw new Exception("Expected signup rejection.");}catch(VaultException ex){Check(ex.Message.Contains("app owner")&&!ex.Message.Contains("server-private"),"restricted email sender reports actionable owner setup without exposing server content");}
        handler.Rejected=false;handler.ErrorCode="";
        handler.Oversized=true;await Reject(()=>account.SignIn("synthetic@example.invalid","synthetic password"),"cloud account refuses an oversized server response");handler.Oversized=false;
        var profile=new CloudProfile{OwnerId=owner,VaultId=vault,VaultSlot=Guid.NewGuid(),DeviceSlot=Guid.NewGuid(),Email="synthetic@example.invalid",RefreshToken=signedIn.RefreshToken,RecoveryKey=CloudSnapshotCodec.NewRecoveryKey()};
        string code=CloudPairing.Encode(profile);var decoded=CloudPairing.Decode(code,vault,owner);
        Check(decoded.VaultSlot==profile.VaultSlot&&decoded.RecoveryKey==profile.RecoveryKey,"cloud pairing code shares only vault slot/key and binds account and vault");
        await Reject(()=>{CloudPairing.Decode(code,Guid.NewGuid(),owner);return Task.CompletedTask;},"cloud pairing refuses replacing an unrelated local vault");
        await Reject(()=>{CloudPairing.Decode(code,vault,Guid.NewGuid());return Task.CompletedTask;},"cloud pairing refuses a different signed-in account");
        using (var inviter = new DevicePairing())
        using (var joiner = DevicePairing.ForJoin(inviter.SessionId, inviter.ExpiresAt, inviter.PublicKey))
        {
            string invite = inviter.Invitation();
            var scanned = DevicePairing.ParseInvitation(invite);
            Check(scanned.Id == inviter.SessionId && scanned.Key == inviter.PublicKey &&
                !invite.Contains(profile.RecoveryKey, StringComparison.Ordinal) &&
                !invite.Contains("BVCLOUD1:", StringComparison.Ordinal),
                "temporary QR identifies only an expiring public-key session and no vault secrets");
            var hostSas = inviter.SecurityCode(joiner.PublicKey, inviter.PublicKey);
            var joinSas = joiner.SecurityCode(inviter.PublicKey, inviter.PublicKey);
            Check(hostSas.Length == 6 && hostSas.All(char.IsAsciiDigit) && hostSas == joinSas,
                "short authentication code is six identical decimal digits on both PCs, derived from ECDH");
            string sealedPairing = inviter.SealPairing(code, joiner.PublicKey);
            Check(sealedPairing.Length > 120 && !sealedPairing.Contains(profile.RecoveryKey),
                "cloud recovery key is transferred only in authenticated ciphertext after approval");
            byte[] tamperedBytes = Convert.FromBase64String(sealedPairing);
            tamperedBytes[^1] ^= 1;
            await Reject(() => { joiner.OpenPairing(Convert.ToBase64String(tamperedBytes), inviter.PublicKey); return Task.CompletedTask; },
                "tampered pairing ciphertext is rejected by joiner PC");
            using (var mitm = new DevicePairing())
            {
                await Reject(() => { joiner.OpenPairing(sealedPairing, mitm.PublicKey); return Task.CompletedTask; },
                    "pairing ciphertext fails authentication when initiator public key does not match");
            }
            string openedCode = joiner.OpenPairing(sealedPairing, inviter.PublicKey);
            Check(openedCode == code, "joiner PC decrypts the approved cloud pairing payload end-to-end");
            await Reject(() => { joiner.OpenPairing(sealedPairing, inviter.PublicKey); return Task.CompletedTask; },
                "joiner PC refuses reusing a completed pairing session");
            await Reject(() => { inviter.SealPairing(code, joiner.PublicKey); return Task.CompletedTask; },
                "approved device pairing cannot release the recovery key twice");
            await Reject(() => { DevicePairing.ParseInvitation("BVPAIR2:invalid"); return Task.CompletedTask; },
                "invalid temporary QR rejected");
            await Reject(() => { DevicePairing.ValidatePublicKey("invalid"); return Task.CompletedTask; },
                "invalid ECDH public key rejected");
            await Reject(() => { DevicePairing.ForJoin(inviter.SessionId, DateTimeOffset.UtcNow.AddSeconds(-5), inviter.PublicKey); return Task.CompletedTask; },
                "expired pairing session rejected by ForJoin");
        }
        await VerifyPairingRelayLifecycle(owner, code, Check);
        string folder=Path.Combine(Path.GetTempPath(),"bv-cloud-batch-"+Guid.NewGuid());Directory.CreateDirectory(folder);
        try
        {
            using var a=await VaultSession.Create(folder+"/a","synthetic long cloud master passphrase",Guid.NewGuid().ToString());
            File.Copy(folder+"/a",folder+"/b");using var b=await VaultSession.Open(folder+"/b","synthetic long cloud master passphrase",Guid.NewGuid().ToString());
            a.Upsert(new VaultEntry{Title="synthetic pc1 login",Password="only-a-synthetic-password-pc1"});
            b.Upsert(new VaultEntry{Title="synthetic remote edit",Password="only-a-synthetic-password"});
            byte[] snapA=a.ExportEncrypted(), remote=b.ExportEncrypted(), before=a.ExportEncrypted();
            using (var c = await VaultSession.RestoreCloudNew(folder+"/c", [snapA, remote], "synthetic long cloud master passphrase", Guid.NewGuid().ToString()))
            {
                Check(c.Data.Entries.Any(x => x.Title == "synthetic pc1 login") &&
                    c.Data.Entries.Any(x => x.Title == "synthetic remote edit") &&
                    c.Data.Entries.Count == 2,
                    "new PC initial cloud restore atomically merges snapshots from all existing devices");
            }
            await Reject(()=>{a.MergeCloudSnapshots([remote,new byte[200]]);return Task.CompletedTask;},"invalid later cloud snapshot aborts the whole local merge batch");
            Check(a.ExportEncrypted().SequenceEqual(before)&&a.Data.Entries.Count==1,"failed cloud batch leaves local encrypted file unchanged");
            a.MergeCloudSnapshots([remote]);Check(a.Data.Entries.Count==2,"validated cloud batch merges remote entries in one local commit");
            await b.ChangePassword("synthetic long cloud master passphrase","another synthetic strong cloud passphrase");before=a.ExportEncrypted();
            await Reject(()=>{a.MergeCloudSnapshots([b.ExportEncrypted()]);return Task.CompletedTask;},"cloud key rotation fails closed and requires explicit local reconciliation");
            Check(a.ExportEncrypted().SequenceEqual(before),"cloud key mismatch cannot change the local vault");

            // Split-vault unification: separate local vault unifies with primary vault, backs up old file, merges unique entries without duplicates.
            string splitPath = Path.Combine(folder, "split.boshavault");
            string splitDevice = Guid.NewGuid().ToString();
            using var split = await VaultSession.Create(splitPath, "separate split local master passphrase", splitDevice);
            split.AddFolder("SplitPCOnly");
            split.Upsert(new VaultEntry { Title = "synthetic pc1 login", Password = "only-a-synthetic-password-pc1" });
            split.Upsert(new VaultEntry { Title = "only on split pc", Username = "split-user", Password = "only-on-split-password-1234", Folder = "SplitPCOnly" });
            byte[] splitOriginal = split.ExportEncrypted();
            await Reject(() => VaultSession.SwitchToUnifiedCloudVaultAsync(splitPath, split, [snapA, remote], "wrong target passphrase 123456", splitDevice),
                "unification with wrong target passphrase fails closed");
            Check(File.ReadAllBytes(splitPath).SequenceEqual(splitOriginal), "failed unification leaves original split vault untouched");
            var switched = await VaultSession.SwitchToUnifiedCloudVaultAsync(splitPath, split, [snapA, remote], "synthetic long cloud master passphrase", splitDevice);
            try
            {
                Check(switched.Session.Data.VaultId == a.Data.VaultId, "unified vault adopts the primary cloud vault identity");
                Check(switched.ImportedEntries == 1, "unification imports only unique active entries without duplicating identical logins");
                Check(switched.Session.Data.Entries.Any(x => x.Title == "synthetic pc1 login") &&
                    switched.Session.Data.Entries.Any(x => x.Title == "synthetic remote edit") &&
                    switched.Session.Data.Entries.Any(x => x.Title == "only on split pc" && x.Folder == "SplitPCOnly") &&
                    switched.Session.Data.Entries.Count == 3,
                    "unified vault contains all target snapshots plus unique entries from the old split vault");
                Check(File.Exists(switched.BackupPath), "unification saves an encrypted backup of the old local vault");
                using var backup = await VaultSession.Open(switched.BackupPath, "separate split local master passphrase", Guid.NewGuid().ToString());
                Check(backup.Data.Entries.Any(x => x.Title == "only on split pc"), "encrypted backup opens with the old passphrase and preserves old logins");
            }
            finally { switched.Session.Dispose(); }

            // Deterministic zero-knowledge account vault slot & outer key derivation (no cross-device approval required).
            Guid ownerA = Guid.Parse("11111111-2222-3333-4444-555555555555");
            Guid ownerB = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
            Guid slotA1 = CloudSnapshotCodec.AccountVaultSlot(ownerA);
            Guid slotA2 = CloudSnapshotCodec.AccountVaultSlot(ownerA);
            Guid slotB = CloudSnapshotCodec.AccountVaultSlot(ownerB);
            Check(slotA1 == slotA2 && slotA1 != slotB && slotA1 != Guid.Empty,
                "AccountVaultSlot is deterministic per account and distinct across accounts");
            Check(slotA1.ToString("D")[14] == '5', "AccountVaultSlot encodes RFC 4122 version 5 UUID");

            string keyNfc = await CloudSnapshotCodec.DeriveAccountRecoveryKeyAsync(ownerA, "correct horse battery staple caf\u00e9 \U0001F511");
            string keyNfd = await CloudSnapshotCodec.DeriveAccountRecoveryKeyAsync(ownerA, "correct horse battery staple cafe\u0301 \U0001F511");
            string keyDiffPass = await CloudSnapshotCodec.DeriveAccountRecoveryKeyAsync(ownerA, "different master passphrase 123456");
            string keyDiffOwner = await CloudSnapshotCodec.DeriveAccountRecoveryKeyAsync(ownerB, "correct horse battery staple caf\u00e9 \U0001F511");
            Check(keyNfc == keyNfd && keyNfc.Length == 43,
                "DeriveAccountRecoveryKeyAsync is deterministic and NFC-normalized");
            Check(keyNfc != keyDiffPass && keyNfc != keyDiffOwner,
                "DeriveAccountRecoveryKeyAsync binds both account owner and master passphrase");
            byte[] parsedDerived = CloudSnapshotCodec.ParseRecoveryKey(keyNfc);
            try
            {
                byte[] sealedWithDerived = CloudSnapshotCodec.Seal(snapA, parsedDerived, slotA1, Guid.Parse("33333333-3333-3333-3333-333333333333"));
                byte[] openedWithDerived = CloudSnapshotCodec.Open(sealedWithDerived, parsedDerived, slotA1, Guid.Parse("33333333-3333-3333-3333-333333333333"));
                Check(openedWithDerived.SequenceEqual(snapA), "derived account outer key seals and opens snapshots cleanly");
            }
            finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(parsedDerived); }

            await a.VerifyPasswordAsync("synthetic long cloud master passphrase");
            await Reject(() => a.VerifyPasswordAsync("wrong master passphrase 123456"),
                "VerifyPasswordAsync rejects an incorrect local master passphrase");

            // Automatic backup discovery, restoration, and fresh vaultId rotation (prevents stale devices overwriting restored vault).
            var autoBackups = VaultSession.ListAutomaticBackups(splitPath);
            Check(autoBackups.Count >= 1 && autoBackups.Any(f => f.FullName == switched.BackupPath),
                "ListAutomaticBackups discovers saved pre-switch encrypted backups");
            using (var reopenedSplit = await VaultSession.Open(splitPath, "synthetic long cloud master passphrase", splitDevice))
            {
                string beforeRotateId = reopenedSplit.Data.VaultId;
                var restored = await VaultSession.RestoreFromBackupFileAsync(
                    splitPath, reopenedSplit, switched.BackupPath, "separate split local master passphrase", splitDevice, freshVaultId: true);
                try
                {
                    Check(restored.ActiveLogins == 2 && restored.Session.Data.Entries.Any(x => x.Title == "only on split pc"),
                        "RestoreFromBackupFileAsync recovers exact original entries from automatic pre-switch backup");
                    Check(restored.Session.Data.VaultId != beforeRotateId && restored.Session.Data.VaultId != a.Data.VaultId,
                        "RestoreFromBackupFileAsync with freshVaultId isolates restored vault from stale devices");
                    Check(File.Exists(restored.SafetyBackupPath),
                        "RestoreFromBackupFileAsync saves a safety backup of the previous active vault");
                }
                finally { restored.Session.Dispose(); }
            }
        }
        finally{Directory.Delete(folder,true);profile.Clear();}
        Console.WriteLine($"RESULT: {passed} cloud account/pairing/atomic merge checks passed.");
    }

    private sealed class PairingRelayHandler : HttpMessageHandler
    {
        private readonly Dictionary<Guid, Dictionary<string, object?>> rows = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string query = request.RequestUri!.Query;
            if (request.Method == HttpMethod.Post)
            {
                using var doc = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                var r = doc.RootElement;
                Guid id = r.GetProperty("session_id").GetGuid();
                var row = new Dictionary<string, object?>
                {
                    ["session_id"] = id.ToString("D"),
                    ["owner_id"] = r.GetProperty("owner_id").GetGuid().ToString("D"),
                    ["initiator_public_key"] = r.GetProperty("initiator_public_key").GetString(),
                    ["joiner_public_key"] = null,
                    ["sealed_pairing"] = null,
                    ["state"] = "waiting",
                    ["expires_at"] = DateTimeOffset.UtcNow.AddMinutes(2).ToString("O")
                };
                rows[id] = row;
                return new(HttpStatusCode.Created) { Content = new StringContent(JsonSerializer.Serialize(new[] { row }), Encoding.UTF8, "application/json") };
            }
            if (request.Method == HttpMethod.Get)
            {
                IEnumerable<Dictionary<string, object?>> match = rows.Values;
                if (query.Contains("state=eq.waiting", StringComparison.Ordinal))
                    match = match.Where(x => (string?)x["state"] == "waiting");
                int idx = query.IndexOf("session_id=eq.", StringComparison.Ordinal);
                if (idx >= 0)
                {
                    Guid id = Guid.Parse(query.Substring(idx + 14, 36));
                    match = rows.TryGetValue(id, out var found) ? [found] : [];
                }
                return new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(match.ToArray()), Encoding.UTF8, "application/json") };
            }
            if (request.Method == HttpMethod.Patch)
            {
                int idx = query.IndexOf("session_id=eq.", StringComparison.Ordinal);
                Guid id = Guid.Parse(query.Substring(idx + 14, 36));
                using var doc = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                if (!rows.TryGetValue(id, out var row))
                    return new(HttpStatusCode.OK) { Content = new StringContent("[]", Encoding.UTF8, "application/json") };
                string current = (string)row["state"]!;
                if (query.Contains("state=eq.waiting", StringComparison.Ordinal) && current != "waiting")
                    return new(HttpStatusCode.OK) { Content = new StringContent("[]", Encoding.UTF8, "application/json") };
                if (query.Contains("state=eq.requested", StringComparison.Ordinal) && current != "requested")
                    return new(HttpStatusCode.OK) { Content = new StringContent("[]", Encoding.UTF8, "application/json") };
                if (query.Contains("state=eq.approved", StringComparison.Ordinal) && current != "approved")
                    return new(HttpStatusCode.OK) { Content = new StringContent("[]", Encoding.UTF8, "application/json") };
                foreach (var prop in doc.RootElement.EnumerateObject())
                    row[prop.Name] = prop.Value.ValueKind == JsonValueKind.Null ? null : prop.Value.GetString();
                return new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(new[] { row }), Encoding.UTF8, "application/json") };
            }
            if (request.Method == HttpMethod.Delete)
            {
                int idx = query.IndexOf("session_id=eq.", StringComparison.Ordinal);
                Guid id = Guid.Parse(query.Substring(idx + 14, 36));
                rows.Remove(id);
                return new(HttpStatusCode.OK) { Content = new StringContent("[]", Encoding.UTF8, "application/json") };
            }
            return new(HttpStatusCode.BadRequest);
        }
    }

    private static async Task VerifyPairingRelayLifecycle(Guid owner, string bvcloudCode, Action<bool, string> check)
    {
        var handler = new PairingRelayHandler();
        using var http = new HttpClient(handler);
        var hostRelay = new DevicePairingTransport(http, "synthetic-host-jwt-0123456789");
        var joinerRelay = new DevicePairingTransport(http, "synthetic-joiner-jwt-0123456789");
        using var host = new DevicePairing();
        await hostRelay.Create(host, owner, CancellationToken.None);
        var waiting = await joinerRelay.ListWaiting(owner, CancellationToken.None);
        check(waiting.Count == 1 && waiting[0].SessionId == host.SessionId && waiting[0].InitiatorKey == host.PublicKey,
            "second PC discovers the waiting pairing session automatically without QR or copy-paste");
        using var joiner = DevicePairing.ForJoin(waiting[0].SessionId, waiting[0].Expires, waiting[0].InitiatorKey);
        await joinerRelay.Request(joiner, owner, waiting[0].InitiatorKey, CancellationToken.None);
        var requested = await hostRelay.Read(host.SessionId, CancellationToken.None);
        check(requested?.State == "requested" && requested.JoinerKey == joiner.PublicKey &&
            host.SecurityCode(requested.JoinerKey!, host.PublicKey) == joiner.SecurityCode(waiting[0].InitiatorKey, waiting[0].InitiatorKey),
            "host PC receives joiner public key and both PCs compute the same six-digit SAS");
        string sealedPayload = host.SealPairing(bvcloudCode, requested!.JoinerKey!);
        await hostRelay.Approve(host, owner, requested.JoinerKey!, sealedPayload, CancellationToken.None);
        var approved = await joinerRelay.Read(joiner.SessionId, CancellationToken.None);
        string decrypted = joiner.OpenPairing(approved!.Ciphertext!, waiting[0].InitiatorKey);
        await joinerRelay.Complete(joiner, owner, waiting[0].InitiatorKey, CancellationToken.None);
        var completed = await hostRelay.Read(host.SessionId, CancellationToken.None);
        check(decrypted == bvcloudCode && completed?.State == "completed",
            "full PC-to-PC relay handshake completes and delivers the encrypted pairing payload");
    }
}
