using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BoshaVault.Core;

public static class AutomaticCloudSyncTests
{
    private sealed class Server : HttpMessageHandler
    {
        public readonly Dictionary<Guid, byte[]> Rows = [];
        public readonly Dictionary<(Guid VaultSlot, Guid DeviceSlot), byte[]> ExtraSlots = [];
        public Guid PrimaryVaultSlot;
        public readonly List<(string Outcome,long? Bytes,string? Error)> Outcomes = [];
        public readonly List<string> DisplayNames = [];
        public bool Suspended;
        public int Uploads, Downloads;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path=request.RequestUri!.AbsolutePath;
            string query=request.RequestUri!.Query;
            if (request.Method == HttpMethod.Post && path.EndsWith("/rpc/lockvyn_cloud_sync_status",StringComparison.Ordinal))
            {
                long bytes=Rows.Values.Sum(x=>(long)x.Length);
                var status=new { suspended=Suspended,snapshotCount=Rows.Count,ciphertextBytes=bytes,
                    quotaBytes=67_108_864L,remainingBytes=67_108_864L-bytes,maxSnapshots=64 };
                return new(HttpStatusCode.OK) { Content=new StringContent(JsonSerializer.Serialize(status),Encoding.UTF8,"application/json") };
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/rpc/lockvyn_register_cloud_device",StringComparison.Ordinal))
            {
                using var doc = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                if (doc.RootElement.TryGetProperty("p_display_name", out var label) && label.ValueKind == JsonValueKind.String)
                    DisplayNames.Add(label.GetString()!);
                return new(HttpStatusCode.OK) { Content=new StringContent(JsonSerializer.Serialize(Guid.NewGuid()),Encoding.UTF8,"application/json") };
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/rpc/lockvyn_record_cloud_sync_outcome",StringComparison.Ordinal))
            {
                using var doc=JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                var result=doc.RootElement;
                Outcomes.Add((result.GetProperty("p_outcome").GetString()!,
                    result.GetProperty("p_ciphertext_bytes").ValueKind==JsonValueKind.Null?null:result.GetProperty("p_ciphertext_bytes").GetInt64(),
                    result.GetProperty("p_error_code").ValueKind==JsonValueKind.Null?null:result.GetProperty("p_error_code").GetString()));
                return new(HttpStatusCode.OK) { Content=new StringContent("true",Encoding.UTF8,"application/json") };
            }
            if (request.Method == HttpMethod.Delete)
            {
                int vsIdx = query.IndexOf("vault_slot=eq.", StringComparison.Ordinal);
                int dsIdx = query.IndexOf("device_slot=eq.", StringComparison.Ordinal);
                if (vsIdx >= 0 && dsIdx >= 0)
                {
                    Guid vs = Guid.Parse(query.Substring(vsIdx + 14, 36));
                    Guid ds = Guid.Parse(query.Substring(dsIdx + 15, 36));
                    ExtraSlots.Remove((vs, ds));
                }
                return new(HttpStatusCode.OK) { Content = new StringContent("[]", Encoding.UTF8, "application/json") };
            }
            if (request.Method == HttpMethod.Post)
            {
                using var doc = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                var row = doc.RootElement;
                PrimaryVaultSlot = row.GetProperty("vault_slot").GetGuid();
                Rows[row.GetProperty("device_slot").GetGuid()] = Convert.FromBase64String(row.GetProperty("ciphertext_base64").GetString()!);
                Uploads++;
                return new(HttpStatusCode.Created) { Content = new StringContent("[]") };
            }
            if (query.Contains("select=vault_slot", StringComparison.Ordinal))
            {
                var summary = Rows.Select(x => new Dictionary<string, string>
                {
                    ["vault_slot"] = PrimaryVaultSlot.ToString("D"),
                    ["device_slot"] = x.Key.ToString("D")
                }).Concat(ExtraSlots.Select(x => new Dictionary<string, string>
                {
                    ["vault_slot"] = x.Key.VaultSlot.ToString("D"),
                    ["device_slot"] = x.Key.DeviceSlot.ToString("D")
                })).ToArray();
                return new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(summary), Encoding.UTF8, "application/json") };
            }
            bool full = query.Contains("ciphertext_base64", StringComparison.Ordinal);
            if (full) Downloads++;
            var data = Rows.Select(x => new Dictionary<string, string>
            {
                ["device_slot"] = x.Key.ToString("D"),
                ["ciphertext_sha256"] = Convert.ToHexString(SHA256.HashData(x.Value)).ToLowerInvariant(),
                ["ciphertext_base64"] = Convert.ToBase64String(x.Value)
            }.Where(pair => full || pair.Key != "ciphertext_base64").ToDictionary()).ToArray();
            return new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(data), Encoding.UTF8, "application/json") };
        }
    }

    public static async Task Run()
    {
        string root = Path.Combine(Path.GetTempPath(), "lockvyn-auto-" + Guid.NewGuid()); Directory.CreateDirectory(root);
        try
        {
            string first = Path.Combine(root, "a.vault"), second = Path.Combine(root, "b.vault"), third = Path.Combine(root, "c.vault");
            string password = "synthetic master passphrase long enough", aId = Guid.NewGuid().ToString(), bId = Guid.NewGuid().ToString(), cId = Guid.NewGuid().ToString();
            using var a = await VaultSession.Create(first, password, aId);
            File.Copy(first, second); using var b = await VaultSession.Open(second, password, bId);
            File.Copy(first, third); using var c = await VaultSession.Open(third, password, cId);
            var slot = Guid.NewGuid(); string recovery = CloudSnapshotCodec.NewRecoveryKey(); Guid owner = Guid.NewGuid(), id = Guid.Parse(a.Data.VaultId);
            CloudProfile Profile() => new() { OwnerId = owner, VaultId = id, VaultSlot = slot, DeviceSlot = Guid.NewGuid(), RecoveryKey = recovery,
                RefreshToken = "synthetic-refresh-token-only", Email = "synthetic@example.invalid" };
            var pa = Profile(); var pb = Profile(); var pc = Profile(); pa.DeviceInventoryConsent=true; pc.DeviceInventoryConsent=true;
            var server = new Server(); using var http = new HttpClient(server);
            var transport = new SupabaseSnapshotTransport(http, new Uri("https://synthetic.supabase.co/"), "synthetic_publishable_key_0123456789", _ => Task.FromResult("synthetic_bearer_token_0123456789"));
            byte[]? pendingA = null, pendingB = null, pendingC = null;
            Task<AutomaticCloudSync.Result> Sync(VaultSession? vault, CloudProfile profile, int which, string? label = null)
                => AutomaticCloudSync.RunAsync(transport, profile,
                    vault == null ? null : snapshots => { int conflicts = vault.MergeCloudSnapshots(snapshots); return Task.FromResult((vault.ExportEncrypted(), conflicts)); },
                    () => Task.FromResult(vault?.ExportEncrypted() ?? File.ReadAllBytes(which == 0 ? first : which == 1 ? second : third)),
                    () => which == 0 ? pendingA?.ToArray() : which == 1 ? pendingB?.ToArray() : pendingC?.ToArray(),
                    bytes => { if (which == 0) pendingA = bytes?.ToArray(); else if (which == 1) pendingB = bytes?.ToArray(); else pendingC = bytes?.ToArray(); },
                    () => { }, deviceLabel: label);

            a.Upsert(new VaultEntry { Title = "From Windows", Password = "synthetic-secret-A-123456" });
            if (!(await Sync(a, pa, 0, "Work Laptop")).Uploaded) throw new Exception("First device was not uploaded.");
            await Sync(b, pb, 1);
            if (!b.Data.Entries.Any(x => x.Title == "From Windows")) throw new Exception("Second device did not receive the new login.");
            byte[] unchanged = b.ExportEncrypted(); int uploads = server.Uploads, downloads = server.Downloads;
            var cleanSync = await Sync(b, pb, 1);
            if (cleanSync.AccountVaultSlotCount != 1 || server.Uploads != uploads || server.Downloads != downloads || !unchanged.SequenceEqual(b.ExportEncrypted()))
                throw new Exception("Unchanged vault triggered a download, upload, encrypted rewrite, or wrong slot count.");
            // Split cloud vault detection & cleanup:
            Guid orphanSlot = Guid.NewGuid(), orphanDevice = Guid.NewGuid();
            server.ExtraSlots[(orphanSlot, orphanDevice)] = new byte[160];
            var splitSync = await Sync(b, pb, 1);
            if (splitSync.AccountVaultSlotCount != 2)
                throw new Exception("AutomaticCloudSync did not detect a second split cloud vault on the same account.");
            var listedSlots = await transport.ListAccountVaultSlotsAsync();
            if (listedSlots.Count != 2 || !listedSlots.ContainsKey(orphanSlot))
                throw new Exception("ListAccountVaultSlotsAsync did not report both vault slots.");
            await transport.DeleteSnapshotAsync(orphanSlot, orphanDevice);
            var afterCleanup = await Sync(b, pb, 1);
            if (afterCleanup.AccountVaultSlotCount != 1)
                throw new Exception("AccountVaultSlotCount did not return to 1 after removing the orphaned split snapshot.");
            // Three simultaneous Windows PCs editing concurrently on the same cloud account:
            b.Upsert(new VaultEntry { Title = "From PC 2", Password = "synthetic-secret-PC2-1234" });
            c.Upsert(new VaultEntry { Title = "From PC 3", Password = "synthetic-secret-PC3-1234" });
            await Sync(b, pb, 1);
            await Sync(c, pc, 2, "Home\nInvalid");
            await Sync(a, pa, 0, "Work Laptop");
            await Sync(b, pb, 1);
            if (!a.Data.Entries.Any(x => x.Title == "From PC 2") || !a.Data.Entries.Any(x => x.Title == "From PC 3") ||
                !b.Data.Entries.Any(x => x.Title == "From PC 3") || !c.Data.Entries.Any(x => x.Title == "From Windows") ||
                server.Rows.Count != 3)
                throw new Exception("Three concurrent Windows PCs did not converge cleanly across distinct device slots.");
            if (!server.DisplayNames.Contains("Work Laptop") || !server.DisplayNames.Contains("Windows app session"))
                throw new Exception("Device label sanitization did not preserve valid labels and fall back on control chars.");
            a.Upsert(new VaultEntry { Title = "Queued while phone locked", Password = "synthetic-secret-B-123456" });
            await Sync(a, pa, 0, "Work Laptop");
            var locked = await Sync(null, pb, 1);
            if (!locked.WaitingForUnlock || pendingB == null || b.Data.Entries.Any(x => x.Title == "Queued while phone locked"))
                throw new Exception("Locked vault did not stage only encrypted incoming data.");
            int stagedDownloads = server.Downloads;
            await Sync(b, pb, 1);
            if (server.Downloads != stagedDownloads || pendingB != null || !b.Data.Entries.Any(x => x.Title == "Queued while phone locked"))
                throw new Exception("Unlock did not apply the staged encrypted update.");
            byte[] original = b.ExportEncrypted(); byte[] poisoned = server.Rows[pa.DeviceSlot].ToArray(); poisoned[^1] ^= 1; server.Rows[pa.DeviceSlot] = poisoned;
            bool rejected = false;
            try { await Sync(b, pb, 1); } catch (VaultException) { rejected = true; }
            if (!rejected || !original.SequenceEqual(b.ExportEncrypted())) throw new Exception("Tampered cloud snapshot changed the vault.");
            if(!server.Outcomes.Any(x=>x.Outcome=="success"&&x.Bytes is > 0&&x.Error==null))
                throw new Exception("Explicitly opted-in sync did not report bounded success metadata.");
            var beforePauseUploads=server.Uploads;var beforePauseDownloads=server.Downloads;
            byte[] beforePauseVault=a.ExportEncrypted();server.Suspended=true;
            bool paused=false;
            try{await Sync(a,pa,0,"Work Laptop");}catch(VaultException ex)
            {
                paused=ex.Message.Contains("paused",StringComparison.OrdinalIgnoreCase)&&
                    ex.Message.Contains("preserved",StringComparison.OrdinalIgnoreCase);
            }
            if(!paused||server.Uploads!=beforePauseUploads||server.Downloads!=beforePauseDownloads||
               !beforePauseVault.SequenceEqual(a.ExportEncrypted()))
                throw new Exception("Sync suspension did not stop network snapshot work while preserving the local vault.");
            if(!server.Outcomes.Any(x=>x.Outcome=="failure"&&x.Error=="sync_suspended"))
                throw new Exception("Opted-in suspended sync did not report its bounded failure code.");
            Console.WriteLine("PASS automatic multi-PC sync, split-vault detection/cleanup, device labels, encrypted staging/merge, tamper rejection, opt-in telemetry, and paused preflight");
        }
        finally { Directory.Delete(root, true); }
    }
}
