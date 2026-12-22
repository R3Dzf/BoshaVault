using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using BoshaVault.Core;

namespace BoshaVault.Windows;

internal static class CloudSyncDialog
{
    public static void Show(MainWindow owner, string root, string vaultPath, string deviceId, VaultSession vault,
        Func<bool> current, Action<VaultSession> replaceSession, Action changed, Action<string> copy,
        bool openPairing = false, Func<string>? getDeviceName = null, Action<string>? saveDeviceName = null)
    {
        using var cancellation = new CancellationTokenSource();
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(30) };
        var auth = new SupabaseCloudAccount(http);
        var store = new CloudProfileStore(root);
        CloudProfile? profile = null;
        var d = new FormDialog(owner, "Cloud sync", 500);
        var buttons = new List<Button>();
        bool running = false, closed = false;
        Guid vaultId = Guid.Parse(vault.Data.VaultId);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 10) };
        void EnsureCurrent() { if (closed || !current() || !vault.IsOpen) throw new OperationCanceledException(); }
        void Status(string message) { if (!closed) status.Text = message; }
        Button Action(string label, Func<Task> action, bool primary = false, bool inBody = false)
        {
            var button = d.Action(label, async () =>
            {
                if (running) return;
                running = true;
                foreach (var b in buttons) b.IsEnabled = false;
                try { EnsureCurrent(); Status("Working… Keep this window open."); await action(); }
                catch (OperationCanceledException) { Status("Cloud operation cancelled. Your local vault remains available."); }
                catch (Exception ex) when (ex is VaultException or HttpRequestException or IOException or CryptographicException or UnauthorizedAccessException or ObjectDisposedException)
                { Status(ex is VaultException ? ex.Message : "Cloud could not be reached. Your local vault is preserved. Try again when connected."); }
                finally { running = false; if (!closed) foreach (var b in buttons) b.IsEnabled = true; }
            }, primary, inBody);
            buttons.Add(button); return button;
        }
        void ScrubFields(UIElement element)
        {
            if (element is PasswordBox secret) secret.Clear();
            if (element is TextBox value) value.Clear();
            if (element is Image image) image.Source = null;
            if (element is Panel panel)
                foreach (UIElement child in panel.Children) ScrubFields(child);
            if (element is ContentControl control && control.Content is UIElement nested)
                ScrubFields(nested);
        }
        void ClearPage()
        {
            foreach (UIElement element in d.Body.Children) ScrubFields(element);
            foreach (var b in buttons) b.Visibility = Visibility.Collapsed;
            d.Body.Children.Clear();
        }
        void SaveSession(SupabaseCloudAccount.Session signedIn)
        {
            EnsureCurrent();
            if (signedIn.OwnerId != profile!.OwnerId) throw new VaultException("Cloud account changed. Sign in again.");
            profile.RefreshToken = signedIn.RefreshToken; store.Save(profile);
        }
        async Task<(SupabaseCloudAccount.Session Session, bool HasVerified2Fa)> AssureWithStatus(SupabaseCloudAccount.Session signedIn)
        {
            var factors = await auth.ListFactors(signedIn, cancellation.Token); EnsureCurrent();
            if (factors.RequiresChallenge(signedIn))
            {
                var verified = CloudMfaDialog.Verify(d, auth, signedIn, factors.Totp, next => { if (profile != null) SaveSession(next); }, EnsureCurrent, cancellation.Token);
                return (verified, true);
            }
            return (signedIn, factors.HasVerified);
        }
        async Task<SupabaseCloudAccount.Session> Refresh()
        {
            EnsureCurrent();
            var signedIn = await auth.Refresh(profile!.RefreshToken, cancellation.Token);
            EnsureCurrent();
            SaveSession(signedIn);
            var (assured, _) = await AssureWithStatus(signedIn);
            return assured;
        }
        async Task<AutomaticCloudSync.Result> RunImmediateSyncAsync(SupabaseSnapshotTransport transport)
        {
            var result = await AutomaticCloudSync.RunAsync(transport, profile!,
                inner => { EnsureCurrent(); int conflicts = vault.MergeCloudSnapshots(inner); changed(); return Task.FromResult((vault.ExportEncrypted(), conflicts)); },
                () => { EnsureCurrent(); return Task.FromResult(vault.ExportEncrypted()); },
                store.ReadPending, store.WritePending, () => store.Save(profile!), cancellation.Token,
                getDeviceName?.Invoke());
            EnsureCurrent();
            return result;
        }
        async Task Offer2FaSetupIfMissing(SupabaseCloudAccount.Session signedIn, bool has2Fa)
        {
            if (has2Fa || closed || profile == null) return;
            if (MessageBox.Show(d,
                    "Your cloud vault is connected and synced!\n\nEnable Two-Factor Authentication (2FA) now to protect your cloud account when signing in on any device?",
                    "Protect your account with 2FA", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
            {
                EnsureCurrent();
                CloudMfaDialog.Manage(d, auth, signedIn, profile, store, EnsureCurrent, cancellation.Token);
            }
        }
        async Task SignInAndSyncAccountAsync(string addr, string secret, string masterPass, string? legacyCode = null)
        {
            if (string.IsNullOrEmpty(masterPass) && string.IsNullOrEmpty(legacyCode))
                throw new VaultException("Enter your vault master passphrase.");
            var (signedIn, has2Fa) = await AssureWithStatus(await auth.SignIn(addr, secret, cancellation.Token));
            EnsureCurrent();
            var transport = new SupabaseSnapshotTransport(http, new Uri(CloudProject.Url),
                CloudProject.PublishableKey, _ => Task.FromResult(signedIn.AccessToken));

            Guid slot;
            string recoveryKey;
            Guid expectedVaultId = Guid.Empty;
            if (!string.IsNullOrEmpty(legacyCode))
            {
                var pairing = CloudPairing.Decode(legacyCode.Trim(), Guid.Empty, signedIn.OwnerId);
                slot = pairing.VaultSlot;
                recoveryKey = pairing.RecoveryKey;
                expectedVaultId = pairing.VaultId;
            }
            else
            {
                Status("Preparing your encrypted cloud key locally…");
                slot = CloudSnapshotCodec.AccountVaultSlot(signedIn.OwnerId);
                recoveryKey = await CloudSnapshotCodec.DeriveAccountRecoveryKeyAsync(signedIn.OwnerId, masterPass);
                EnsureCurrent();
            }

            Status("Checking your cloud vault…");
            var rows = await transport.ListAsync(slot, cancellation.Token);
            EnsureCurrent();

            if (rows.Count == 0)
            {
                if (!string.IsNullOrEmpty(masterPass))
                {
                    Status("Verifying your vault master passphrase…");
                    await vault.VerifyPasswordAsync(masterPass);
                    EnsureCurrent();
                }
                profile?.Clear();
                profile = new CloudProfile
                {
                    OwnerId = signedIn.OwnerId, VaultId = vaultId,
                    VaultSlot = slot, DeviceSlot = Guid.NewGuid(),
                    RecoveryKey = recoveryKey, RefreshToken = signedIn.RefreshToken, Email = addr
                };
                store.WritePending(null);
                store.Save(profile);
                Connected();
                Status("Uploading your encrypted vault…");
                await RunImmediateSyncAsync(transport);
                Status("Connected and synced! Sign in with this same account on your other PCs or phones — they will sync automatically.");
                await Offer2FaSetupIfMissing(signedIn, has2Fa);
                return;
            }

            byte[] key = CloudSnapshotCodec.ParseRecoveryKey(recoveryKey);
            var innerSnapshots = new List<byte[]>();
            try
            {
                Guid remoteVaultId = expectedVaultId;
                long? expectedEpoch = null;
                foreach (var row in rows)
                {
                    byte[] inner;
                    try { inner = CloudSnapshotCodec.Open(row.Blob, key, slot, row.DeviceSlot); }
                    catch (VaultException)
                    {
                        throw new VaultException("Incorrect vault master passphrase for this cloud account. Enter the master passphrase of your synced vault and try again.");
                    }
                    innerSnapshots.Add(inner);
                    var env = VaultCodec.Parse(inner);
                    Guid rowVaultId = Guid.Parse(env.VaultId);
                    if (remoteVaultId == Guid.Empty) remoteVaultId = rowVaultId;
                    else if (rowVaultId != remoteVaultId)
                        throw new VaultException("Cloud vault identity mismatch. Check your devices before syncing.");
                    if (expectedEpoch == null) expectedEpoch = env.KeyEpoch;
                    else if (env.KeyEpoch != expectedEpoch)
                        throw new VaultException("Cloud snapshots have mismatched key epochs. Update your master passphrase on all devices.");
                }

                int imported = 0;
                bool replaceCloudWithLocal = false;
                if (remoteVaultId == vaultId)
                {
                    vault.MergeCloudSnapshots(innerSnapshots);
                    changed();
                }
                else
                {
                    string targetPass = masterPass;
                    if (string.IsNullOrEmpty(targetPass))
                    {
                        string? prompted = MainWindow.PromptMasterPassphrase(d,
                            "Unlock synced vault",
                            "Enter your vault master passphrase to continue:");
                        if (string.IsNullOrEmpty(prompted)) throw new OperationCanceledException();
                        targetPass = prompted;
                    }
                    int localCount = vault.Data.Entries.Count(e => !e.Deleted && !e.Purged);
                    string choice = PromptVaultConflictChoice(d, localCount);
                    if (choice == "cancel") throw new OperationCanceledException();
                    if (choice == "keep_local")
                    {
                        Status("Replacing cloud vault with this PC's vault…");
                        await vault.RotateVaultIdentityAsync(targetPass);
                        EnsureCurrent();
                        await transport.DeleteVaultSlotAsync(slot, cancellation.Token);
                        EnsureCurrent();
                        vaultId = Guid.Parse(vault.Data.VaultId);
                        remoteVaultId = vaultId;
                        replaceCloudWithLocal = true;
                        changed();
                    }
                    else
                    {
                        bool mergeLocal = choice == "cloud_merge";
                        Status(mergeLocal ? "Backing up local vault and merging your passwords…" : "Backing up local vault and switching to your cloud vault…");
                        var switched = await VaultSession.SwitchToUnifiedCloudVaultAsync(
                            vaultPath, vault, innerSnapshots, targetPass, deviceId, importCurrentLogins: mergeLocal);
                        if (closed || !current()) { switched.Session.Dispose(); throw new OperationCanceledException(); }
                        imported = switched.ImportedEntries;
                        replaceSession(switched.Session);
                        vault = switched.Session;
                        vaultId = Guid.Parse(vault.Data.VaultId);
                    }
                }

                profile?.Clear();
                profile = new CloudProfile
                {
                    OwnerId = signedIn.OwnerId, VaultId = remoteVaultId,
                    VaultSlot = slot, DeviceSlot = Guid.NewGuid(),
                    RecoveryKey = recoveryKey, RefreshToken = signedIn.RefreshToken, Email = addr
                };
                store.WritePending(null);
                store.Save(profile);
                Connected();
                Status("Syncing your unified vault…");
                await RunImmediateSyncAsync(transport);
                string extra = replaceCloudWithLocal
                    ? " Cloud vault was replaced with this PC's vault."
                    : (imported > 0 ? $" {imported} unique login(s) from this PC were merged automatically." : " Previous local vault was backed up automatically.");
                Status($"Synced! All your devices now share the exact same vault.{extra}");
                await Offer2FaSetupIfMissing(signedIn, has2Fa);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                foreach (byte[] inner in innerSnapshots) CryptographicOperations.ZeroMemory(inner);
                foreach (var row in rows) CryptographicOperations.ZeroMemory(row.Blob);
            }
        }
        static string PromptVaultConflictChoice(Window owner, int localCount)
        {
            string selected = "cancel";
            var choice = new FormDialog(owner, "Choose which vault to keep", 500);
            choice.Label($"Your cloud account already has a synced vault from another device, and this PC has a different local vault ({localCount} logins).\n\nChoose which vault should be used on all devices. Your old local vault is always backed up first.");
            choice.Action("Use cloud vault (replace this PC)", () => { selected = "cloud_replace"; choice.Close(); }, true, true);
            choice.Action("Use cloud vault & merge local logins", () => { selected = "cloud_merge"; choice.Close(); }, false, true);
            choice.Action("Keep THIS PC's vault (replace cloud)", () => { selected = "keep_local"; choice.Close(); }, false, true);
            choice.ShowDialog();
            return selected;
        }
        void Connected()
        {
            ClearPage();
            d.Label("Signed in as " + profile!.Email);
            d.Label(profile.LastSyncUtc.Length == 0 ? "Waiting for first sync." : "Last synced: " + profile.LastSyncUtc);
            var auto = new CheckBox { Content = "Sync automatically on this device", IsChecked = profile.AutoSync, Margin = new Thickness(0, 8, 0, 10) };
            auto.Click += (_, _) => { profile.AutoSync = auto.IsChecked == true; store.Save(profile); Status(profile.AutoSync ? "Automatic sync is on." : "Automatic sync is paused on this device."); };
            d.Body.Children.Add(auto);
            d.Body.Children.Add(status);
            Action("Sync now", async () =>
            {
                var signedIn = await Refresh();
                var transport = new SupabaseSnapshotTransport(http, new Uri(CloudProject.Url), CloudProject.PublishableKey, _ => Task.FromResult(signedIn.AccessToken));
                var result = await RunImmediateSyncAsync(transport);
                Status(result.Conflicts > 0
                    ? $"Synced. {result.Conflicts} conflict copies kept."
                    : "Synced · up to date.");
            }, true, inBody: true);
            Action("Two-factor authentication (2FA)", async () =>
            {
                var signedIn = await Refresh();
                CloudMfaDialog.Manage(d, auth, signedIn, profile, store, EnsureCurrent, cancellation.Token);
                Status("Two-factor authentication settings updated.");
            }, inBody: true);
            Action("Sign out", async () =>
            {
                if (MessageBox.Show(d, "Sign out of cloud sync on this PC? Your local passwords remain saved on this computer.", "Sign out", MessageBoxButton.OKCancel) != MessageBoxResult.OK) return;
                try
                {
                    var signedIn = await Refresh();
                    await auth.SignOut(signedIn.AccessToken, cancellation.Token);
                }
                catch (Exception ex) when (ex is VaultException or HttpRequestException or IOException)
                {
                    // Allow signing out cleanly even if the remote session was already revoked.
                }
                EnsureCurrent(); store.Forget(); profile.Clear(); profile = null;
                Setup(); Status("Signed out. Your local vault is unchanged.");
            }, inBody: true);

            // Keep optional privacy, session list, support tickets and legacy recovery tucked out of sight.
            var advanced = new StackPanel { Margin = new Thickness(0, 6, 0, 8) };
            Button AdvancedAction(string label, Func<Task> action)
            {
                var b = Action(label, action, inBody: true);
                d.Body.Children.Remove(b);
                advanced.Children.Add(b);
                return b;
            }
            advanced.Children.Add(new TextBlock
            {
                Text = "Optional privacy-safe analytics (off by default). No vault data, email or device ID is sent.",
                TextWrapping = TextWrapping.Wrap, Foreground = System.Windows.Media.Brushes.Gray, FontSize = 12, Margin = new Thickness(0, 4, 0, 4)
            });
            var analytics = new CheckBox
            {
                Content = "Share privacy-safe app analytics for this cloud account",
                IsChecked = profile.AnalyticsConsent,
                Margin = new Thickness(0, 4, 0, 6)
            };
            advanced.Children.Add(analytics);
            AdvancedAction("Refresh analytics choice", async () =>
            {
                var signedIn = await Refresh();
                var transport = new SupabaseSnapshotTransport(http, new Uri(CloudProject.Url),
                    CloudProject.PublishableKey, _ => Task.FromResult(signedIn.AccessToken));
                bool enabled = await transport.GetAnalyticsConsentAsync(cancellation.Token);
                EnsureCurrent();
                profile.AnalyticsConsent = enabled;
                store.Save(profile);
                analytics.IsChecked = enabled;
                Status(enabled ? "Privacy analytics is enabled for this cloud account." : "Privacy analytics is off.");
            });
            AdvancedAction("Apply analytics choice", async () =>
            {
                bool enabled = analytics.IsChecked == true;
                string message = enabled
                    ? "Opt in to anonymous daily version and sync aggregates? No vault data, email or device ID is sent."
                    : "Opt out and delete this cloud account's stored analytics events now?";
                if (MessageBox.Show(d, message, "Privacy analytics", MessageBoxButton.OKCancel) != MessageBoxResult.OK)
                { analytics.IsChecked = profile.AnalyticsConsent; return; }
                try
                {
                    var signedIn = await Refresh();
                    var transport = new SupabaseSnapshotTransport(http, new Uri(CloudProject.Url),
                        CloudProject.PublishableKey, _ => Task.FromResult(signedIn.AccessToken));
                    await transport.SetAnalyticsConsentAsync(enabled, cancellation.Token);
                    EnsureCurrent();
                    profile.AnalyticsConsent = enabled;
                    store.Save(profile);
                    if (enabled)
                    {
                        string version = typeof(CloudProject).Assembly.GetName().Version?.ToString() ?? "unknown";
                        try { await transport.RecordAnalyticsEventAsync("app_active", "windows", version, null, null, cancellation.Token); }
                        catch { }
                    }
                    Status(enabled ? "Privacy analytics enabled." : "Opted out and deleted analytics events.");
                }
                catch { analytics.IsChecked = profile.AnalyticsConsent; throw; }
            });
            var inventory = new CheckBox
            {
                Content = "Show this Windows app session in my cloud session list",
                IsChecked = profile.DeviceInventoryConsent,
                Margin = new Thickness(0, 10, 0, 6)
            };
            advanced.Children.Add(inventory);
            TextBox? deviceNameBox = null;
            if (getDeviceName != null && saveDeviceName != null)
            {
                deviceNameBox = new TextBox { Text = getDeviceName(), MaxLength = 64, MinHeight = 38, Margin = new Thickness(0, 2, 0, 6) };
                advanced.Children.Add(new TextBlock { Text = "Optional label for this PC", Foreground = System.Windows.Media.Brushes.Gray, FontSize = 12 });
                advanced.Children.Add(deviceNameBox);
            }
            AdvancedAction("Apply session visibility choice", async () =>
            {
                if (deviceNameBox != null && saveDeviceName != null)
                {
                    try { saveDeviceName(DesktopPreferences.NormalizeDeviceName(deviceNameBox.Text)); }
                    catch (ArgumentException ex) { throw new VaultException(ex.Message); }
                }
                bool enabled = inventory.IsChecked == true;
                if (enabled == profile.DeviceInventoryConsent)
                {
                    Status(enabled ? "Session visibility settings saved." : "This signed-in session is not listed.");
                    return;
                }
                if (enabled)
                {
                    profile.DeviceInventoryConsent = true; profile.DeviceInventoryState = "pending";
                    store.Save(profile);
                    Status("Session visibility enabled.");
                    return;
                }
                try
                {
                    var signedIn = await Refresh();
                    var transport = new SupabaseSnapshotTransport(http, new Uri(CloudProject.Url),
                        CloudProject.PublishableKey, _ => Task.FromResult(signedIn.AccessToken));
                    await transport.UnregisterCloudDeviceAsync(cancellation.Token);
                    EnsureCurrent();
                    profile.DeviceInventoryConsent = false; profile.DeviceInventoryState = "";
                    store.Save(profile);
                    Status("Session metadata removed.");
                }
                catch { inventory.IsChecked = true; throw; }
            });
            AdvancedAction("Support tickets", async () =>
            {
                await Refresh();
                SupportTicketDialog.Show(d, http, Refresh, () => !closed && current() && vault.IsOpen, cancellation.Token);
            });
            var code = new TextBox { IsReadOnly = true, MaxLength = 1024, TextWrapping = TextWrapping.Wrap, MinHeight = 64, Margin = new Thickness(0, 6, 0, 6), Visibility = Visibility.Collapsed };
            var qr = new Image { Width = 220, Height = 220, Visibility = Visibility.Collapsed, Margin = new Thickness(0, 6, 0, 6) };
            advanced.Children.Add(code);
            advanced.Children.Add(qr);
            AdvancedAction("Show legacy recovery code / QR", () =>
            {
                code.Text = CloudPairing.Encode(profile); code.Visibility = Visibility.Visible;
                byte[] png = PairingQr.Render(code.Text);
                try { using var stream = new MemoryStream(png); var bitmap = new BitmapImage(); bitmap.BeginInit(); bitmap.CacheOption = BitmapCacheOption.OnLoad; bitmap.StreamSource = stream; bitmap.EndInit(); bitmap.Freeze(); qr.Source = bitmap; qr.Visibility = Visibility.Visible; }
                finally { CryptographicOperations.ZeroMemory(png); }
                copy(code.Text); Status("Recovery code copied (clears in 20 seconds)."); return Task.CompletedTask;
            });
            AdvancedAction("Forget local cloud settings (offline)", () =>
            {
                if (MessageBox.Show(d, "Forget saved cloud settings on this PC? Your local passwords stay safe.", "Forget cloud settings", MessageBoxButton.OKCancel) == MessageBoxResult.OK)
                { store.Forget(); profile!.Clear(); profile = null; Setup(); Status("Local cloud settings forgotten."); }
                return Task.CompletedTask;
            });
            d.Body.Children.Add(new Expander
            {
                Header = "More & privacy options",
                Content = advanced, IsExpanded = false, Margin = new Thickness(0, 12, 0, 8)
            });
            Status("Ready. Your vault stays usable offline.");
        }
        void Setup()
        {
            ClearPage();
            d.Label("Sign in once with your cloud account. Every PC and phone signed into the same account automatically shares the exact same vault.");
            var email = d.Field("Cloud account email", "", 320);
            var password = d.Secret("Cloud account password (16+ characters)");
            var master = d.Secret("Vault master passphrase (for your encrypted cloud vault)");
            d.Body.Children.Add(status);

            var verifyPanel = new StackPanel { Margin = new Thickness(0, 6, 0, 8) };
            verifyPanel.Children.Add(new TextBlock { Text = "Email confirmation code (for new accounts)", Foreground = System.Windows.Media.Brushes.Gray, FontSize = 12, Margin = new Thickness(0, 2, 0, 4) });
            var confirmation = new PasswordBox { MaxLength = 10, MinHeight = 44, Padding = new Thickness(10, 0, 10, 0), Margin = new Thickness(0, 0, 0, 6) };
            verifyPanel.Children.Add(confirmation);
            Button AddToVerify(string label, Func<Task> action)
            {
                var b = Action(label, action, inBody: true);
                d.Body.Children.Remove(b);
                verifyPanel.Children.Add(b);
                return b;
            }
            AddToVerify("Confirm email code", async () =>
            {
                string digits = confirmation.Password.Trim(); confirmation.Clear();
                try { await auth.VerifyEmail(email.Text.Trim(), digits, cancellation.Token); EnsureCurrent(); Status("Email confirmed! Enter your passwords above and click Sign in & sync."); }
                finally { digits = ""; }
            });
            AddToVerify("Resend confirmation email", async () =>
            {
                await auth.ResendConfirmation(email.Text.Trim(), cancellation.Token); EnsureCurrent();
                Status("Confirmation email resent. Check your inbox and Spam.");
            });
            verifyPanel.Children.Add(new TextBlock { Text = "Optional: legacy BVCLOUD1: recovery code (only for old pre-unified vaults)", Foreground = System.Windows.Media.Brushes.Gray, FontSize = 12, Margin = new Thickness(0, 10, 0, 4) });
            var legacyJoin = new PasswordBox { MaxLength = 1024, MinHeight = 44, Padding = new Thickness(10, 0, 10, 0), Margin = new Thickness(0, 0, 0, 6) };
            verifyPanel.Children.Add(legacyJoin);
            AddToVerify("Join with legacy recovery code", async () =>
            {
                string addr = email.Text.Trim(), secret = password.Password, masterPass = master.Password, legacyCode = legacyJoin.Password.Trim();
                password.Clear(); master.Clear(); legacyJoin.Clear();
                try { await SignInAndSyncAccountAsync(addr, secret, masterPass, legacyCode); }
                finally { secret = ""; masterPass = ""; legacyCode = ""; }
            });
            var verifyExpander = new Expander
            {
                Header = "Email confirmation & advanced options",
                Content = verifyPanel, IsExpanded = false, Margin = new Thickness(0, 8, 0, 8)
            };
            d.Body.Children.Add(verifyExpander);

            Action("Sign in & sync", async () =>
            {
                string addr = email.Text.Trim(), secret = password.Password, masterPass = master.Password;
                password.Clear(); master.Clear();
                try { await SignInAndSyncAccountAsync(addr, secret, masterPass); }
                finally { secret = ""; masterPass = ""; }
            }, true);
            Action("Create cloud account", async () =>
            {
                string secret = password.Password; password.Clear();
                try
                {
                    await auth.SignUp(email.Text.Trim(), secret, cancellation.Token);
                    EnsureCurrent();
                    verifyExpander.IsExpanded = true;
                    Status("Account created! Check your email for the confirmation code, enter it below, then click Sign in & sync.");
                }
                finally { secret = ""; }
            });
        }
        d.Closed += (_, _) => { closed = true; cancellation.Cancel(); profile?.Clear(); ClearPage(); };
        try { profile = store.Load(vaultId); if (profile == null) Setup(); else Connected(); }
        catch (Exception ex) when (ex is VaultException or IOException or UnauthorizedAccessException)
        {
            d.Label("Saved cloud settings could not be opened. Your local vault is available.");
            d.Action("Forget damaged cloud settings", () => { store.Forget(); Setup(); });
        }
        try { d.ShowDialog(); }
        finally { cancellation.Cancel(); profile?.Clear(); }
    }
}
