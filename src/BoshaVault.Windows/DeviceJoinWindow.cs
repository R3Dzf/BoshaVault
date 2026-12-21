using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using BoshaVault.Core;

namespace BoshaVault.Windows;

/// <summary>
/// Joiner-side PC-to-PC pairing flow over existing owner-scoped RLS relay.
/// Finds the waiting "Add a device" session on another PC automatically (or accepts a
/// temporary BVPAIR2: code), verifies six ECDH SAS digits on both screens, and decrypts
/// the cloud pairing key without ever exposing a permanent recovery key to the relay.
/// </summary>
internal static class DeviceJoinWindow
{
    public static CloudPairing? Show(Window owner, HttpClient http, SupabaseCloudAccount.Session signedIn,
        Guid expectedVaultId, Func<bool> current, CancellationToken outer)
    {
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(outer);
        var relay = new DevicePairingTransport(http, signedIn.AccessToken);
        var d = new FormDialog(owner, "Connect to another device", 500);
        d.Label("1. On ANY already connected PC or Android phone, open Sync & Devices → Add new device.");
        d.Label("2. Click Find waiting device below. No QR scan or recovery key copy is needed.");
        d.Label("3. Compare the six digits shown on both screens, then tap Approve on your other device.");

        var manualCode = new TextBox { MaxLength = 1024, Margin = new Thickness(0, 6, 0, 6) };
        var manualPanel = new StackPanel { Margin = new Thickness(0, 4, 0, 8) };
        manualPanel.Children.Add(new TextBlock
        {
            Text = "Optional: paste a temporary BVPAIR2: code from your other PC or phone if more than one pairing window is open.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 4)
        });
        manualPanel.Children.Add(manualCode);
        d.Body.Children.Add(new Expander
        {
            Header = "Or paste a temporary pairing code (optional)",
            Content = manualPanel, IsExpanded = false, Margin = new Thickness(0, 6, 0, 10)
        });

        var sas = new TextBlock
        {
            FontSize = 28, FontWeight = FontWeights.Bold,
            Margin = new Thickness(0, 8, 0, 8), Text = "••• •••", TextAlignment = TextAlignment.Center
        };
        d.Body.Children.Add(sas);
        var status = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Text = "Ready. Open Add new device on your other PC or phone, then click Find waiting device.",
            Margin = new Thickness(0, 4, 0, 10)
        };
        d.Body.Children.Add(status);

        DevicePairing? joiner = null;
        string initiatorKey = "";
        CloudPairing? result = null;
        bool closed = false, busy = false, polling = false;
        Button? connectButton = null;

        void CleanupJoiner()
        {
            joiner?.Dispose();
            joiner = null;
            initiatorKey = "";
        }

        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        timer.Tick += async (_, _) =>
        {
            if (closed || polling || joiner == null) return;
            if (!current()) { timer.Stop(); d.Close(); return; }
            if (DateTimeOffset.UtcNow >= joiner.ExpiresAt)
            {
                timer.Stop();
                CleanupJoiner();
                sas.Text = "••• •••";
                if (connectButton != null) connectButton.IsEnabled = true;
                status.Text = "Pairing window expired. Open Add new device on your other PC or phone and try again.";
                return;
            }
            polling = true;
            try
            {
                var row = await relay.Read(joiner.SessionId, cancel.Token);
                if (closed || joiner == null) return;
                if (row == null || row.OwnerId != signedIn.OwnerId || row.InitiatorKey != initiatorKey)
                    throw new VaultException("Pairing was cancelled or expired on your other device.");
                if (row.State == "cancelled")
                    throw new VaultException("Pairing was cancelled on your other device.");
                if (row.State == "approved")
                {
                    if (row.JoinerKey != joiner.PublicKey || string.IsNullOrEmpty(row.Ciphertext))
                        throw new VaultException("Pairing response did not match this computer. Start over.");
                    string rawPairing = joiner.OpenPairing(row.Ciphertext, initiatorKey);
                    CloudPairing decoded;
                    try { decoded = CloudPairing.Decode(rawPairing, expectedVaultId, signedIn.OwnerId); }
                    finally { rawPairing = ""; }
                    try { await relay.Complete(joiner, signedIn.OwnerId, initiatorKey, cancel.Token); }
                    catch (Exception) { /* Decrypted pairing is already authenticated; expiry cleans up the relay row. */ }
                    timer.Stop();
                    result = decoded;
                    CleanupJoiner();
                    status.Text = "Approved! Finishing setup on this computer…";
                    d.Close();
                }
            }
            catch (OperationCanceledException) { timer.Stop(); }
            catch (Exception ex) when (ex is VaultException or HttpRequestException or IOException or CryptographicException)
            {
                timer.Stop();
                CleanupJoiner();
                sas.Text = "••• •••";
                if (!closed)
                {
                    if (connectButton != null) connectButton.IsEnabled = true;
                    status.Text = ex is VaultException ? ex.Message : "Could not reach pairing relay. Try again.";
                }
            }
            finally { polling = false; }
        };

        connectButton = d.Action("Find waiting device", async () =>
        {
            if (busy || closed) return;
            busy = true;
            connectButton!.IsEnabled = false;
            try
            {
                if (!current()) throw new OperationCanceledException();
                timer.Stop();
                CleanupJoiner();
                string pasted = manualCode.Text.Trim();
                Guid sessionId;
                DateTimeOffset expiry;
                string hostKey;
                if (pasted.Length > 0)
                {
                    status.Text = "Checking temporary pairing code…";
                    (sessionId, expiry, hostKey) = DevicePairing.ParseInvitation(pasted);
                    var row = await relay.Read(sessionId, cancel.Token);
                    if (row == null || row.OwnerId != signedIn.OwnerId || row.InitiatorKey != hostKey || row.State != "waiting")
                        throw new VaultException("That pairing session is no longer waiting. Start Add new device again on your other PC or phone.");
                }
                else
                {
                    status.Text = "Looking for your waiting PC or phone…";
                    var waiting = await relay.ListWaiting(signedIn.OwnerId, cancel.Token);
                    if (waiting.Count == 0)
                        throw new VaultException("No waiting device found. On your other PC or phone open Sync & Devices → Add new device, then click Find waiting device again.");
                    if (waiting.Count > 1)
                        throw new VaultException("More than one Add new device window is open on your account. Close the extra one or paste its temporary pairing code above.");
                    var chosen = waiting[0];
                    sessionId = chosen.SessionId;
                    expiry = chosen.Expires;
                    hostKey = chosen.InitiatorKey;
                }
                if (!current() || closed) throw new OperationCanceledException();
                joiner = DevicePairing.ForJoin(sessionId, expiry, hostKey);
                initiatorKey = hostKey;
                await relay.Request(joiner, signedIn.OwnerId, hostKey, cancel.Token);
                if (!current() || closed) throw new OperationCanceledException();
                string digits = joiner.SecurityCode(hostKey, hostKey);
                sas.Text = $"{digits[..3]} {digits[3..]}";
                manualCode.Clear();
                status.Text = "Compare these six digits with your other PC or phone, then tap Approve there. Waiting…";
                timer.Start();
            }
            catch (OperationCanceledException)
            {
                CleanupJoiner();
                if (!closed) { connectButton.IsEnabled = true; status.Text = "Pairing cancelled."; }
            }
            catch (Exception ex) when (ex is VaultException or HttpRequestException or IOException or CryptographicException)
            {
                CleanupJoiner();
                sas.Text = "••• •••";
                if (!closed)
                {
                    connectButton.IsEnabled = true;
                    status.Text = ex is VaultException ? ex.Message : "Could not reach the pairing relay. Check Internet and try again.";
                }
            }
            finally { busy = false; }
        }, true);
        d.Action("Cancel", d.Close);
        d.Closed += (_, _) =>
        {
            closed = true;
            timer.Stop();
            cancel.Cancel();
            manualCode.Clear();
            CleanupJoiner();
        };
        d.ShowDialog();
        return result;
    }
}
