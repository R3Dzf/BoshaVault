using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using BoshaVault.Core;

namespace BoshaVault.Windows;

/// <summary>Explicit approval screen: never display or copy the recovery key.</summary>
internal static class DevicePairingWindow
{
    public static async Task Show(MainWindow owner, CloudProfile profile, SupabaseCloudAccount.Session signedIn,
        CancellationToken outer, Action<string>? copy = null)
    {
        profile.Validate(profile.VaultId);
        if (profile.OwnerId != signedIn.OwnerId) throw new VaultException("Cloud account changed. Sign in again.");
        using var ecdh = new DevicePairing();
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        { Timeout = TimeSpan.FromSeconds(15) };
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(outer);
        var relay = new DevicePairingTransport(http, signedIn.AccessToken);
        await relay.Create(ecdh, profile.OwnerId, cancel.Token);

        var d = new FormDialog(owner, "Add a device · secure pairing", 500);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Text = "Waiting for your other PC or phone…", Margin = new Thickness(0, 8, 0, 10) };
        d.Label("• Another Windows PC: choose Connect to another PC or cloud and sign in — it finds this window automatically.\n• Android phone: choose Connect to my PC and scan this temporary QR.\nBoth devices can stay signed in at the same time on any network.");
        var qr = new Image { Width = 228, Height = 228, Margin = new Thickness(0, 8, 0, 8) };
        string invitation = ecdh.Invitation();
        byte[] png = PairingQr.Render(invitation);
        try
        {
            using var stream = new MemoryStream(png);
            var bmp = new BitmapImage();
            bmp.BeginInit(); bmp.CacheOption = BitmapCacheOption.OnLoad; bmp.StreamSource = stream; bmp.EndInit(); bmp.Freeze();
            qr.Source = bmp;
        }
        finally { CryptographicOperations.ZeroMemory(png); }
        d.Body.Children.Add(qr);
        Button? copyCodeButton = null;
        if (copy != null)
        {
            copyCodeButton = d.Action("Copy temporary pairing code (optional)", () =>
            {
                copy(invitation);
                status.Text = "Temporary two-minute pairing code copied (no recovery key included). Clipboard clears in 20 seconds.";
            }, false, inBody: true);
        }
        d.Label("This QR and code contain only a temporary public key — NOT your permanent vault recovery key. Expires in two minutes.");
        var sas = new TextBlock { FontSize = 28, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 7, 0, 9), Text = "••• •••", TextAlignment = TextAlignment.Center };
        d.Body.Children.Add(sas);
        var confirm = new CheckBox { Content = "I checked that all six digits match the number on my other device.", IsChecked = false, Margin = new Thickness(0, 0, 0, 10) };
        d.Body.Children.Add(confirm);
        d.Body.Children.Add(status);
        string? joined = null;
        bool closed = false, approved = false, polling = false;
        Button? approve = null;
        void HideInviteControls()
        {
            qr.Visibility = Visibility.Collapsed;
            if (copyCodeButton != null) copyCodeButton.Visibility = Visibility.Collapsed;
        }
        approve = d.Action("Approve this device", async () =>
        {
            if (approved || joined == null) return;
            if (confirm.IsChecked != true)
            {
                status.Text = "Compare both displayed numbers before approving. Never approve a mismatched code.";
                return;
            }
            approve!.IsEnabled = false;
            try
            {
                var fresh = await relay.Read(ecdh.SessionId, cancel.Token);
                if (fresh?.OwnerId != profile.OwnerId || fresh.InitiatorKey != ecdh.PublicKey ||
                    fresh.State != "requested" || fresh.JoinerKey != joined)
                    throw new VaultException("The pairing request changed. Restart pairing.");
                string payload = ecdh.SealPairing(CloudPairing.Encode(profile), joined);
                await relay.Approve(ecdh, profile.OwnerId, joined, payload, cancel.Token);
                approved = true;
                HideInviteControls();
                status.Text = "Approved. Waiting for your other device to decrypt and finish pairing…";
            }
            catch (Exception ex) when (ex is VaultException or HttpRequestException or IOException or CryptographicException or OperationCanceledException)
            { status.Text = ex is VaultException ? ex.Message : "Connection failed. Restart secure pairing."; }
        }, true);
        approve.IsEnabled = false;

        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        timer.Tick += async (_, _) =>
        {
            if (closed || polling) return;
            if (DateTimeOffset.UtcNow >= ecdh.ExpiresAt)
            {
                timer.Stop(); approve.IsEnabled = false; HideInviteControls();
                status.Text = approved ? "Pairing window expired. Check your other device for completion." : "Pairing expired. Close and choose Add new device again.";
                return;
            }
            polling = true;
            try
            {
                var row = await relay.Read(ecdh.SessionId, cancel.Token);
                if (closed) return;
                if (row?.OwnerId != profile.OwnerId || row.InitiatorKey != ecdh.PublicKey)
                    throw new VaultException("Pairing was cancelled or does not match your account.");
                if (row.State == "requested" && !approved)
                {
                    if (joined != null && joined != row.JoinerKey)
                        throw new VaultException("The requesting device changed. Restart pairing.");
                    joined = row.JoinerKey;
                    sas.Text = string.Format("{0} {1}", ecdh.SecurityCode(joined!, ecdh.PublicKey)[..3],
                        ecdh.SecurityCode(joined!, ecdh.PublicKey)[3..]);
                    approve.IsEnabled = true;
                    status.Text = "Compare these six digits with your other device. Approve ONLY when they match.";
                }
                else if (row.State == "completed")
                {
                    timer.Stop(); status.Text = "Device connected! Both devices can now sync encrypted changes at the same time.";
                    approve.IsEnabled = false; HideInviteControls();
                }
                else if (row.State == "cancelled")
                {
                    timer.Stop(); approve.IsEnabled = false; status.Text = "Pairing cancelled.";
                }
            }
            catch (Exception ex) when (ex is VaultException or HttpRequestException or IOException or OperationCanceledException)
            { if (!closed) { timer.Stop(); approve.IsEnabled = false; status.Text = ex is VaultException ? ex.Message : "Could not reach pairing relay."; } }
            finally { polling = false; }
        };
        d.Closed += (_, _) => { closed = true; timer.Stop(); cancel.Cancel(); qr.Source = null; };
        try { timer.Start(); d.ShowDialog(); }
        finally
        {
            timer.Stop();
            if (!approved)
            {
                try
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await relay.Cancel(ecdh.SessionId, cleanup.Token);
                }
                catch (Exception) { /* server expiry prevents reuse if the network is unavailable */ }
            }
        }
    }
}
