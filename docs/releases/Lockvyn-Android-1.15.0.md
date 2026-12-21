# Lockvyn Android 1.15.0 — Approve any device and full multi-device sync

## New
- **Approve any new PC or phone from Android:** Any connected Android phone can now open **Sync & Devices → Add new device · PC or phone** to approve a new Windows PC or another Android phone using the two-minute ECDH + six-digit verification flow (with local QR and optional copyable temporary `BVPAIR2:` code).
- **Connect without scanning a QR code:** Choosing **Connect to another device · PC or phone** on Android now automatically detects a waiting **Add new device** session on your other PC or phone after sign-in, while keeping **Scan temporary QR instead** available as an option.
- **Complete latest vault on first restore:** Connecting a new Android phone now downloads and atomically merges encrypted snapshots from **all** synced devices immediately on first unlock.
- **Simultaneous multi-device sync:** Keep multiple Windows PCs and Android phones signed into the same encrypted cloud account at the same time.

## Safety
- End-to-end encryption, permanent signing identity (`com.lockvyn.app`), Android Autofill matching, and biometric Keystore protections are unchanged.
- Six-digit ECDH P-256 verification on both screens is required before any encrypted pairing payload is released; legacy `BVCLOUD1:` recovery remains available when all other devices are offline.
- **Do not install a temporary-key CI APK over an existing Lockvyn installation.** Update through the in-app updater or the official permanently signed `Lockvyn-Android.apk` from this release. Never uninstall a real password vault to resolve a signing mismatch.

## Updating safely
1. Export and verify an encrypted backup before upgrading.
2. Open Lockvyn Android → **Settings → Check for app updates** (or **Check for app updates** on the lock screen) to download and install `1.15.0` (with smaller verified `LVD1` binary delta patches when compatible).
