# Lockvyn Windows 1.22.0 — Multi-PC sync and any-device pairing

## New
- **Use Lockvyn on multiple Windows PCs at the same time:** Keep Lockvyn signed into the same encrypted cloud account across multiple Windows PCs and Android phones simultaneously. Each device keeps its own encrypted snapshot row and merges changes automatically.
- **Easy PC-to-PC and phone-to-PC approval pairing:** On any already connected Windows PC or Android phone, open **Sync & Devices → Add new device · PC or phone**. On a new Windows PC, choose **Connect to another device or cloud** and sign in — it automatically finds the waiting session (no QR scan or permanent recovery code copy needed), displays six matching verification digits, and connects after you approve.
- **Complete vault on first restore:** Connecting a new Windows PC now downloads and atomically merges snapshots from **all** synced devices immediately on first unlock.
- **Faster sync after edits:** Adding, editing, deleting, reviewing, importing, or saving a login from the browser now triggers an immediate cloud sync check.
- **Optional PC name:** When cloud session visibility is enabled, you can set a short optional label (such as `Work Laptop` or `Home PC`) to tell your Windows sessions apart.
- **Optional temporary pairing code copy:** **Add new device** now includes a copyable two-minute `BVPAIR2:` public-key code alongside the QR when more than one pairing window is open.

## Security and compatibility
- End-to-end vault encryption (Argon2id + AES-256-GCM), outer cloud snapshot encryption, and zero-knowledge boundaries are unchanged.
- Permanent `BVCLOUD1:` recovery codes remain hidden inside the collapsible offline-fallback section and are never sent unencrypted through the pairing relay.
- Six-digit ECDH P-256 SAS verification is required on both devices before releasing any encrypted pairing payload.
- No master passphrase, vault format, or cloud database migration is required.

## Updating safely
1. Keep a verified encrypted vault backup. Do not uninstall the current app or delete its data to upgrade.
2. Open Lockvyn Windows and use **Check for updates** to download and apply the verified `1.22.0` update (delta package used when compatible, with automatic verified full-package fallback).
3. If you use the unpacked Chrome/Edge extension, reload it on `chrome://extensions` or `edge://extensions` after updating.
