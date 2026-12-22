# Lockvyn Android 1.17.1 — Recover automatic backup & vault choice on sync

## Highlights
- **Recover automatic local backup (1-tap restore & replace cloud):** Added **Backup → Recover automatic local backup** so you can inspect and restore any automatically saved pre-sync (`Before last sync`) or pre-switch (`Before vault switch`) encrypted backup on your phone, and optionally replace the cloud vault with it (rotating the vault identity so stale devices cannot push old passwords back).
- **Never silently merge the wrong device's vault:** When **Sign in & sync** detects a different vault in your cloud account, Lockvyn now asks you to choose between:
  1. **Use cloud vault (replace this phone)**
  2. **Use cloud vault & merge local logins**
  3. **Keep THIS phone's vault (replace cloud)**

## Updating safely
Open Lockvyn Android → **Settings → Software updates** (or **Check for app updates** on the lock screen) to apply the verified `LVD1` delta update automatically, or install `Lockvyn-Android.apk` from this release over your existing app (do not uninstall).
