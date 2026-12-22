# Lockvyn Android 1.16.2 — Fix Cloud Sync screen crash when connected

## Fixes
- **Fixed Cloud Sync crash when already connected:** Removed a duplicate `addView(analytics)` call in `MainActivity.cloud()` that threw `IllegalStateException` immediately when tapping **Cloud Sync · status & sync now** on an already-connected Android device.
- **Emulator regression test:** Added a real Android 35 emulator check covering the connected **Cloud Sync** dialog (**Sync now** and **Unify with another device's vault**).

## Updating safely
1. Export and verify an encrypted backup before upgrading.
2. Open Lockvyn Android → **Settings → Software updates** (or **Check for app updates** on the lock screen) to download and install `1.16.2` via a verified `LVD1` delta patch, or install `Lockvyn-Android.apk` from this release directly over your existing app.
