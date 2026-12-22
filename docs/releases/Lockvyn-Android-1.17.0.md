# Lockvyn Android 1.17.0 — Simple 1-step Sign in & sync + 2FA & clean UI

## Highlights
- **1-step Sign in & sync (no device-to-device approval required):** Every phone and Windows PC signed into the same cloud account automatically shares the exact same encrypted vault using a deterministic zero-knowledge account slot and local Argon2id (64 MiB) outer key derivation — no QR codes, no 6-digit approval waiting screens, and no manual recovery codes.
- **Direct lock-screen restore:** Tap **Sign in to cloud vault** on any new Android phone, enter your cloud email, cloud password (+ 2FA), and vault master passphrase to download and unlock your synced vault directly.
- **2FA setup prompt:** New cloud accounts without 2FA are immediately offered 1-click **Enable 2FA now**, and **Two-factor authentication (2FA)** stays front-and-center in Cloud Sync.
- **Uncluttered Sync UI:** Cloud Sync shows only your signed-in account, automatic sync toggle, **Sync now**, **Two-factor authentication (2FA)**, and **Sign out**. Optional analytics, session list, support tickets, legacy recovery code, and offline Wi-Fi transfer are neatly tucked inside collapsed expanders.
- **Fixes:** Resolved HTTP `404` `lockvyn_cloud_sync_status` sync rejection, prevented mid-form inactivity auto-lock inside dialogs, and removed Android 9–12 incompatible `String.isBlank()` calls.

## Updating safely
1. Export and verify an encrypted backup before upgrading.
2. Open Lockvyn Android → **Settings → Software updates** (or **Check for app updates** on the lock screen) to apply the verified `LVD1` delta update automatically, or install `Lockvyn-Android.apk` from this release directly over your existing app.
