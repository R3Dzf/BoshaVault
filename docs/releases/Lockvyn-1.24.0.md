# Lockvyn Windows 1.24.0 — Simple 1-step Sign in & sync + 2FA & clean UI

## Highlights
- **1-step Sign in & sync (no device-to-device approval required):** Every PC and phone signed into the same cloud account automatically shares the exact same encrypted vault using a deterministic zero-knowledge account slot and local Argon2id (64 MiB) outer key derivation — no QR codes, no 6-digit approval waiting screens, and no manual recovery codes.
- **Direct lock-screen restore:** Click **Sign in to cloud vault** on any new Windows PC, enter your cloud email, cloud password (+ 2FA), and vault master passphrase to download and unlock your synced vault directly.
- **2FA setup prompt:** New cloud accounts without 2FA are immediately offered 1-click **Enable 2FA now**, and **Two-factor authentication (2FA)** stays front-and-center in Cloud Sync.
- **Uncluttered Sync UI:** Cloud Sync shows only your signed-in account, automatic sync toggle, **Sync now**, **Two-factor authentication (2FA)**, and **Sign out**. Optional analytics, session inventory, support tickets, legacy recovery code, and offline Wi-Fi transfer are neatly tucked inside collapsed expanders.
- **Live sync fix:** Gracefully falls back when the optional `lockvyn_cloud_sync_status` RPC returns HTTP `404`, fixing rejected sync requests.

## Updating safely
1. Keep a verified encrypted vault backup. Do not uninstall the current app or delete its data to upgrade.
2. Open Lockvyn Windows → **Settings → Check for updates** to apply the verified delta update automatically, or run `Lockvyn-win-Setup.exe` from this release in-place.
