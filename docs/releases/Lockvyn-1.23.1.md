# Lockvyn Windows 1.23.1 — Reliable in-app updates

## Fixes
- **In-app updater fallback:** When the optional Supabase `lockvyn-admin/release-policy` endpoint is not deployed (`HTTP 404`) or temporarily unavailable (`HTTP 503`), **Check for updates** now gracefully falls back to the official GitHub releases feed instead of failing, while continuing to enforce active `200 OK` rollout policies when deployed.
- Includes everything from `1.23.0`: one unified cloud vault per account, automatic split-vault detection, and 1-click safe unification (`Unify with my other device's vault`).

## Updating safely
1. Keep a verified encrypted vault backup. Do not uninstall the current app or delete its data to upgrade.
2. Download and run `Lockvyn-win-Setup.exe` from this release once to upgrade in-place (your vault and settings remain intact); future updates from `1.23.1` onward can be applied directly via **Check for updates** inside the app.
