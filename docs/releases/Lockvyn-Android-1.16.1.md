# Lockvyn Android 1.16.1 — Reliable in-app updates

## Fixes
- **In-app updater fallback:** When the optional Supabase `lockvyn-admin/release-policy` endpoint is not deployed (`HTTP 404`) or temporarily unavailable (`HTTP 503`), **Software updates** now gracefully falls back to the official permanently signed GitHub releases feed instead of failing, while continuing to enforce active `200 OK` rollout policies when deployed.
- Includes everything from `1.16.0`: one unified cloud vault per account, automatic split-vault detection, and 1-click safe unification (`Unify with another device's vault`).

## Updating safely
1. Export and verify an encrypted backup before upgrading.
2. Install the officially signed `Lockvyn-Android.apk` from this release over your existing app (do not uninstall); future updates from `1.16.1` onward work directly via **Settings → Software updates** with verified `LVD1` delta patches.
