# Lockvyn Android 1.16.0 — One unified cloud vault per account

## New
- **One cloud vault per account:** Starting a new cloud vault now checks whether your signed-in account already has a synced vault on another PC or phone and blocks accidental creation of a second separate vault.
- **Automatic split-vault detection:** Sync now warns clearly (`⚠ Multiple vaults on account · open Sync to unify`) if another separate cloud vault exists on the same account instead of reporting synced up to date.
- **1-click safe unification (`Unify with another device's vault`):** Inside **Sync → Cloud Sync**, unify a split phone with your primary vault via six-digit device approval:
  - Creates a timestamped encrypted backup of the old local vault (`vault.before-switch-*.boshavault`) first.
  - Merges all snapshots from the primary vault plus any unique active logins and folders from this phone without duplicates.
  - Cleans up this phone's old orphaned split cloud snapshot and syncs immediately so every PC and phone shares the exact same passwords.

## Safety
- End-to-end encryption, permanent signing identity (`com.lockvyn.app`), Android Autofill matching, and biometric Keystore protections are unchanged.
- **Do not install a temporary-key CI APK over an existing Lockvyn installation.** Update through the in-app updater or the official permanently signed `Lockvyn-Android.apk` from this release.

## Updating safely
1. Export and verify an encrypted backup before upgrading.
2. Open Lockvyn Android → **Settings → Check for app updates** (or **Check for app updates** on the lock screen) to download and install `1.16.0` (verified `LVD1` binary delta patch when compatible).
