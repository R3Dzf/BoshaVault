# Lockvyn Windows 1.23.0 — One unified cloud vault per account

## New
- **One cloud vault per account:** Clicking **Start a new cloud vault** now checks whether your signed-in account already has a synced cloud vault on another PC or phone and prevents accidentally creating a second separate vault with different passwords.
- **Automatic split-vault detection:** If two devices on the same cloud account were previously connected to separate vault slots, Lockvyn now shows a clear warning (`⚠ Multiple vaults on account · open Sync to unify`) instead of reporting up to date.
- **1-click safe unification (`Unify with my other device's vault`):** Inside **Sync & Devices → Cloud Sync**, unify any split Windows PC with your primary vault using the six-digit approval screen:
  - Saves a timestamped encrypted backup of your previous local vault (`*.before-switch-*.boshavault`) first.
  - Downloads and merges all snapshots from your primary cloud vault.
  - Automatically imports any unique active logins and custom folders that existed only on this PC without duplicating identical entries.
  - Cleans up this PC's old orphaned split snapshot row and immediately syncs so every device shares the exact same passwords.

## Security and compatibility
- End-to-end vault encryption (Argon2id + AES-256-GCM), outer cloud snapshot encryption, and zero-knowledge boundaries are unchanged.
- No master passphrase, vault format, or cloud database migration is required.

## Updating safely
1. Keep a verified encrypted vault backup. Do not uninstall the current app or delete its data to upgrade.
2. Open Lockvyn Windows and use **Check for updates** to download and apply `1.23.0` (verified delta package when compatible, with automatic full-package fallback).
3. If your PC previously had different passwords from your phone on the same account, open **Sync & Devices → Cloud Sync → Unify with my other device's vault** after updating.
