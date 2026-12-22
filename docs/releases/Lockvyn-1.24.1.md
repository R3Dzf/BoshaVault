# Lockvyn Windows 1.24.1 — Vault choice on sync & automatic backup recovery

## Highlights
- **Never silently merge the wrong device's vault:** When **Sign in & sync** detects a different vault in your cloud account, Lockvyn now asks you to choose between:
  1. **Use cloud vault (replace this PC)** — makes this PC an exact copy of your cloud vault (backing up the old local vault first).
  2. **Use cloud vault & merge local logins** — combines unique local logins into your cloud vault.
  3. **Keep THIS PC's vault (replace cloud)** — rotates the vault identity, clears old cloud snapshots, and uploads only this PC's vault.
- **Recover automatic local backup:** Added **Backup & Restore → Recover automatic local backup** to restore any automatically saved pre-sync or pre-switch backup directly in-app.

## Updating safely
Open Lockvyn Windows → **Settings → Check for updates** to apply the verified delta update automatically, or run `Lockvyn-win-Setup.exe` from this release in-place.
