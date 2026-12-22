# Lockvyn optional encrypted cloud sync

Windows **1.13.0** and Android **1.9.0** support automatic encrypted cloud synchronization from **Sync** after one-time account pairing. Local Wi-Fi transfer, encrypted file backups and offline vault use remain independent.

The dedicated project is **Orchid Ledger** in the **New Generation** organization, region `eu-central-1`, reference `ghmbcfqiomggoxgwghjs`. [Open its dashboard](https://supabase.com/dashboard/project/ghmbcfqiomggoxgwghjs). Source contains only the project URL and public publishable key; no administrative or service-role key belongs in either client.

## Connect your devices (simple 1-step Sign in & sync)

1. **First device (Windows or Android):** Open **Sync & Devices → Sign in & sync**. Create and confirm a cloud account with your email and a separate 16+ character cloud password, then tap **Sign in & sync** and confirm your vault master passphrase. Lockvyn immediately prompts you to enable **Two-factor authentication (2FA)** if it is not turned on yet.
2. **Every other Windows PC or Android phone (no device-to-device approval required):**
   - **New device (no local vault yet):** On the lock screen, click **Sign in to cloud vault**, enter your cloud email, cloud password (+ 2FA code if enabled), and your vault master passphrase. Your synced vault downloads and unlocks automatically.
   - **Device with an existing local vault:** Unlock it, open **Sync & Devices → Sign in & sync**, sign in with the same cloud account (+ 2FA), and enter your vault master passphrase. Lockvyn automatically merges into the account's single shared vault; if this device had a different local vault, Lockvyn backs it up locally (`*.before-switch-*.boshavault`), merges any unique active logins so nothing is lost, and switches to the shared account vault automatically.
3. **Always one vault per account:** Every device signed into the same cloud account deterministically targets one canonical `vault_slot` (`SHA-256("BoshaVault.AccountSlot.v2|" + ownerId)` formatted as RFC 4122 v5 UUID) and derives the outer AES-256-GCM key locally via **Argon2id (64 MiB, 3 iterations, 4 lanes)** from `(NFC(masterPassphrase), SHA-256("BoshaVault.CloudOuterKey.v2|" + ownerId)[0..16])`. No master passphrase or derived key ever leaves your device.
4. **Automatic sync & clean UI:** Each Windows PC and phone owns its own encrypted row (`device_slot`); concurrent edits keep reviewable conflict copies and offline edits retry automatically. Secondary options (optional analytics, session list, support tickets, legacy `BVCLOUD1:` recovery code, offline Wi-Fi transfer) stay tucked inside collapsed expanders.

Public signup is enabled, but Supabase's default email sender permits only organization-team addresses and has restrictive rate limits. The owner selected **Brevo**; its SMTP connection and delivered-message acceptance remain pending before distributing email-based signup to friends. Friends must not be added as Supabase organization members. Confirmation remains enabled. See [Supabase SMTP documentation](https://supabase.com/docs/guides/auth/auth-smtp). Signup and confirmation-resend requests use an S256 PKCE challenge, so the confirmation redirect does not carry access/refresh tokens; the app signs in separately with the password after confirmation. The app also accepts signup confirmation codes. The prepared Lockvyn email template and exact Brevo setup are documented in [CLOUD-ACCOUNT-SETUP.md](CLOUD-ACCOUNT-SETUP.md).

## Encryption and settings

The existing `.boshavault` file is already encrypted. A device additionally seals the **entire file** with AES-256-GCM under a 256-bit outer cloud key derived locally via Argon2id from the account owner ID and your NFC-normalized master passphrase (or a legacy random `BVCLOUD1:` recovery key). Outer AAD binds format version, cloud space and device slot. Supabase receives only outer ciphertext, its checksum and opaque identifiers. Account email, network/access metadata, file sizes and upload times remain observable.

Each device writes its own row. Owner-scoped RLS checks `auth.uid() = owner_id` for SELECT, INSERT, UPDATE and DELETE, including UPDATE's `WITH CHECK`; anonymous table access is denied. A restrictive MFA policy additionally requires AAL2 for accounts with any verified factor, using live Auth factors rather than user-editable metadata. SHA-256 detects transport corruption; AES-GCM authentication determines whether the file is accepted. Server timestamps are status metadata, not security counters.

Windows saves refresh tokens and the recovery key using **DPAPI CurrentUser** in `cloud-profile.dpapi`. Android uses app-private `cloud-settings.enc`, protected by an **Android Keystore AES-GCM key**; platform backups are disabled. Access tokens are transient. Rotated refresh tokens are saved before the next network request. These protections cannot prevent compromised apps/OS accounts from using their device's keys, and managed strings cannot be guaranteed erased from memory.

Every downloaded outer snapshot and inner vault is validated before one atomic local merge. A malformed, wrong-key, wrong-vault or mismatched-epoch batch changes no local file. If upload fails after a successful merge, the merged local file remains; retrying uploads its current state. Cloud outage, TLS failure, quota or expired sign-in never prevents offline vault access.

## Passphrase changes and disconnecting

Changing the master passphrase rotates the inner vault key. Lockvyn refuses cloud snapshots from another key epoch. Merge **all devices** over local Wi-Fi or encrypted backups using the incoming passphrase first. Then disconnect cloud on both devices, start a **new cloud vault** on one, and join it on the other with the new code. Old cloud rows remain in their old space and do not block the new one. Preserve an encrypted backup and old code if you still need those snapshots.

**Disconnect this device** revokes this Auth session's refresh token and deletes local cloud settings. Already issued access tokens follow their normal expiration. **Forget local cloud settings (offline)** deletes settings only and cannot revoke the server session. Both actions retain local vault files and cloud snapshots.

Optional TOTP 2FA is available in **Cloud account security · 2FA**. See [account setup](CLOUD-ACCOUNT-SETUP.md) for enrollment, pending setup, sign-in and removal. Remote per-device management, mandatory MFA for every user, automatic key redistribution and cloud account-password recovery UI are not implemented. Losing the recovery code can make existing cloud snapshots inaccessible without affecting local files. Starting a new space creates a fresh cloud key, but cannot erase copies already downloaded by a lost device. Project administrators can delete or roll back ciphertext; revision vectors preserve known local edits, but there is no independent server-history freshness checkpoint or availability guarantee.

## Limits and verification

- Up to **2,000,000 bytes** per inner snapshot; larger vaults are refused without truncation. Download is capped at 64 rows and 16 MB total response; Auth responses at 64 KiB, except TOTP enrollment at 512 KiB because Auth includes an SVG; clients ignore that SVG and generate the QR locally.
- `supabase/migrations/20261009182200_opaque_device_snapshots.sql` is deployed to Orchid Ledger. Security advisors returned no findings at validation time.
- `supabase/tests/owner_isolation.sql` covers transactional owner CRUD, cross-owner read/mutation rejection, absent identity, anonymous privileges and server timestamps, then rolls back all fixtures.
- Temporary synthetic users exercised real Auth and the Data API: encrypted upload/download, cross-owner SELECT/INSERT/UPDATE/DELETE, anonymous/invalid-JWT rejection, refresh rotation and sign-out. All test users and snapshots were deleted afterward.
- .NET and Java tests verify shared envelope/connection-code formats, tampering, identity binding and non-destructive batch merge. CI also runs Windows DPAPI checks and builds both clients.

Native Windows/Android UI, Android Keystore lifecycle, email confirmation, cancellation/backgrounding and actual two-device cloud edits still require acceptance testing. Successful automated checks are not an independent security audit. See [validation record](VALIDATION.md) and [security model](SECURITY.md).

Run `dotnet run --project src/BoshaVault.Tests -c Release -- --cloud-tests`. Native DPAPI checks use `--cloud-store-tests` on Windows. The CI `cloud-interop` job creates fake fixtures, runs `tools/CloudInteropTest.java`, and verifies Java ciphertext in .NET. Opt-in `--cloud-live-tests` takes a private configuration file for two temporary confirmed Auth users; it is excluded from normal CI and must never use personal vaults.

## Public email signup rollout

The signup, **Resend confirmation email**, and **Confirm email code** actions are ready, with a [prepared Lockvyn confirmation template](../supabase/templates/confirmation.html). The remaining deployment task is transactional email delivery:

1. Add and verify a **Lockvyn** sender in Brevo; authenticate an owned domain for the commercial sending address. See [the Brevo guide](CLOUD-ACCOUNT-SETUP.md) for initial testing with a free sender address and its rewriting limits.
2. In the project dashboard, open Authentication → Email → SMTP settings. Use `smtp-relay.brevo.com`, port `587`, the **SMTP login** shown in Brevo, and a dedicated **SMTP key**. Set the sender to the exact verified Brevo email and the name to **Lockvyn**. Keep the credential in server settings; never add it to either client or this repository.
3. Keep email confirmation enabled and review Auth email rate limits against the provider's quota. Apply the prepared code template in Confirm sign up; its `{{ .Token }}` works inside the app without a redirect website. If keeping confirmation links, use an owned HTTPS destination. The app signs in separately after verification.
4. Test signup, confirmation, resend, sign-in and independent user isolation with explicitly authorized test recipients before public distribution. The automated suites do not send real emails.

Email delivery configuration is not completed by adding a public key to the app. Brevo's SMTP key belongs only in Supabase's server-side SMTP configuration; its API key or account password is not the SMTP credential.

The cloud account has a separate password from the vault master passphrase. Cloud account recovery does not recover a forgotten vault passphrase. A forgotten vault passphrase cannot be recovered from the cloud. Keep an encrypted offline backup; see [VAULT-UX.md](VAULT-UX.md).
