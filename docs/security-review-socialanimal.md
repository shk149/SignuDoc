# Security Review: SignuDoc Fork for Social Animal

**Date:** 8 December 2026
**Reviewer:** Engineering (Phase 0 Security Review)
**Target repository:** `shk149/SignuDoc` (forked from `NYLLON-SOFTWARE/signudoc`, version `0.9.9`, MIT licence preserved)
**Intended use:** Client agreements (service agreements, SOWs, NDAs, change orders) and employee/contractor HR documents (offer letters, employment/contractor agreements, NDAs, IP assignments, policy acknowledgements) for MR. XYZ LTD trading as Social Animal.

---

## 1. Executive Summary

Overall, SignuDoc `0.9.9` has a strong security posture for an open-source e-signature application. Core cryptographic primitives (256-bit CSPRNG opaque tokens stored as SHA-256 hashes, AES-256-GCM at-rest encryption for signing/webhook secrets via HKDF-SHA256, Standard Webhooks HMAC-SHA256 with timing-safe verification and DNS-rebinding-protected SSRF guards, Postgres-backed rate limiting, nonce-based CSP, private-only Vercel Blob storage, and mandatory TOTP MFA with backup codes) are carefully implemented and well tested.

There are **zero Critical findings** and **zero telemetry or upstream analytics SDKs**. However, the review identified **one High-severity operational/architectural issue** affecting HR document isolation (an internal contradiction in the Phase 1 brief regarding team membership), **four Medium-severity items** (one code-level domain-restriction bypass on email change, one coarse API-key/webhook scoping boundary, and two deployment configuration requirements), **three Low-severity items** (including one low-severity npm dependency advisory), and **two upstream-contacting update mechanisms** that have been disabled on this branch.

### Findings Summary

| Severity            | Count | Summary                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------- | ----- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Critical            | 0     | None found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| High                | 1     | Adding Gautam to the Sales team exposes all of Gautam's sent HR envelopes to Sales (`src/lib/envelope-access.ts:38-50,88-93`).                                                                                                                                                                                                                                                                                                                                                                              |
| Medium              | 4     | (1) `changeEmail` bypasses `@socialanimal.dev` domain restriction (`src/lib/auth/server.ts:528-566`); (2) API keys lack a draft-only scope and `GET /api/v1/webhook-deliveries` exposes install-wide deliveries (`src/lib/api-keys.ts:24`, `src/lib/webhooks/log.ts:128-191`); (3) First-run `/setup` takeover risk if `SETUP_TOKEN` is unset (`src/lib/setup.ts:244-283`); (4) `BETTER_AUTH_SECRET` falls back to database password derivation unless `STRICT_SECRETS=1` (`src/lib/utils/env.ts:201-259`). |
| Low                 | 3     | (1) `/api/account/*` routes skip `needsTwoFactorSetup` check (`src/app/api/account/*/route.ts`); (2) `node-forge@1.4.3` low-severity RSA multi-prime advisory `GHSA-w73w-hhm4-q25p` (`package.json:44`); (3) `/embed/sign/[token]` path omitted from log redaction patterns (`src/lib/security/logging.ts:30-35`).                                                                                                                                                                                          |
| Info / Phase 1 Gaps | 6     | Upstream update ping & weekly cron disabled on this branch; `AUDIT_LOG=off` required for no-PII logging; `SignuDoc` vendor copy in emails/footers; no org-wide default for `requireEmailCode`; SVG logos rejected; `CRON_SECRET` required to lock internal routes.                                                                                                                                                                                                                                          |

**Recommendation:** Safe to proceed to Phase 1 deployment **only after** Gautam reviews this report, resolves the Sales team / HR isolation design decisions in Section 12, merges this PR, and sets the mandatory Phase 1 security environment variables (`STRICT_SECRETS=1`, `BETTER_AUTH_SECRET`, `CRON_SECRET`, `SETUP_TOKEN`, `AUDIT_LOG=off`, `RESEND_API_KEY`).

---

## 2. Sign-in and Session Handling

### Controls Verified

- **Auth framework & session store:** Better Auth (`better-auth@^1.7.21`) backed by Postgres (`src/lib/auth/server.ts:1,274-569`).
- **Cookies:** `useSecureCookies: baseURL.startsWith("https://")` (`src/lib/auth/server.ts:386`). Better Auth defaults enforce `HttpOnly` and `SameSite=Lax`. A 5-minute signed cookie cache is enabled (`src/lib/auth/server.ts:519-523`), but **every** authenticated app request and Better Auth account-mutation route re-validates the session token against the Postgres `session` table via `enforceSessionLimits()` (`src/lib/auth/server.ts:594-608`, `src/lib/auth/sign-in-events.ts:215-249`), eliminating revocation lag.
- **Password policy & lockout:** Minimum 15 characters, maximum 128 characters (`src/lib/auth/server.ts:416-417`), mandatory email verification (`src/lib/auth/server.ts:418`), session revocation on password reset (`src/lib/auth/server.ts:419`), Have I Been Pwned k-anonymity breach check enabled by default in production (`src/lib/auth/server.ts:258-263,330-337`), and per-email lockout after 10 wrong passwords within 15 minutes (`src/lib/sign-in-security.ts:31-32,55-95`, `src/lib/auth/sign-in-events.ts:296-313,455-502`).
- **Two-step sign-in (MFA):** TOTP authenticator app plus 10 single-use 10-character backup codes, stored encrypted with `BETTER_AUTH_SECRET`, with 10-attempt / 15-minute lockout (`src/lib/auth/server.ts:342-350`). `trustDevice` is explicitly rejected (`src/lib/auth/sign-in-events.ts:273-286`), and users cannot disable 2FA while `requireTwoFactor` is active (`src/lib/auth/sign-in-events.ts:340-350`). Enforced on app layouts (`src/app/(app)/layout.tsx:37-39`, `src/app/(canvas)/layout.tsx:26-28`), verified sender API routes (`src/lib/auth/route-session.ts:17-22`), and admin API routes (`src/lib/auth/admin.ts:35`).
- **Session timeouts:** Administrator-configurable idle timeout (`15`, `30`, `60`, `240`, `480` minutes) and absolute session cap (`8`, `12`, `24`, `72`, `168` hours) (`src/lib/session-choices.ts:6,9`, `src/lib/session-controls.ts:35-105`). The Phase 1 target of **12 hours** is supported natively.
- **Domain-restricted sign-up:** `signupMode: "domains"` with `allowedEmailDomains: ["socialanimal.dev"]` is enforced on `/sign-up/email` in `hooks.before` (`src/lib/auth/server.ts:485-496`) and on all user creation paths (including OIDC SSO) in `validateUserInfo` (`src/lib/auth/server.ts:550-566`, `src/lib/signup-policy.ts:140-169`).
- **Security headers & CSP:** Nonce-based `Content-Security-Policy`, `Strict-Transport-Security` (1 year, `includeSubDomains` in production), `X-Frame-Options: DENY` (outside explicit embedded signing), `X-Content-Type-Options: nosniff`, `Permissions-Policy`, and strict `Referrer-Policy` are applied in `src/proxy.ts:64-211`.

### Findings

- **[Medium] Email change bypasses domain restriction (`src/lib/auth/server.ts:528-566`, `src/lib/auth/server.ts:485`):** `user.changeEmail.enabled` is `true` (`src/lib/auth/server.ts:529`), while `hooks.before` only validates `ctx.path === "/sign-up/email"` (`src/lib/auth/server.ts:485`) and `validateUserInfo` returns early whenever `source.action !== "create-user"` (`src/lib/auth/server.ts:551`). An existing `@socialanimal.dev` account holder can change their email to an external address (for example, a personal Gmail account) after clicking the confirmation link sent to their current mailbox, weakening the domain boundary.
  - **Recommendation:** In Phase 1, either validate `evaluateSignupRequest(newEmail)` on `/change-email` in `hooks.before` or disable self-service email changes when `signupMode === "domains"`.
- **[Medium — Deployment Prerequisite] Unauthenticated first-run `/setup` window if `SETUP_TOKEN` is unset (`src/lib/setup.ts:244-251,261-283`):** On a fresh database, any visitor who reaches `/setup` first creates the administrator account unless `SETUP_TOKEN` is set in Vercel prior to first deploy. `SETUP_TOKEN` comparison is properly constant-time via SHA-256 + `timingSafeEqual` (`src/lib/setup.ts:192-203`) and serialised with a Postgres advisory lock (`src/lib/setup.ts:321-331`).
  - **Recommendation:** Set a random `SETUP_TOKEN` in Vercel before the first Phase 1 deployment and remove it once Gautam's admin account is created.
- **[Medium — Deployment Prerequisite] Fallback secret derivation from database password (`src/lib/utils/env.ts:201-259`):** If `BETTER_AUTH_SECRET` is unset and `STRICT_SECRETS` is not `1`, the app derives `BETTER_AUTH_SECRET` via `HMAC-SHA256(dbPassword, "signudoc/better-auth-secret/v1")`. Because `BETTER_AUTH_SECRET` also derives the encryption keys for TOTP 2FA secrets (`src/lib/auth/server.ts:339`), the self-signed PDF seal private key (`src/lib/services/seal-identity.ts:61-78`), webhook signing secrets (`src/lib/webhooks/endpoints.ts:78-90`), and signer verification cookies (`src/lib/signer-checks.ts:146-161`), a compromised `DATABASE_URL` plus database backup would decrypt all stored secrets.
  - **Recommendation:** Set `STRICT_SECRETS=1` and a dedicated 64-hex-character `BETTER_AUTH_SECRET` (`openssl rand -hex 32`) in Phase 1.
- **[Low] Three `/api/account/*` endpoints bypass `needsTwoFactorSetup` (`src/app/api/account/profile/route.ts:8`, `src/app/api/account/signature/route.ts:17,68`, `src/app/api/account/closure-request/route.ts:9`):** These routes call `getAuthSessionFromHeaders()` directly instead of `requireVerifiedSenderSession()`. A newly registered user who has not yet configured TOTP can still call these endpoints directly to edit their display name, save a drawn signature (if email-verified), or queue account closure, though they cannot reach any envelope, template, or admin route.
- **[Info] Function-log audit stream (`AUDIT_LOG`) defaults to on (`src/lib/security/logging.ts:122-158`):** Unless `AUDIT_LOG=off` is set, every committed site and envelope audit row (including `actorEmail`, `ipAddress`, `userAgent`, and `metadata`) is printed as JSON to Vercel function logs via `console.info`. Social Animal's privacy rule prohibits logging personal data.
  - **Recommendation:** Set `AUDIT_LOG=off` in Vercel environment variables in Phase 1. The hash-chained audit tables in Neon Postgres remain unaffected.
- **[Info] Internal cron endpoints open to rationed anonymous calls unless locked (`src/lib/retention-job.ts:86-107`, `src/app/api/internal/backup/route.ts:32-70`, `src/app/api/internal/retention/route.ts:22-32`, `src/app/api/internal/webhooks/route.ts:19-36`):** Without `CRON_SECRET` or `STRICT_SECRETS=1`, anonymous callers can trigger rate-limited runs (returning `204`). Setting `STRICT_SECRETS=1` and `CRON_SECRET` enforces strict constant-time bearer authentication on all three `/api/internal/*` routes.

---

## 3. Envelope Access Control and HR Isolation

### Access Model Verification (`src/lib/envelope-access.ts` + `docs/teams.md`)

Verified directly against `src/lib/envelope-access.ts:38-102`, `src/lib/envelopes.ts:2091-2124`, `src/lib/templates.ts:201,215,748,776`, and `docs/teams.md:18-33`:

- **Read / download rule (`resolveEnvelopeViewerAccess`, `src/lib/envelope-access.ts:58-102`):**
  - `sharesTeamCondition` (`src/lib/envelope-access.ts:38-50`) evaluates `true` whenever the viewer and the envelope's sender (`envelopes.user_id`) share **any** row in `team_members`.
  - Lines `88-93`: if `!viewerIsOwner`, access is denied (`null` -> HTTP `404`) whenever `row.status === "draft"` OR `(row.viewerRole !== "admin" && !row.sharesTeam)`.
  - Verified on every envelope read/download route: `/api/envelopes/[id]/download` (`route.ts:47-59`), `/api/envelopes/[id]/document` (`route.ts:36-45`), `/api/envelopes/[id]/audit` (`route.ts:33-37`), `/api/envelopes/[id]/thumbnail` (`route.ts:59-71`), and the dashboard/detail pages (`src/app/(app)/dashboard/page.tsx:100-103`, `src/app/(app)/envelopes/[id]/page.tsx:38`).
  - Non-owner document/PDF/audit downloads are audited to `system_audit_events` as `envelope_file_downloaded` before bytes are returned (`download/route.ts:61-79`, `document/route.ts:47-65`, `audit/route.ts:39-57`).
  - Every mutation route (send, void, nudge, deadline, reminders, signer correction, copy, save as template, delete draft) checks `user_id = session.user.id` directly, except scheduled deletion of finished envelopes which requires `requireAdminSession` (`src/app/api/envelopes/[id]/deletion/route.ts:38`).
  - Templates are strictly private to their creator (`WHERE user_id = $1`, `src/lib/templates.ts:201,215`).

### [High] HR Isolation Verdict & Contradiction in Phase 1 Brief

**Verdict:** Gautam staying **off every team** **DOES isolate HR envelopes from the Sales team**, **only if** Gautam is **NOT** placed in the Sales team and **no other person** is given the `admin` role.

1. **Direct contradiction in the Phase 1 brief (`ANTIGRAVITY-PROMPT.md:83` vs `84`):**
   - Line 83 states: _"Create Sales: Gautam, Aman, Ashish, Dikshita."_
   - Line 84 states: _"Gautam stays off every team for HR envelopes, so nobody else can see them."_
   - Because SignuDoc's team visibility (`src/lib/envelope-access.ts:38-50,90`) is **user-to-user rather than per-envelope**, adding Gautam to **Sales** would immediately make **every sent/completed envelope owned by Gautam — including all HR offer letters, employment contracts, and salary documents — readable and downloadable by Aman, Ashish, and Dikshita** via the **My team** dashboard view (`src/lib/envelopes.ts:2120`).
   - **Required fix for Phase 1:** Create **Sales** with **Aman, Ashish, and Dikshita ONLY** (omit Gautam). Because Gautam holds `role = 'admin'`, Gautam already sees every sent Sales envelope via the **Everyone's** dashboard view (`src/lib/envelopes.ts:2104-2124`, `src/lib/envelope-access.ts:90`) without joining Sales, while Sales members have `sharesTeam = false` and `viewerRole = 'user'`, so all of Gautam's envelopes return `404` to them.
2. **Single-admin constraint:** Promoting any second account to `admin` immediately grants that account read and download access to all sent HR envelopes (`src/lib/envelope-access.ts:90`). Gautam must remain the sole `admin` account unless a second admin is explicitly authorised to view HR documents.
3. **Closed-account handover interaction (`src/lib/retention.ts:466-533`, `docs/teams.md:31`):** When a Sales member closes their account, finished envelopes are handed over to the oldest non-closing `admin` (Gautam). Remaining Sales members then lose visibility to those handed-over envelopes because Gautam is not on the Sales team.
4. **Phase 2 & Phase 3 API/Webhook implications:**
   - **API envelope ownership (`src/lib/api/envelopes.ts:266`, `src/lib/api/envelope-view.ts:243`, `src/app/api/v1/envelopes/[id]/files/[file]/route.ts:34`):** All envelopes created via `/api/v1/envelopes` are owned by the API key's administrator (`actor.userId` = Gautam). While Gautam is off Sales, Sales members **cannot** see client envelopes created by the Command Center via Gautam's API key (and draft envelopes are owner-only regardless of teams). Furthermore, `/api/v1/envelopes/{id}/files/{file}` queries `WHERE id = $1 AND user_id = $2` (`src/lib/downloads.ts:782`), so Gautam's API key can download signed files only for envelopes owned by Gautam, **not** envelopes created manually by Aman/Ashish/Dikshita.
   - **Install-wide webhooks (`src/lib/webhooks/outbox.ts:90-106`, `src/lib/webhooks/deliver.ts:107-137`):** Webhook endpoints are install-wide and fire for **all** envelopes, including HR envelopes (carrying envelope title, signer name/email, owner, and `api_metadata`). Only Social Animal's own trusted Command Center webhook endpoint may ever be registered, and salary terms or confidential HR clauses must never be placed in envelope titles or `api_metadata`.

---

## 4. Signing-Link Token Strength, Storage and Expiry

### Controls Verified

- **Entropy & format:** All signing links and recipient download links are generated from 32 cryptographically secure random bytes (`crypto.randomBytes(32).toString("base64url")`), providing **256 bits of entropy** (43 characters) (`src/lib/services/opaque-tokens.ts:14-29`, `src/lib/services/signing-links.ts:32-52`, `src/lib/services/downloads.ts:36-62`).
- **Hashing & storage:** Plaintext tokens are never persisted; only SHA-256 hex digests (`hashOpaqueToken`, `src/lib/services/opaque-tokens.ts:10-12`) are stored in `signers.signing_token_hash`, `signers.spent_signing_token_hash`, and `recipient_download_tokens.token_hash` (`src/lib/envelopes.ts:3270-3279`, `src/lib/downloads.ts:413-428`).
- **Expiry & single-use invalidation:**
  - Standard email signing links expire at the envelope deadline (default 30 days, configurable 1–365 days; fallback `SIGNING_LINK_TTL_SECONDS = 7 days` for envelopes without a deadline) (`src/lib/types/domain.ts:23,29-30`, `src/lib/envelope-deadline.ts:63-76`, `src/lib/signing.ts:2124-2134`).
  - Upon signing, approving, declining, or voiding, `signing_token_hash` and `signing_token_expires_at` are cleared (`NULL`) and the hash is moved to `spent_signing_token_hash` (`src/lib/signing.ts:3106-3108,3445-3447,3883-3885`, `src/lib/envelopes.ts:4401-4403`), preventing replay while displaying an informative status screen (`src/lib/signing.ts:2033-2066`).
  - Embedded signing links expire in 15 minutes if unopened (`EMBED_LINK_TTL_SECONDS = 900`), extend to at most 4 hours once opened (`EMBED_SESSION_SECONDS = 14400`), and are bound to an admin-allowlisted HTTPS origin (`src/lib/embedding.ts:35-37,250-369,386-483`).
  - Recipient download links expire after 7 days (`RECIPIENT_DOWNLOAD_LINK_TTL_SECONDS = 604800`, `src/lib/types/domain.ts:24`, `src/lib/downloads.ts:818-820`). Renewal (`POST /api/download/[token]/renew`) replaces hashes atomically and emails new links strictly to the signer's email address on record (`src/lib/downloads.ts:956-1060`).
- **Signer verification checks (`src/lib/signer-checks.ts`):**
  - **Access code:** Slow salted `scryptSync` hash with `timingSafeEqual` (`src/lib/signer-checks.ts:99-125`), rate-limited to 10 failed guesses per 7 days per signer/code (`src/lib/signing.ts:1421-1422,1745-1766`).
  - **Emailed one-time code:** 6-digit `crypto.randomInt(0, 1_000_000)` (`src/lib/signer-checks.ts:127-131`), stored as HMAC-SHA256 keyed by `BETTER_AUTH_SECRET` (`133-144`), 10-minute TTL, max 5 attempts, 60-second resend cooldown, atomic single-use invalidation (`src/lib/signer-checks.ts:33-35`, `src/lib/signing.ts:1541-1565,1770-1817`).
  - **Verification cookie:** HMAC-SHA256 signed with `BETTER_AUTH_SECRET`, bound to `signingTokenHash` and 8-hour expiry, `HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS (`src/lib/signer-checks.ts:36,163-223`, `src/app/api/signing/[token]/verify/route.ts:71-77`).
- **Transport & referrer leakage controls:** All `/sign/`, `/embed/sign/`, `/api/signing/`, `/download/`, and `/api/download/` responses enforce `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, and `Cache-Control: private, no-store` (`src/proxy.ts:161-176`). Public-link endpoints enforce both a global per-IP cap (1,000 req / 10 min) and per-token limits (`src/lib/security/route-controls.ts:56-78`).

### Findings

- **[Low] `/embed/sign/[token]` omitted from log path redaction (`src/lib/security/logging.ts:30-35`):** `TOKEN_PATH_PATTERNS` redacts `/sign/`, `/api/signing/`, `/api/download/`, and `/download/`, but omits `/embed/sign/[^/]+`. Low risk while embedded signing is unused, but worth adding if embedded signing is ever enabled.
- **[Info — Phase 1 Gap] No install-wide default for `requireEmailCode`:** The Phase 1 brief specifies an emailed one-time code on every envelope by default (`ANTIGRAVITY-PROMPT.md:80`), but stock SignuDoc defaults `requireEmailCode` to `false` per signer (`src/components/envelopes/signers-shell.tsx:107`, `src/lib/envelopes.ts:4956`) with no organisation-wide setting in `AppSettings` (`src/lib/settings.ts:26-83`).

---

## 5. API Key Storage, Hashing and Scopes

### Controls Verified

- **Generation & format:** `sdk_` prefix plus 32 CSPRNG bytes base64url (256 bits) (`src/lib/api-keys.ts:22,110-120`).
- **Storage & display:** Full key returned once at creation; only the SHA-256 hex digest (`key_hash`) and a 12-character `prefix` are stored (`src/lib/api-keys.ts:28,105-107,225-241`).
- **Authentication & lifecycle:** Format pre-check (`looksLikeApiKey`), indexed `key_hash` lookup filtering out revoked keys, expired keys, and owners with pending account closure, followed by `role === "admin"`, `emailVerified === true`, and `timingSafeEqual` on the hash (`src/lib/api-keys.ts:462-518`). Demoting an administrator automatically revokes all of their API keys (`src/lib/people.ts:305-315`, `src/lib/api-keys.ts:414-454`). Key creation and revocation are written to `system_audit_events`.
- **Expiry & quotas:** Optional expiry of `30`, `90`, `365` days, or never (`src/lib/api-keys.ts:25,157-167`), max 25 active keys per admin (`23`). Rate limits: 600 req / 10 min per key (`src/lib/auth/api-key.ts:14-15`), 30 failed key attempts / 10 min per IP (`17-18`), plus per-key limits on creates (60 / 10 min), sends (100 / hr), and embed links (300 / 10 min) (`src/lib/api/route.ts:413-436`).
- **Scopes:** Two scopes — `read` and `write` (`write` includes `read`, `src/lib/api-keys.ts:24,142-144`) — verified via `handleApi()` on every `/api/v1/*` route (`src/lib/auth/api-key.ts:84-93`).

### Findings

- **[Medium] Coarse scopes and install-wide webhook log exposure (`src/lib/api-keys.ts:24`, `src/app/api/v1/webhook-deliveries/route.ts:31-66`, `src/lib/webhooks/log.ts:128-191`):**
  1. There is no `draft-only` scope: a `write` key used by the Command Center can both create drafts and send or void envelopes (`POST /api/v1/envelopes` with `send`, `POST /api/v1/envelopes/{id}/send`, `POST /api/v1/envelopes/{id}/void`). Social Animal's "never auto-send" rule is therefore enforced solely by Command Center client code rather than the SignuDoc key boundary.
  2. `GET /api/v1/webhook-deliveries` (`src/app/api/v1/webhook-deliveries/route.ts:31-66`) returns delivery payloads across the **entire install** (all owners, including HR envelopes) to any `read`-scoped key.
  - **Recommendation:** Treat `SIGNUDOC_API_KEY` as a high-privilege secret (Vercel server-side environment variable only, 90- or 365-day expiry with rotation), and never issue separate keys to untrusted or sales-only integrations.

---

## 6. Webhook Signing and Delivery Security

### Controls Verified

- **Signing format & algorithm:** Follows Standard Webhooks (`src/lib/webhooks/signing.ts:3-55`):
  - Secret: `whsec_` + 32 random bytes base64 (`src/lib/webhooks/signing.ts:15-19`), stored encrypted at rest in `webhook_endpoints.secret_encrypted` using **AES-256-GCM** with an HKDF-SHA256 key derived from `BETTER_AUTH_SECRET` (`context = "signudoc/webhook-secret/v1"`, `src/lib/webhooks/endpoints.ts:32,78-90`, `src/lib/services/seal-identity.ts:77-127`).
  - Signature: `v1,<base64(HMAC-SHA256(secretBytes, "${webhook-id}.${webhook-timestamp}.${rawBody}"))>` (`src/lib/webhooks/signing.ts:30-39`).
  - Headers: `webhook-id`, `webhook-timestamp`, `webhook-signature` (`src/lib/webhooks/signing.ts:42-55`).
  - Timing-safe verification & replay window: `verifyWebhook()` enforces a 5-minute timestamp window (`toleranceSeconds = 300`) and compares each space-separated signature with `crypto.timingSafeEqual` (`src/lib/webhooks/signing.ts:61-86`).
  - Rotation: 24-hour dual-signing overlap (`SECRET_ROTATION_OVERLAP_SECONDS = 86400`, `src/lib/webhooks/endpoints.ts:30,306-373,410-439`).
  - Idempotency: `webhook-id` (`msg_<uuid>`) and exact JSON `payload` are persisted and reused unchanged across up to 8 retry attempts (`src/lib/webhooks/outbox.ts:97`, `src/lib/webhooks/deliver.ts:29-39,349-394`).
- **SSRF protection (`src/lib/webhooks/safe-post.ts:30-232`, `src/lib/services/private-address.ts:10-56`):**
  - HTTPS required; `WEBHOOK_ALLOW_PRIVATE_URLS=1` is unconditionally ignored on Vercel (`src/lib/webhooks/safe-post.ts:30-34`).
  - Embedded URL credentials rejected (`66-70`).
  - Rejects loopback, RFC 1918, CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.0.0/16`), benchmarking (`198.18.0.0/15`), multicast/reserved (`>=224`), IPv6 private/link-local/loopback/multicast, and IPv4-mapped IPv6 addresses (`src/lib/services/private-address.ts:10-56`).
  - DNS rebinding mitigated via custom `guardedLookup` pinning the checked IP onto a fresh unpooled connection (`agent: false`, `src/lib/webhooks/safe-post.ts:96-136,181-183`).
  - No redirect following, 10-second timeout, 4 KB response cap (`src/lib/webhooks/safe-post.ts:16-17,185-202`).

### Findings

- **[Info]** Webhook retry schedule relies on `waitUntil()` for immediate send and `/api/internal/webhooks` cron (`09:30 UTC` daily in `vercel.json:14-15`) plus opportunistic draining on `/api/v1/*` requests (`src/lib/api/route.ts:158`). In Phase 2, ensure the Command Center webhook handler verifies `webhook-signature`, checks `webhook-timestamp` within 5 minutes, and deduplicates on `webhook-id`.

---

## 7. Vercel Blob Access and File Storage

### Controls Verified

- **Private-only enforcement:** Every Vercel Blob read, write, presigned upload, and backup operation hardcodes `access: "private"`. Zero instances of `access: "public"` exist anywhere in `src/` or `scripts/`:
  - Primary storage driver: `const BLOB_ACCESS = "private"` (`src/lib/services/storage/blob.ts:21,49,130`), with `useCache: false` (`50`).
  - Backup store client: `access: "private"` on both `get` and `put` (`src/lib/backup.ts:78,104`).
  - Direct browser uploads: `access: "private"` (`src/components/envelopes/upload-shell.tsx:286`).
  - v1 API presigned uploads: `access: "private"` (`src/lib/api/uploads.ts:78`).
- **Authorised streaming downloads:** Every document download streams server-side through Next.js route handlers after session, viewer-access, API-key, or download-token checks (`src/lib/download-response.ts:21-58`, `src/app/api/envelopes/[id]/download/route.ts`, `src/app/api/envelopes/[id]/document/route.ts`, `src/app/api/download/[token]/route.ts`, `src/app/api/signing/[token]/document/route.ts`, `src/app/api/v1/envelopes/[id]/files/[file]/route.ts`), with `Cache-Control: private, no-store`, `X-Content-Type-Options: nosniff`, and RFC 5987 `Content-Disposition`.
- **Presigned upload hardening:** Browser and API direct uploads are constrained to `uploads/<userId>/<uuid>.pdf` (`src/lib/services/storage-keys.ts:29-43`), `operations: ["put"]`, `application/pdf`, max 20 MB (`MAX_UPLOAD_SIZE_BYTES`), 10-minute expiry, `allowOverwrite: false`, and 1-day auto-expiry (`src/lib/services/direct-upload.ts:17-22,107-128`, `src/lib/api/uploads.ts:69-87`). Server-side PDF import then re-validates magic bytes (`%PDF-`), parses with `pdf-lib`, blocks encrypted/password-protected and pure-XFA PDFs, and caps pages at 1,000 (`src/lib/services/document-import.ts:89-160`, `src/lib/types/domain.ts:12-15`).
- **Path traversal protection:** `normalizeStorageKey()` strips leading slashes and rejects empty, `.`, and `..` segments (`src/lib/services/storage/types.ts:54-72`).
- **Backup safety:** `isBackupStoreTheAppStore()` prevents configuring the backup token to point at the primary Blob store (`src/lib/backup.ts:146-159`, `src/app/api/internal/backup/route.ts:46-58`). Restore automatically clears `session`, `verification`, `rate_limits`, active signing tokens, and emailed codes (`src/lib/backup.ts:785-800`).

### Findings

- **[Info]** Both Vercel Blob stores (primary and backup) must be created with **Private** access in the Vercel dashboard during Phase 1. Note that the backup store holds full Postgres snapshots (gzipped NDJSON) alongside all client and HR PDFs.
- **[Info — Phase 1 Compatibility]** Brand logo uploads (`src/lib/brand-logo.ts:11-12,452-475`) reject SVG by design (script/XSS prevention and email client support) and accept only validated PNG, JPEG, or WebP up to 512 KB (stored in Postgres and served with `Content-Security-Policy: default-src 'none'; sandbox` at `src/app/api/brand/logo/route.ts:46`). `public/brand/sentinel-tile.svg` must be rasterised to PNG before uploading in Phase 1.

---

## 8. Outbound Network Calls Inventory

Every outbound network call in `src/` and `.github/workflows/` was audited:

| Destination                                                                      | Source (`file:line`)                                                                                    | Trigger                                                                           | Data Sent                                                | Status for Social Animal                                                 |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------ |
| `https://api.github.com/repos/NYLLON-SOFTWARE/SignuDoc/releases/latest`          | `src/lib/software-update.ts:17,272` (via `POST /api/admin/updates`)                                     | Admin clicks "Check for updates"                                                  | `User-Agent: SignuDoc-update-check` (no tenant data)     | **Disabled on this branch**                                              |
| `https://github.com/NYLLON-SOFTWARE/SignuDoc.git` & GitHub API                   | `.github/workflows/update-signudoc.yml:37-38,70-71,109`                                                 | Weekly cron (`17 7 * * 1`) & manual dispatch                                      | GitHub Actions fetch                                     | **Weekly cron removed on this branch** (manual `workflow_dispatch` only) |
| `https://api.pwnedpasswords.com` (Better Auth `haveIBeenPwned`)                  | `src/lib/auth/server.ts:258-263,330-337`                                                                | Password creation/change/reset in production                                      | First 5 hex chars of password SHA-1 (k-anonymity)        | Active by default; controllable via `PASSWORD_BREACH_CHECK=off`          |
| Resend API (`https://api.resend.com` via `resend` SDK)                           | `src/lib/services/email.ts:438-490`, `src/lib/email-status.ts:199,310,364,578,610`                      | Transactional emails & admin email status check                                   | Email headers/bodies/PDF attachments; domain check       | Required in Phase 1 (via `RESEND_API_KEY`)                               |
| Vercel Blob (`https://vercel.com/api/blob` via `@vercel/blob`)                   | `src/lib/services/storage/blob.ts`, `direct-upload.ts`, `api/uploads.ts`, `backup.ts`, `proxy.ts:34,96` | Document uploads, downloads, daily backups                                        | Private PDFs, thumbnails, backup snapshots               | Required in Phase 1                                                      |
| Admin-configured webhook URLs (`https://...`)                                    | `src/lib/webhooks/safe-post.ts:143-232`                                                                 | Envelope lifecycle events                                                         | Signed JSON envelope event payload                       | Active in Phase 2/3 (SSRF-protected)                                     |
| Neon Postgres (TCP/TLS `sslmode=verify-full`)                                    | `src/lib/db/connection.ts:36-48`, `db/database-url.mjs:117-149`                                         | All database queries & migrations                                                 | Application & audit data                                 | Required in Phase 1 (EU region)                                          |
| SMTP server (`nodemailer`)                                                       | `src/lib/services/email-smtp.ts:201`                                                                    | Only if `EMAIL_DRIVER=smtp` or `SMTP_HOST` set                                    | Transactional email                                      | Inactive (using Resend)                                                  |
| Azure Blob Storage (`@azure/storage-blob`)                                       | `src/lib/services/storage/azure.ts:95`                                                                  | Only if `STORAGE_DRIVER=azure`                                                    | Files                                                    | Inactive (using Vercel Blob)                                             |
| Vercel BotID (`botid`)                                                           | `src/instrumentation-client.ts:12-14`, `src/lib/security/botid.ts:55-112`, `next.config.ts:20-21`       | Only if `VERCEL=1` and `BOTID=1`                                                  | Bot verification proof                                   | Opt-in (inactive by default)                                             |
| OIDC SSO provider (`SSO_ISSUER`)                                                 | `src/lib/auth/sso.ts:86-116`, `src/lib/auth/server.ts:303-329`                                          | Only if `SSO_ISSUER` + `SSO_CLIENT_ID` + `SSO_CLIENT_SECRET` set                  | OIDC auth flow                                           | Inactive unless configured                                               |
| RFC 3161 TSA (`SEAL_TIMESTAMP_URL`)                                              | `src/lib/services/pdf-seal.ts:320-399`                                                                  | Only if `SEAL_TIMESTAMP_URL` set                                                  | SHA-256 imprint + 8-byte nonce (never PDF contents)      | Inactive unless configured                                               |
| OCSP / CRL / AIA issuer endpoints (PAdES LTV)                                    | `src/lib/services/pdf-ltv.ts:387-589`, `src/lib/services/seal-identity.ts:302-338`                      | Only with CA cert (`SEAL_P12_BASE64`), `SEAL_TIMESTAMP_URL`, or AdES/QES provider | Certificate revocation/issuer lookups (SSRF-protected)   | Inactive with default self-signed seal                                   |
| eID Easy (`https://id.eideasy.com`) / CSC API v2                                 | `src/lib/services/signing-providers.ts:102,161`                                                         | Only if `EIDEASY_*` or `CSC_*` env vars set                                       | Document hash & signer details                           | Inactive (out of scope)                                                  |
| Google Fonts (`Plus_Jakarta_Sans`)                                               | `src/app/layout.tsx:2,9-14`                                                                             | **Build-time only** (`next/font/google`)                                          | None at runtime; self-hosted under `/_next/static/media` | Safe (zero runtime external requests)                                    |
| PDF.js worker & standard fonts                                                   | `src/lib/pdfjs-client.ts:8-10`                                                                          | Browser PDF rendering                                                             | Served from `/pdfjs/5.5.207/` (`public/`)                | Safe (self-hosted, zero CDN calls)                                       |
| Vercel Preview Toolbar (`vercel.live`, `assets.vercel.com`, `ws-us3.pusher.com`) | `src/proxy.ts:26-28,79,87,97,103,116,127`                                                               | `VERCEL_ENV === "preview"` only                                                   | Preview toolbar                                          | Disabled in production                                                   |

---

## 9. Telemetry, Analytics and Upstream Phone-Home Verdict

### Search Evidence

Full repository searches across `src/`, `public/`, `db/`, `scripts/`, `next.config.ts`, `vercel.json`, and `package.json` confirmed:

- **Zero analytics or telemetry packages:** No Sentry, PostHog, Vercel Analytics, Vercel Speed Insights, Google Analytics, Plausible, Mixpanel, Segment, Datadog, or `navigator.sendBeacon` calls exist anywhere in the codebase or dependencies.
- **Zero dangerous client sinks:** No `dangerouslySetInnerHTML`, `innerHTML`, `eval(`, or `new Function` occurrences in `src/`.
- **Zero NYLLON-SOFTWARE server endpoints:** No calls to any domain controlled by the upstream author. The only upstream references in `src/` were GitHub repository/documentation hyperlinks (`src/components/settings/{webhooks,embedding,api-keys}-panel.tsx`, `src/lib/branding.ts:15`) and the GitHub Releases update check below.

### Upstream Pings Disabled on This Branch

Two upstream-contacting mechanisms were identified and disabled cleanly on `chore/phase-0-security-review`:

1. **Runtime GitHub Releases update check:**
   - `src/lib/software-update.ts`: Disabled outbound `fetch` to `https://api.github.com/repos/NYLLON-SOFTWARE/SignuDoc/releases/latest`; `checkForUpdate()` now returns `{ ok: false, error: "Upstream update checks are disabled on this fork." }` without touching the network.
   - `src/app/api/admin/updates/route.ts`: Keeps `requireAdminSession()` authentication check and returns HTTP `404` (`"Upstream update checks are disabled on this fork."`) with no outbound call.
   - `src/app/(app)/settings/page.tsx`: Removed `<UpdatesPanel />` from the admin Settings page.
   - `src/lib/software-update.test.ts`: Updated unit tests to assert `checkForUpdate()` performs zero `fetch` calls.
2. **Automated weekly upstream sync workflow:**
   - `.github/workflows/update-signudoc.yml`: Removed the weekly `schedule:` cron (`17 7 * * 1`) so GitHub Actions does not automatically fetch `NYLLON-SOFTWARE/SignuDoc` or open unattended update PRs against `shk149/SignuDoc`. Retained manual `workflow_dispatch` so Gautam can pull reviewed upstream releases intentionally if desired.

MIT licence (`LICENSE`, `LICENSES/`) and `THIRD_PARTY_NOTICES.md` remain completely intact.

---

## 10. Dependency Audit (`npm audit`)

Executed `npm audit --json` against `package-lock.json` (679 total packages: 253 production, 375 dev, 104 optional):

- **Critical:** 0
- **High:** 0
- **Moderate:** 0
- **Low:** 1
- **Info:** 0

### Vulnerability Detail

- **Package:** `node-forge` (direct dependency, pinned at `1.4.3` in `package.json:44`)
- **Advisory:** `GHSA-w73w-hhm4-q25p` — _Forge: RSA multi-prime private keys are read as two-prime keys, and signatures leak a factor of the modulus_ (CVSS `3.7`, Low, CWE-20 / CWE-325, affected `<=1.4.3`, fix available in `1.4.4`).
- **Exploitability in SignuDoc:** Negligible under Social Animal's configuration. SignuDoc generates standard two-prime RSA-3072 keys via Node's native `crypto.generateKeyPairSync` (`src/lib/services/seal-identity.ts:194-198`) and produces CMS document seal signatures via Node's native `crypto.createSign("sha256")` (`src/lib/services/pdf-seal.ts:197-201`), using `node-forge` for ASN.1/CMS encoding, self-signed certificate creation (`pdf-seal.ts:708-711`), and optional PKCS#12 parsing (`pdf-seal.ts:723-776`).
- **Recommendation:** Bump `node-forge` to `1.4.4` in Phase 1 (no breaking changes; semver patch).

---

## 11. Environment Variables for Phase 1

Inspected `.env.example`, `src/lib/utils/env.ts`, `db/database-url.mjs`, `src/lib/services/email.ts`, `src/lib/services/storage/driver.ts`, and `src/lib/backup.ts`.

### Exact Resend Environment Variable Name

- **`RESEND_API_KEY`** (`.env.example:25`, `src/lib/utils/env.ts:292`, `src/lib/services/email.ts:26,438`) — **this is the exact variable name Gautam should add as a sensitive Vercel environment variable** for the existing sending-only Resend key restricted to `socialanimal.dev`.
- Note on restricted keys: `src/lib/email-status.ts:136-147,254-256` explicitly handles Resend sending-only keys cleanly (`state: "restricted_key"`), and sending a test email marks email as ready in `app_settings`.

### Complete Phase 1 Vercel Environment Variables

| Variable                                                                 | Required?                             | Purpose & Recommended Value                                                                                               | Source                                                    |
| ------------------------------------------------------------------------ | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `DATABASE_URL`                                                           | Required                              | Pooled Neon Postgres connection string (EU region)                                                                        | `.env.example:7`, `db/database-url.mjs:17`                |
| `DATABASE_URL_UNPOOLED`                                                  | Recommended                           | Direct Neon connection string used by `db/migrate.mjs` during build                                                       | `db/database-url.mjs:17,66-82`                            |
| `BLOB_READ_WRITE_TOKEN` (or `BLOB_STORE_ID` via Vercel Blob integration) | Required                              | Primary **private** Vercel Blob store                                                                                     | `src/lib/services/storage/driver.ts:9-13`                 |
| `BACKUP_BLOB_READ_WRITE_TOKEN`                                           | Required (backups on)                 | Read-write token for the second **private** Vercel Blob store                                                             | `.env.example:182`, `src/lib/backup.ts:120`               |
| `BACKUP_KEEP_DAYS`                                                       | Optional                              | Backup retention in days (defaults to `30`)                                                                               | `.env.example:183`, `src/lib/backup.ts:126-133`           |
| `RESEND_API_KEY`                                                         | Required (Gautam adds)                | Existing sending-only Resend API key for `socialanimal.dev`                                                               | `.env.example:25`, `src/lib/utils/env.ts:292`             |
| `EMAIL_FROM` (alias `RESEND_FROM_EMAIL`)                                 | Recommended                           | `Social Animal <sign@socialanimal.dev>` (locks sender from env)                                                           | `.env.example:47-48`, `src/lib/utils/env.ts:294-295`      |
| `SUPPORT_EMAIL`                                                          | Recommended                           | Support / reply-to address (e.g. `hello@socialanimal.dev`)                                                                | `.env.example:49`, `src/lib/utils/env.ts:296`             |
| `APP_URL`                                                                | Recommended                           | `https://sign.socialanimal.dev` (ensures canonical HTTPS URLs)                                                            | `.env.example:11`, `src/lib/utils/env.ts:140-150`         |
| `STRICT_SECRETS`                                                         | Strongly recommended                  | `1` — enforces explicit `BETTER_AUTH_SECRET` and requires `CRON_SECRET` on `/api/internal/*`                              | `.env.example:191`, `src/lib/utils/env.ts:48-50`          |
| `BETTER_AUTH_SECRET`                                                     | Strongly recommended                  | Independent 64-char hex secret (`openssl rand -hex 32`); do not rotate casually (encrypts 2FA, seal key, webhook secrets) | `.env.example:57,192`, `src/lib/utils/env.ts:230-259`     |
| `CRON_SECRET`                                                            | Strongly recommended                  | Random secret (`openssl rand -hex 32`); Vercel sends as Bearer token on cron runs                                         | `.env.example:71,193`, `src/lib/retention-job.ts:86-107`  |
| `SETUP_TOKEN`                                                            | Strongly recommended (temporary)      | Random secret protecting first-run `/setup`; remove after Gautam creates admin account                                    | `.env.example:64`, `src/lib/setup.ts:261-283`             |
| `AUDIT_LOG`                                                              | Required (Social Animal privacy rule) | `off` — stops personal data (`actorEmail`, `ipAddress`) from being written to Vercel function logs                        | `.env.example:177`, `src/lib/security/logging.ts:122-158` |
| `HOSTED_MODE`                                                            | **Do NOT set**                        | Leaving unset runs single-organisation mode                                                                               | `.env.example:92`, `src/lib/utils/env.ts:274-278`         |
| `EMAIL_DRIVER`                                                           | **Do NOT set** (or `resend`)          | Defaults to `resend` when `RESEND_API_KEY` is present; `capture` is blocked on Vercel                                     | `.env.example:17`, `src/lib/services/email.ts:206-216`    |

---

## 12. Decisions and Approvals Needed Before Phase 1 Deploy

1. **Resolve Sales team membership vs HR isolation (High):** Confirm creating **Sales** with **Aman, Ashish, and Dikshita only** (leaving Gautam off all teams so HR envelopes stay strictly isolated while Gautam retains admin visibility over Sales). Confirm how Phase 2 Command Center client drafts (created via Gautam's API key, hence owned by Gautam) should be reviewed/sent if Sales needs access.
2. **White-labelling vendor copy in Phase 1:** Stock SignuDoc prints `"Sent by Social Animal using SignuDoc."` in email footers (`src/lib/services/email-legal-footer.ts:96-98`), `"Powered by SignuDoc"` in public/signing page footers (`src/components/layout/public-legal-links.tsx:111-120`), `appName: "SignuDoc"` in PDF seal metadata (`src/lib/services/pdf-seal.ts:529`), and `"SignuDoc"` in fallback HTML metadata (`src/app/layout.tsx:17-19`), and has no separate registered-office legal footer line (`MR. XYZ LTD, trading as Social Animal, 71-75 Shelton Street, Covent Garden, London WC2H 9JQ`). Confirm authorising a Phase 1 PR to remove vendor names from client/employee-facing UI/emails and display the registered-office footer (keeping MIT `LICENSE` and `THIRD_PARTY_NOTICES.md` intact).
3. **Default emailed one-time code (`requireEmailCode`):** Confirm adding a Phase 1 fork change so new signers default to `requireEmailCode: true` (matching `ANTIGRAVITY-PROMPT.md:80`).
4. **Auth hardening in Phase 1:** Confirm patching `changeEmail` to enforce `allowedEmailDomains` (`src/lib/auth/server.ts:528-566`), gating `/api/account/*` on `needsTwoFactorSetup`, and bumping `node-forge` to `1.4.4`.
5. **Configuration values:** Confirm `SUPPORT_EMAIL` (e.g. `hello@socialanimal.dev`), keeping Have I Been Pwned password breach checks enabled (`PASSWORD_BREACH_CHECK` unset), setting `retentionDays = 2555` (7 years), and rasterising `public/brand/sentinel-tile.svg` to PNG (<= 512 KB) for upload.
6. **Phase 0 PR merge & Phase 1 go-ahead:** Review and merge the Phase 0 PR and confirm we may begin Phase 1 provisioning on Vercel.
