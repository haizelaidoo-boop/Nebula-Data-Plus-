# Nebula Data Plus v1.31.0 security deployment

- Abnormal-activity detection (including reward points): unusual money movements by an Admin are held until the Super Admin approves that exact operation once. The safety check fails closed for Admins. Withdrawal attempts, bursts of admin changes, new-address admin sign-ins and login floods are reported to the Super Admin.

- Rewards and referrals: only the Super Admin can change reward settings, campaigns or pay a held referral reward, each with their password and a change-history entry. Referral rewards are claimed atomically and carry a unique wallet reference, so they cannot be paid twice.

## Included in this release

- Customer withdrawals are blocked by server-side routes.
- Manual customer wallet credits and debits are applied by one authenticated administrator. Each adjustment requires a reason and is recorded in the wallet ledger and audit log. An Admin's credit of the approval threshold (GH₵50 by default) or more, and any adjustment the abnormal-activity check finds unusual, is held until the Super Admin approves that exact operation once. The Super Admin is never held, but unusual activity from that account raises an alert.
- Older requests left pending by a previous release can be reviewed by one administrator. Review of those legacy requests still requires a recent administrator MFA check.
- Approval state changes and the wallet ledger entry are committed in one serializable database transaction. The request is idempotently tied to a unique ledger reference.
- Admin Financial Security Centre shows the approval queue and a daily wallet funding-intent reconciliation.
- Session revocations are persisted in PostgreSQL and checked on authenticated routes. Expired revocation records are cleaned up periodically.
- Existing verified Paystack funding, purchases, refunds, rewards, automatic/manual delivery and supplier integrations are retained.

- There is exactly one Super Admin (the `ADMIN_EMAIL` owner), enforced by the database. Admins prepare website and bundle changes that go live only after the Super Admin approves them. Secrets, supplier settings, backup/restore and account management are Super Admin only. Every change and refused attempt is audited.

- Financial approval threshold: an Admin's wallet credit, refund or reward payout of `FINANCIAL_APPROVAL_THRESHOLD` (default GH₵50) or more is always held for the Super Admin.
- Money trail: every cedi in and out is traced to a record. Fifteen read-only integrity checks run every hour (ledger equals wallets, no top-up paid but not credited, no order delivered but unpaid, no refund without a Paystack record, and so on). A failed critical check alerts the Super Admin once a day. The same checks run on every restored backup.
- Paystack: a signed payment with no saved top-up, in the webhook or in the customer's verify route, is never credited automatically. It is reported with its reference. This closes a path that credited the full amount, so a payment started outside Nebula could avoid the Paystack fee.
- Rate limits for sign-in, sign-up, password reset, two-factor, purchases, wallet and secrets are counted in the database, so they survive restarts and hold across servers. If the database is unreachable they fall back to per-server counting rather than switching off.
- Secrets are removed from log output, including passwords inside connection strings. Browser features the site never uses are switched off by Permissions-Policy, and Content-Security-Policy violations are reported so enforcement can be switched on safely.

## Known dependency advisories (checked with `npm audit` on release day)

| Package | Severity | Where it runs | Why it is not changed in this release | What to do |
|---|---|---|---|---|
| `zod` 3.24.1 | high | Request validation on the server | The fix is zod 4, a major version with breaking changes (stricter UUID and email rules). Request bodies are capped at 1 MB (the restore upload, 200 MB, is administrator-only) and every sensitive route is rate limited, which bounds the memory-exhaustion risk. | Dependabot will open a pull request for zod 4. Review it, let the **Tests and security checks** workflow pass, then test sign-up, checkout and every admin form on staging before merging. |
| `prisma` 6.16.2 (and `effect`, `deepmerge-ts`, `@prisma/config` inside it) | high | The Prisma command-line tool, used to apply database migrations when the site starts | The fix is Prisma 7, a major version. The affected code is the command-line tooling, not the code that handles customer requests. | Same: take the Prisma 7 pull request through CI and staging. Keep the database backed up first. |

`jsonwebtoken` was updated from 9.0.2 to 9.0.3 (a patch release); sign, verify, expiry and tampering behave as before. The `npm audit` step in CI fails the build on any **critical** advisory and reports high ones.

## Before deployment

0. Deploy the migrations `20261208090000_admin_roles` and `20261209090000_single_super_admin_change_requests` with the others (`npm run start:prod` does this). The owner (`ADMIN_EMAIL`) becomes the only Super Admin. After deploying, sign in as the owner, open Admin Management, and create each staff member as Admin. Give temporary passwords privately; each person must change theirs and enrol MFA at first sign-in.

1. Take a PostgreSQL backup and confirm that it can be restored.
2. Confirm the administrator account is protected and accessible only to its authorised user. Do not share administrator logins.
3. Enrol MFA on the administrator account. Production administrator MFA remains mandatory.
4. Confirm the Render start command is `npm run start:prod`, or run `npm run prisma:deploy` as a release step before starting the server.
5. Deploy the migration `20261207110000_financial_security_controls`.
6. Sign in as the administrator and apply a small wallet credit and debit. Confirm both take effect once and each requires a reason.
7. Confirm each adjustment creates one wallet ledger entry and an audit record, and the customer receives a notification.
8. If older pending adjustment requests exist, confirm one administrator can approve or reject them after completing MFA.
9. Confirm a customer withdrawal attempt receives HTTP 403.
10. Confirm Paystack wallet top-ups still credit once after duplicate callbacks and that the reconciliation page reports no unexplained difference.
11. Test logout, then restart the application and confirm the old session remains revoked.

## Infrastructure protections that require account/domain access

The application code cannot activate a third-party WAF or DDoS service on its own. If the Nebula domain is managed through Cloudflare, enable the proxy for the website DNS record, activate managed WAF rules and DDoS protection, enable bot protection/rate controls where available, and restrict direct access to the Render origin where the hosting setup supports it. Test payment callbacks and supplier webhooks after enabling proxy/security rules so legitimate callbacks are not blocked.

Keep Render environment secrets private. Never place Paystack, Notify or GigPilot secret keys in frontend HTML, JavaScript, source control or customer-visible API responses. Rotate any key suspected to have been exposed. Keep automated database backups enabled and periodically perform a restore drill.

## Test status for this source package

- Server and frontend syntax checks pass.
- All seven focused financial-security tests pass.
- The non-browser Node test suite passes 229 tests.
- Browser tests could not be run because `jsdom` is not installed in this build environment.
- Prisma CLI validation and a live PostgreSQL migration were not run in this environment. Validate the schema and run the migration on a staging database before production deployment.

This release is not a penetration-test certificate and does not guarantee that a website cannot be compromised. Complete staging tests and an independent security review before handling significant customer balances.
