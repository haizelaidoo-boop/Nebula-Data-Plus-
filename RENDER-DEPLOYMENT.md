# Deploy Nebula Data Plus on Render

This guide was last reviewed for the v1.31.0 release. Deploy to a staging service first. Do not accept real customer payments until the checks at the end of this guide are complete.

## 1. Prepare the GitHub repository

1. Create a **private** GitHub repository for Nebula Data Plus.
2. Upload the contents of this project folder to the repository root. `package.json`, `package-lock.json` and `server.js` should be at the top level.
3. Do not upload `.env`, API keys, database backups or `node_modules`. The `.gitignore` file excludes these local files.
4. Push the files to the `main` branch.

## 2. Create PostgreSQL

1. In Render, choose **New + → PostgreSQL**.
2. Give the database a clear name, such as `nebula-data-plus-db`.
3. Select a region and use the same region for the web service. For customers in Ghana choose **Frankfurt**, the closest Render region to West Africa (this is the biggest single factor in how fast the website feels). Use a paid instance for the web service: free instances go to sleep and the first visitor waits about a minute.
4. Create the database and copy its **Internal Database URL**. Keep it private.

## 3. Create the web service

1. Choose **New + → Web Service** and connect the private GitHub repository.
2. Select the `main` branch.
3. Use these settings:

| Setting | Value |
| --- | --- |
| Runtime | Node |
| Root Directory | Leave blank when the project files are in the repository root |
| Build Command | `npm ci` |
| Start Command | `npm run start:prod` |

The start command runs the committed Prisma migrations before starting the server. Do not run `prisma migrate dev` on the production database. The migration history includes the expense ledger, business-alert records, supplier routing and payment safety guards. v1.20.6 adds `wallet_funding_intents`, which is required for idempotent Paystack wallet top-ups. After deployment, confirm that migration `20261121090000_wallet_funding_intents` appears as applied before accepting wallet top-ups.

### Faster set-up with the blueprint
The repository includes `render.yaml`. Instead of steps 2 and 3 you can choose **New + > Blueprint**, pick the repository, and Render creates the database and web service together in Frankfurt with the right commands and health check. It asks you for each secret value; none are stored in the file. Check the plan names in the file against your Render dashboard first, because Render renames plans from time to time. Everything in step 4 still applies.

## 4. Add environment variables

In the Render web service, open **Environment** and add these values. Use Render's secret fields for credentials.

| Variable | Value |
| --- | --- |
| `NODE_ENV` | `production` |
| `APP_ORIGIN` | The service's HTTPS URL for the first staging deploy, with no trailing slash |
| `DATABASE_URL` | The PostgreSQL **Internal Database URL** |
| `JWT_SECRET` | A unique random secret, at least 32 characters |
| `PAYSTACK_PUBLIC_KEY` | Paystack test public key |
| `PAYSTACK_SECRET_KEY` | Paystack test secret key |
| `NOTIFY_MODE` | `sandbox` |
| `NOTIFY_SANDBOX_API_KEY` | Notify sandbox key beginning `nd_test_` |
| `ACTIVE_DATA_SUPPLIER` | `primary` (Notify) |
| `TRUST_PROXY_HOPS` | `1` |
| `ANOMALY_REVIEW_AMOUNT` | Optional. GH₵ amount at which an Admin's money movement is reviewed. Default `100` |
| `ANOMALY_HARD_AMOUNT` | Optional. GH₵ amount treated as a strong signal. Default `200` |
| `ANOMALY_DAILY_LIMIT` | Optional. GH₵ total per administrator per 24 hours. Default `500` |
| `FINANCIAL_APPROVAL_THRESHOLD` | Optional. GH₵ amount at or above which an Admin's wallet credit, refund or reward payout is always held for the Super Admin. Default `50` |
| `RATE_LIMIT_STORE` | Optional. `database` (the default in production) shares sign-in and payment limits across restarts and servers; `memory` keeps them per server |
| `CSP_MODE` | `report-only` (the default) logs Content-Security-Policy violations; `enforce` blocks them. Switch to `enforce` only after the checklist step that confirms a clean report |

To create a strong `JWT_SECRET`, run this on your computer:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

To create the first administrator, also set `ADMIN_EMAIL` and `ADMIN_PASSWORD_HASH`. Generate the password hash locally from the project folder:

```bash
node --input-type=module -e "import argon2 from 'argon2'; console.log(await argon2.hash('REPLACE_WITH_A_STRONG_PASSWORD'))"
```

Put the resulting hash, not the password, in `ADMIN_PASSWORD_HASH`. The app creates or updates the administrator account from these two environment variables when it starts. Remove or change these bootstrap variables only after confirming the administrator can sign in and understanding that the account will no longer be updated from them.

If you plan to save or change supplier API keys from the admin console, set `SECRETS_ENCRYPTION_KEY` to a separate random 32-byte key (64 hexadecimal characters). Generate it with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Back this key up securely. Do not reuse `JWT_SECRET`, and do not change it after encrypted supplier credentials have been saved.

Leave optional WhatsApp, SMS and backup supplier settings empty for the first deployment. Do not enable the backup supplier until its API contract has been tested independently.

## 5. Deploy and check the logs

Save the environment settings and deploy the latest commit. Open **Logs** in Render and check that:

- Dependencies install successfully.
- Prisma migrations complete without errors.
- The server starts and listens on the port supplied by Render.
- No required environment variable or database connection error appears.

Open the service URL in a browser. Check the health endpoint:

`https://YOUR-RENDER-SERVICE.onrender.com/api/health`

Use the actual URL shown in your Render dashboard.

## 6. Staging checks

Before using live credentials, test:

- Customer registration, sign-in and sign-out.
- Administrator sign-in at `/admin`.
- Bundle catalogue, prices and stock controls.
- MTN beneficiary verification and pending verification orders.
- Notify sandbox submission and callback handling.
- Paystack test checkout and webhook handling.
- Wallet purchases, order tracking and notifications.
- Admin audit history. Backup download and restore, which ask for the administrator's password again.

The application test suite can be run locally with:

```bash
npm ci
npm run check
npm test
```

A passing local test suite does not replace testing against Render, PostgreSQL, Notify and Paystack. Confirm each external integration in the staging environment.

## 7. Go live and connect a domain

Before switching to live payment and supplier credentials, enable administrator two-factor authentication on the live service:

- Set a unique `MFA_ENCRYPTION_KEY` (32 random bytes, represented as 64 hexadecimal characters).
- Sign in to `/admin`, complete authenticator enrolment and securely store the one-time recovery codes.
- Confirm a normal password-plus-authenticator sign-in works.

Do not treat the checklist's administrator MFA requirement as passed until this has been completed.

Only after staging checks pass:

1. Set `APP_ORIGIN` to the final HTTPS domain.
2. Add the domain in Render and follow Render's DNS instructions at your domain provider.
3. Configure the Paystack webhook as `https://YOUR-DOMAIN/api/payments/paystack/webhook`.
4. Configure the Notify callback as `https://YOUR-DOMAIN/api/notify/order-callback`.
5. If using GigPilot, configure its webhook as `https://YOUR-DOMAIN/api/backup/order-callback`, then add `GIGPILOT_WEBHOOK_SECRET` and `GIGPILOT_WEBHOOK_SIGNATURE_HEADER=x-gigpilot-signature` in Render. Keep Notify as the active supplier until a controlled GigPilot order and callback have been verified.
6. Replace Paystack test credentials with live credentials and set `NOTIFY_MODE=live` with the matching `NOTIFY_LIVE_API_KEY` beginning `nd_live_`.
7. Deploy again and place controlled test transactions before announcing the site.

Keep database backups and all secret keys private. Never commit a real `.env` file or paste credentials into chat.

## Financial and alert settings

Optional Render environment variable: `NOTIFY_LOW_BALANCE_GHS=50`. This is the Notify wallet warning threshold in Ghana cedis. The alert is raised only when Notify returns a numeric wallet balance in a recognised response field. Business alerts run every five minutes while the web service is running.

## 8. Automated encrypted backups and restore drills

The application-level download/restore endpoints are useful for an administrator-led backup, but a Render web service's temporary filesystem is not a safe place to keep the only backup. this project includes GitHub Actions workflows so backups are stored outside the Render service:

- `.github/workflows/daily-database-backup.yml` runs daily at 02:15 UTC (and can be run manually). It uses `pg_dump` in custom format, checks the dump with `pg_restore --list`, encrypts it with AES-256, and stores the encrypted artifact for 30 days.
- `.github/workflows/weekly-restore-drill.yml` runs Sundays at 04:30 UTC (and can be run manually). It downloads the latest successful daily backup, decrypts it, restores it into a temporary isolated PostgreSQL 16 service, and checks that the core `users` and `orders` tables exist.

Configure these two **GitHub repository Actions secrets** in the private repository:

| Secret | Value |
| --- | --- |
| `NEBULA_DATABASE_URL` | Render PostgreSQL **External Database URL**. Keep it private. The database must allow connections from GitHub-hosted runners; use the narrowest practical network access controls. |
| `NEBULA_BACKUP_GPG_PASSPHRASE` | A long, unique random passphrase used only to encrypt/decrypt backups. Store a separate secure copy in your password manager. |

Keep the repository private and restrict access to GitHub Actions artifacts because backups contain customer and business records. The encrypted backup artifact is retained for 30 days. The GitHub-hosted runner's temporary unencrypted dump is deleted after encryption and the runner is discarded after the job. GitHub scheduled workflows run from the repository's default branch. Confirm the first scheduled run succeeds, then use **Actions → Weekly database backup restore drill → Run workflow** to perform an immediate restore test.

If Render does not permit secure external database access from GitHub-hosted runners, do not open the database broadly to the internet. Use Render's managed backup/PITR features available on your database plan or a trusted backup runner with restricted network access instead. The workflow is not a substitute for checking Render's own database backup coverage.

The runner's PostgreSQL client must be the same major version as your Render database or newer. The daily workflow stops with a clear message if it is older. The weekly drill restores into a `postgres:16` container, so change that image to your database's major version if it is not 16. Also keep a second copy of backups outside GitHub (for example the admin-page download stored offline), because artifacts expire after 30 days and the passphrase is the only way to open them.

A successful backup job proves that a dump was created and its archive index can be read. A successful weekly restore drill provides stronger evidence that the backup can be restored. Neither is a substitute for periodically checking that important business records and uploaded assets are present after recovery.

## 9. Payment and delivery reconciliation rules

- There is no automatic supplier failover. Notify stays selected unless an administrator deliberately switches to GigPilot in Admin > Supplier routing, and only new orders follow the switch.
- A paid order that is still waiting for a supplier callback after `STALE_PROVIDER_HOURS` (default 3 hours) raises an administrator alert. If it remains unresolved after `STALE_PROVIDER_ESCALATION_HOURS` (default 24 hours), a second urgent alert is raised.
- Administrators must check the supplier dashboard, supplier reference, webhook logs and (where possible) the recipient before deciding the outcome. Never resend an order merely because a callback is late. Never refund while delivery is uncertain.
- For a confirmed failed wallet-paid order, the app uses its unique wallet refund reference to prevent duplicate wallet credits. Paystack refunds remain external refund cases and require the order to be in a final failed state before an administrator can submit them.
- Do not manually edit payment or delivery statuses in the database. Use the admin reconciliation/refund workflows so audit records and wallet ledgers remain consistent.

Optional environment settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `STALE_PROVIDER_HOURS` | `3` | First alert for a paid order accepted by a supplier but not confirmed delivered. |
| `STALE_PROVIDER_ESCALATION_HOURS` | `24` | Urgent escalation for the same unresolved order. |

## 10. Staging test plan before accepting live payments

Use a separate Render staging service and a separate PostgreSQL database. Keep Paystack in test mode and Notify in sandbox mode. Do not use real customer phone numbers or live supplier credentials for these tests.

| Test | Procedure | Expected result |
| --- | --- | --- |
| Repeated checkout click | Submit the same order twice with the same idempotency key. | One order is created; both responses refer to that order. |
| Parallel Paystack initialization | Send two initialization requests for the same order at the same time. | One server-issued reference is retained; the second request is told setup is already in progress or receives the same reference. |
| Duplicate Paystack webhook | Deliver the same successful webhook more than once. | One payment is recorded and one delivery is queued. |
| Verify plus webhook race | Verify the transaction while the success webhook arrives. | Payment changes to Paid once; no duplicate wallet credit or delivery request. |
| Duplicate wallet purchase | Double-tap the wallet purchase action. | One debit and one order; wallet balance is not reduced twice. |
| Insufficient wallet | Attempt a purchase above the available balance. | Purchase is rejected and no order debit is recorded. |
| Supplier timeout after submit | Simulate a timeout where the supplier may have accepted the order. | Order is held for reconciliation; it is not automatically sent to the other supplier and is not refunded. |
| Duplicate supplier callback | Send the same completed/failed callback repeatedly. | Order state and financial ledger change at most once. |
| Late failure after delivery | Deliver a completed callback, then a failed callback. | Delivered order remains delivered; administrators receive a conflict alert. |
| Stale processing escalation | Leave a supplier-accepted paid order without a callback. | First alert at configured 3-hour threshold; urgent escalation at 24 hours; no automatic resend/refund. |
| Manual supplier switch | Switch to GigPilot with complete credentials and package/cost mappings, then switch back. | Only new orders use the selected supplier; existing orders remain tied to their original supplier. |
| Failed wallet delivery | Confirm supplier definitively reports failure after retries. | One wallet refund ledger entry and one matching balance credit. |
| Paystack failed delivery | Confirm a final failure and submit a refund through admin. | No Nebula wallet credit; Paystack refund status is tracked separately. |
| Daily backup | Run the daily backup workflow manually. | Encrypted artifact is created and archive validation passes. |
| Restore drill | Run the weekly restore workflow manually. | Backup decrypts and restores to temporary PostgreSQL; core tables exist. |
| Device/browser checks | Test iPhone Safari, Android Chrome and desktop Chrome/Firefox. | Checkout, account, order tracking and admin workflows remain usable. |

Record each result with Pass/Fail, date, tester and evidence. A source-level test suite passing does not count as passing these external integration and staging tests. Switch to live Paystack/Notify credentials only after all critical payment, delivery, backup and restore checks pass.


## Payment and supplier configuration checks

Before switching to live payment credentials:

1. Confirm `wallet_funding_intents` is present in PostgreSQL.
2. Test one wallet top-up and confirm exactly one `Credit` row appears in `wallet_transactions`.
3. Send the same wallet top-up request twice with the same `Idempotency-Key`; it must reuse the same Paystack reference.
4. Send the same Paystack webhook more than once; the wallet balance must increase only once.
5. Simulate a Paystack timeout and confirm the same reference is checked or reused. Do not create a new reference while the first attempt is unresolved.
6. Create a paid data order, then attempt to rotate the active supplier key. The admin endpoint must block the change while the order is unresolved.
7. Confirm manual supplier switching remains disabled while paid data orders are pending. No automatic supplier failover is enabled.
8. Confirm a GigPilot HTTP 502 is handled according to its supplied API documentation, while a timeout or connection reset remains held for reconciliation.
9. Test wallet refunds and Paystack refunds separately. Wallet refunds must create one wallet ledger entry; Paystack refunds must be reviewed and processed through Paystack, never as wallet credit by default.

The PostgreSQL advisory lock used for supplier configuration is shared by all application instances. Do not remove it from supplier configuration, order creation or delivery claims.

## GigPilot supplier, Paystack fee and alert settings

**Using GigPilot as your supplier.** Add `GIGPILOT_API_KEY` (live key only) and, if you use callbacks, `GIGPILOT_WEBHOOK_SECRET`. The base address defaults to `https://gigpilotpro.org/api/v1`. After deploying, run `npm run gigpilot:sync -- --dry-run`, then `npm run gigpilot:sync` (or use the Admin Import tool) so every sellable bundle has a GigPilot package ID and cost. To send new orders through GigPilot set `ACTIVE_DATA_SUPPLIER=backup`, or switch it in Admin, Supplier routing. The switch is refused while any active bundle is unmapped or any paid order is still in progress.

**Paystack fee.** Customers pay Paystack's processing fee on Mobile Money payments. `PAYSTACK_FEE_PERCENT` (default 1.95) must match your Paystack rate. `PAYSTACK_PASS_FEE=false` turns it off. Change the rate at a quiet time: payments that are mid-flight during the change are held for admin review.

**Alerts and monitoring.** Set `NOTIFY_LOW_BALANCE_GHS` and `GIGPILOT_LOW_BALANCE_GHS`. Point a free uptime monitor at `/api/health`. On a free Render plan the service sleeps when idle, so use a paid always-on plan before taking real orders.

**Known dependency advisories (reviewed for this release).** `npm audit` reports 5 high findings: zod (memory use when validating oversized arrays; fixed only in zod 4, a breaking change) and the Prisma command-line tooling (fixed only in Prisma 7, also breaking). Request bodies are capped at 1 MB and array fields have length limits, and the Prisma CLI runs only at start-up on trusted files, so the practical risk is low. Plan a tested upgrade to zod 4 and Prisma 7 rather than forcing it before launch.

## Updating the website without customers seeing it (maintenance mode)
Small changes (prices, text, announcements, network status) are done in Admin and need no pause. For a code update, especially one that changes payments or the database, pause the website first:
1. Admin, Backup and restore: download a backup.
2. Admin, Website content and appearance, Maintenance mode: tick **Pause the website for customers**, add an optional message and expected return time, then press **Publish changes**. A red banner shows in your admin while it is on. It takes effect within seconds.
3. Deploy your update on Render (push to GitHub or press Manual Deploy). While the new version starts, Render may show its own short "service unavailable" page for up to a minute.
4. Test it yourself: sign in at `/admin`, then open the website in the same browser. You see the real website while customers still see the "we will be back soon" page. Place one small test order.
5. Untick the box and press **Publish changes**. The website opens for customers at once.

What keeps working while it is paused: payment and supplier confirmations (so anyone who paid just before still gets their data), the health check, sign-in and the whole admin console. What stops: browsing, ordering, wallet top-ups and every other customer action. Customers see a plain message that already-paid orders are safe, and search engines are told the pause is temporary.

Server setting (for an emergency, or if you cannot reach Admin): in your hosting Environment settings add `MAINTENANCE_MODE=true` to force the pause on, or `MAINTENANCE_MODE=false` to force it off whatever the Admin box says. Remove the setting to go back to the Admin switch. Changing it restarts the service, which takes a minute or two.


Production administrator MFA is mandatory and enforced by the server. Configure a unique `MFA_ENCRYPTION_KEY` (32 random bytes, represented as 64 hexadecimal characters) and ensure every administrator completes enrolment before using the admin dashboard.

## Final release checklist (v1.31.0)

Do these on staging first, then repeat on the live service.

1. `ADMIN_EMAIL` and `ADMIN_PASSWORD_HASH` are set. After the deploy, check the logs show the migrations `20261208090000_admin_roles`, `20261209090000_single_super_admin_change_requests` and `20261210090000_security_alerts` and `20261211090000_rewards_referrals_config` applied with no error.
2. Sign in to `/admin` as the owner. Open **Admin Management**: you should be the only Super Admin. Create one test Admin with a temporary password.
3. Sign in as the test Admin (a private window). You must be asked to choose a new password first. Afterwards you should **not** see Admin Management, secrets, supplier settings or backup.
4. As the test Admin, change a bundle price and edit the announcement. Confirm the customer website still shows the old values and that the page says the change was sent for approval.
5. As the owner, open **Change approvals**, check the before-and-after list, approve one change and reject the other. Confirm the website now shows only the approved change and that the Admin was notified.
6. Deactivate the test Admin. They must not be able to sign in, and an open session must stop working. Reactivate or leave deactivated.
7. Check **Change history** shows who did each step.
8. On the customer website, open it on a phone using mobile data, check the home page and bundle prices appear within a few seconds, and complete a Paystack **test** payment before switching to live keys.
9. **Held money (abnormal-activity detection).** As the test Admin, debit a test customer wallet by GH₵150. You should be told it was **held for Super Admin approval** and the wallet must not change. As the owner, open **Security alerts**, see the held request with its reasons, enter your password (and two-factor code if on) and press **Approve once**. As the test Admin, submit the same debit again: it now goes through. Submit it a third time: it is held again, because an approval works once.
10. **Rejection.** Hold another one, press **Reject**, and confirm the Admin is told and nothing changed.
11. **Withdrawals stay off.** Signed in as a test customer, a call to `/api/wallet/withdraw` must return 403 and an alert **Withdrawal attempt** must appear for the owner.
12. **Normal activity is not slowed.** A GH₵20 debit for an established customer must go through at once with no hold.
13. Optional: tune `ANOMALY_REVIEW_AMOUNT`, `ANOMALY_HARD_AMOUNT` and `ANOMALY_DAILY_LIMIT` in the environment, redeploy, and repeat step 9 with an amount just under and just over your limit.
14. **Run the automatic check.** From any computer with Node 20 or newer, run `npm run smoke -- https://your-staging-address`. All 11 checks must say PASS. It only reads public pages and sends requests that must be refused, so it is safe to run again on the live site after going live.
15. Reward points: points are valued at what they can really be redeemed for (about GH₵0.014 each at the standard levels). As the test Admin, add 8,000 points to a test customer (about GH₵112): it must be held and appear in **Security alerts** as a points credit. Adding 800 points (about GH₵11) must go straight through.
16. **Rewards settings.** As the owner open **Rewards & referrals**. The form should show the standard values (1 point per GH₵1, minimum 100, six levels, GH₵2 referral reward). As a test Admin the same screen must be read-only. Change points per GH₵1 to 2, enter your password and Save. Place a small test order as a test customer: the points earned should be double.
17. **Referral link.** As a test customer open **Wallet & Rewards > Refer & Earn**. Copy the link, open it in a private window and check the sign-up page has the code filled in. Press **Share on WhatsApp** and check the message contains the link.
18. **Referral status.** Sign up a new test account through the link. As the referrer the friend should show **Waiting for first delivery**. After the friend's first successful paid delivery the referrer's wallet should rise by the referral reward and the status should become **Paid**. Confirming the delivery a second time must not pay again.
19. **Campaign.** Start a campaign with a different reward. Sign up another test friend: they are promised the campaign reward. End the campaign, then complete that friend's first delivery: the referrer still receives the campaign reward (it was locked in).
20. **Limit and pause.** Set the per-referrer limit to 1 and complete two referrals for the same referrer: the second shows as **Earned, unpaid** in **Earned but not yet paid**. Press **Pay now** (with your password) and check the wallet.
21. Put the standard values back when you have finished testing.
22. **Redemption limit.** In **Rewards & referrals** set *Most a customer can redeem in 30 days* to GH₵5 and Save. As a test customer with enough points, redeem the GH₵3 level, then try to redeem it again: the second must be refused with a clear message that says how much is left. Set the limit back to 0 (no limit) afterwards.
23. **Approval threshold.** As the test Admin, credit a test customer's wallet by GH₵49: it goes straight through. Credit GH₵50: it is held for the Super Admin and appears in **Security alerts**. Approve it as the owner, then repeat it as the Admin: it now goes through, once.
24. **Money trail.** As the owner open **Money trail** and press **Check now**. A clean staging site must show *All accounted for*. Check the figures against your own records for the period: customers paid, added to wallets, spent, refunded, paid to suppliers and earned. Press **Export CSV** and open the file.
25. **Wallet top-up is traceable.** Top up a test wallet with a Paystack test card. In **Money trail** the top-up appears under *Customers paid* and *Added to wallets*, the check *Every completed top-up reached a wallet* passes, and the wallet rises by exactly the amount chosen (the Paystack fee is paid by the customer on top).
26. **A payment Nebula did not start is never credited.** Only if you can start a Paystack test payment outside the site: confirm the wallet is NOT credited and that a **Payment needs matching** alert appears for the owner. Acknowledge the alert once you have dealt with it.
27. **Protection status.** At the bottom of **Money trail**, *Protection status* should show: approval at GH₵50 or more, HTTPS only, rate limiting *shared in the database*, API keys encrypted, and *a payment with no saved top-up is never credited*.
28. **Turn on enforced Content-Security-Policy.** On staging, browse the customer site, sign up, top up a wallet with a test card, buy a bundle, and use every admin screen. Then open **Money trail > Protection status**: *Reported* must list nothing. Only then set `CSP_MODE=enforce`, redeploy, and repeat the checkout. If anything breaks, set it back to `report-only`.
29. **Automatic testing.** Put the project on GitHub. The **Tests and security checks** workflow must pass (it applies every migration to a throwaway database and runs all tests, including the real-database money tests). Turn on **Dependabot** in the repository settings so dependency updates arrive as pull requests that run those same tests.
30. **Prove recovery.** In GitHub open **Actions > Weekly restore drill > Run workflow**. It must pass, including the step **Check that the money survived the restore**. A backup that restores but carries unexplained money fails this step. Run it again after any large change.
31. Put the standard reward values, the approval threshold and any test limits back to what you want to run live.

32. **Double-click protection.** As a test customer with enough points, double-click **Redeem** on a level (or press it twice quickly). Exactly one request must appear under your redemption requests; the second click must say you already have a request awaiting review.

### Speed on a phone
Measured on this release: the customer home page is 245 KB but only about 77 KB over the network with Brotli, fonts load without blocking the first paint, the Paystack script is deferred, and a repeat visit costs nothing because the page answers `304 Not Modified`. Keep the database and web service in the same Render region (Frankfurt for Ghana), and use a paid web instance for the live site so it never sleeps.
