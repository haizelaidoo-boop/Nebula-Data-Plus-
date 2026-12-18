# Nebula Data Plus

Nebula Data Plus is a Ghana-focused data bundle platform. The customer website and administrator console run on Node.js and Express, with PostgreSQL managed through Prisma. Payments use Paystack, while Notify Reseller handles bundle delivery. The application also includes customer wallets, referrals, loyalty rewards, order tracking, delivery notifications, business expense tracking, automated operational alerts and financial reporting.

Current release: **v1.31.0**. Release notes are in `CHANGELOG.md`.

## Financial controls and the money trail
One rule runs through the site: **no money is credited, deducted, refunded or paid out without a record that can be found again.**

**Money trail** (admin console, *Money trail*). Pick a period and press **Check now**. It answers, from the financial records themselves:
- how much customers paid in (Paystack or mobile-money payments, and wallet top-ups);
- how much was added to customer wallets, and why (top-ups, referral rewards, redemptions, administrator credits, refunds);
- how much customers spent, from wallets and paid directly;
- how much was refunded, back to Paystack and back to wallets;
- how much was paid to Notify and GigPilot (the recorded supplier cost of what each delivered);
- how much the business earned (revenue minus supplier cost minus expenses);
- **whether any money is missing or unaccounted for.**

The last answer comes from fifteen read-only checks, for example: every wallet equals its own ledger; every completed top-up reached a wallet; every wallet-paid order was charged; every delivered order was paid for; every paid order was delivered or refunded; every completed Paystack refund has a Paystack record; no wallet is below zero; no payment is waiting to be matched. Each check says in plain English what it found and what it means. A check that could not run is reported as **not checked**, never as fine. **Export CSV** saves the whole page.

The same checks run every hour in the background. A failed critical check alerts the Super Admin (once a day per problem), and they run on every restored backup (see below). You can also run them yourself against any database: `npm run money:check`.

**Approval threshold.** An Admin's wallet credit, refund or reward payout of **GH₵50 or more** (`FINANCIAL_APPROVAL_THRESHOLD`) is always held for the Super Admin, whatever else the safety check thinks. Smaller ones go through unless the abnormal-activity check finds them unusual.

**Paystack and wallet funding.** The webhook must carry a valid signature; the payment must be successful, in GHS, for the right customer and the exact amount saved before the customer left for checkout; and a payment can be credited once only. A real payment that has **no** saved top-up (for example one started outside Nebula) is **never credited automatically**: it is reported to the Super Admin with its Paystack reference and shows as a failed check in the Money trail until dealt with.

**Duplicate protection.** Orders, supplier requests and refunds carry unique keys, so confirming or retrying the same thing twice cannot pay, deliver or refund twice.

**Keys and database.** API keys can be stored encrypted in the database; secrets are removed from log output, including passwords inside connection strings; backups are encrypted.

**Backups and tested recovery.** A daily encrypted database backup runs on GitHub. Every week a **restore drill** decrypts the latest backup, restores it into a temporary database, and then runs the money checks on the restored copy. A backup that restores but carries unexplained money fails the drill.

**Rate limiting and headers.** Sign-in, sign-up, password reset, two-factor, purchase, wallet and secrets limits are counted in the database, so they survive restarts and hold across servers. Security headers are always sent (HTTPS only, no sniffing, no framing, browser features the site never uses switched off). Content-Security-Policy starts in report-only mode and reports violations; switch `CSP_MODE=enforce` once the report is clean (see the deployment checklist).

**Testing and dependency updates.** Every change and pull request runs the full test suite, applies every migration to a throwaway database, runs the real-database money tests and audits dependencies. Dependabot opens weekly pull requests for updates. To run the real-database tests yourself, point `TEST_DATABASE_URL` at a **throwaway** PostgreSQL database that has all migrations applied (the tests empty its money tables).

**Maximum redemption per customer.** In *Rewards & referrals* the Super Admin can set the most a customer may redeem in any 30 days (GH₵0 means no limit, which is how the site behaves until you set one). Pending and approved requests count; rejected ones do not.

## Abnormal-activity detection
The site now watches itself. When an **Admin** starts a money movement (wallet debit or credit, refund approval, reward payout) the server scores it. Normal activity is untouched. If it looks unusual, nothing changes: the request is **held**, the Super Admin is told, and it only works after the Super Admin opens **Security alerts**, enters their password (and two-factor code when two-factor is on) and presses **Approve once**. The Admin then submits it again within 30 minutes. The approval works one time, for that Admin, for that exact amount and customer.

What raises a flag: a large amount (GH₵100 or more is reviewed, GH₵200 or more is a strong signal, and GH₵500 in total per administrator in 24 hours counts against them), an amount far above that customer's usual spend, a debit that takes most of a wallet, a brand-new customer account, a recent password reset (possible takeover), many movements in an hour, a large 24-hour total, repeated amounts, amounts kept just under the limit, and night-time activity. One signal is usually enough to look; several together are blocked until the Super Admin gives a reason.

Also reported to the Super Admin: attempts to call the disabled withdrawal endpoints (still refused), an Admin making dozens of changes in minutes (they are paused for 15 minutes), an administrator signing in from a new network address, and repeated failed sign-ins from one address.

Reward-point changes are covered too, valued at what the points can really be redeemed for (from your reward levels). After any deploy run `npm run smoke -- https://your-site` for a quick read-only health and security check.

Limits are tunable with `ANOMALY_REVIEW_AMOUNT`, `ANOMALY_HARD_AMOUNT` and `ANOMALY_DAILY_LIMIT` (see `.env.example`). Customer payments, Paystack, wallet funding and supplier delivery are not touched.

## Administrator accounts and approvals
There is **one** administrator console at `/admin` and **exactly one Super Admin**: the owner, set by `ADMIN_EMAIL`. Every other staff member is an **Admin**.

| | Admin | Super Admin (owner) |
|---|---|---|
| Orders, customers, refunds, wallets, reports, expenses | Yes (existing controls unchanged) | Yes |
| Website content, appearance, announcement, maintenance message | Prepares a change, **goes live only after approval** | Applies at once |
| Bundles: new bundle, prices, validity, visibility, supplier package ids | Prepares a change, **goes live only after approval** | Applies at once |
| Switch a bundle in or out of stock | At once (so a sold-out bundle can be hidden quickly) | At once |
| API keys and secrets, supplier choice and imports, webhook setup, database backup and restore, service products | **Not allowed** | Yes |
| Admin Management (create, activate or deactivate Admins, set a temporary password) | **Not allowed** | Yes |
| Review change requests (approve or reject, with a note) | **Not allowed** (can withdraw their own) | Yes |

How approval works: an Admin saves a website or bundle change, the page says it was sent to the Super Admin, and nothing changes for customers. The Super Admin sees a before-and-after list under **Change approvals**, approves or rejects, and the Admin is notified. The change is checked again at the moment of approval. Who requested it, who approved it and when are in the change history.

Rules enforced by the server and the database, not just the page:

- There can be only one Super Admin. The database itself rejects a second one, and at every start the server makes sure the only Super Admin is the `ADMIN_EMAIL` account (anyone else left at that level by an older release becomes Admin).
- Nobody can promote anyone to Super Admin, and the Super Admin cannot be deactivated, demoted or deleted.
- Administrator accounts are never deleted, so the change history always points at a real person. Deactivate instead: a deactivated Admin is refused at sign-in and on every request, even with a session that is still valid.
- Every account change needs the Super Admin's own password, and every change and refused attempt is written to the change history.
- A new or reset Admin has a temporary password (12+ characters, upper and lower case, and a number) and must choose their own before using the console. Two-factor enrolment works as before, including `ADMIN_MFA_SETUP_KEY` if you use one.
- If you change `ADMIN_EMAIL`, the new address becomes the Super Admin and the old one becomes an Admin.

Customer pages, wallets, payments, orders and supplier delivery behave as before.

## Financial security controls
- Customer wallet withdrawals are disabled server-side.
- Manual customer wallet credits and debits are applied by one authenticated administrator. Every adjustment requires a reason and is recorded in the audit log and wallet ledger. There is no GH₵500 approval threshold or second-administrator requirement.
- Older wallet adjustment requests already pending from a previous release remain reviewable by one administrator. Reviewing those legacy requests requires a recent administrator MFA check.
- The admin **Financial Security Centre** shows pending wallet adjustment requests and a daily reconciliation of wallet funding intents against wallet ledger credits.
- Revoked session IDs are persisted in PostgreSQL and checked by authenticated routes.
- Deploy the `20261207110000_financial_security_controls` migration before serving traffic. Use `npm run start:prod` or `npm run prisma:deploy` before starting the app. Back up the database first and verify the migration on staging.
- Keep administrator accounts private and protected with MFA. Do not share administrator logins.


## Project layout

| Path | What it is | Who can see it |
|---|---|---|
| `public/index.html` | The **customer site**: one self-contained file (its CSS and JavaScript are inside it), so it looks the same when opened straight from disk, previewed alone, or served | Everyone |
| `public/admin.html` | The **administrator console**, served at `/admin`; also self-contained | Reachable by anyone, but it holds no data and shows only a sign-in until an administrator signs in. Administrator MFA is mandatory in production. Configure `MFA_ENCRYPTION_KEY` as described below. Development can enable MFA with `ADMIN_MFA_REQUIRED=true`. Never indexed, never cached |
| `server.js`, `lib/` | API, payments, delivery worker, Notify callbacks | Server only |

The two sign-in doors are separate: the customer login refuses administrator accounts and `/admin` refuses customer accounts (both answer with the same generic message). The public site contains **no** admin code, endpoints or wording; `npm test` fails if that ever regresses.

**Colour theme.** The site follows each visitor's local time: light mode from 06:00 to 18:00 and dark mode overnight. The theme control can temporarily switch modes; that manual choice ends at the next scheduled change.

## Architecture

`Customer/PWA → Express API → Prisma → PostgreSQL`

Payment: `order created → server initialises Paystack (server-issued reference) → InlineJS popup → verify + webhook (amount, GHS, reference, order metadata) → paid → delivery queue`

Delivery: `Queued → manually selected supplier (Notify or GigPilot) → Processing / Reconciliation → Delivered | Failed`. Wallet-paid failures may be credited back to the Nebula wallet. Paystack-paid failures create an external refund review and are never converted into wallet credit automatically. GigPilot is selected manually; automatic supplier switching remains disabled.


## Financial management and business alerts

The administrator console includes a Financial Management section for recording business expenses (supplier, marketing, internet, transport, utilities, salaries, office, bank charges and other categories). Expense creation, edits and deletions are written to the audit history. Financial reports can be filtered by date and grouped daily, weekly or monthly, and include paid revenue, order count, captured delivery cost, gross profit, recorded expenses, net profit and payment-method/category breakdowns. Reports can be downloaded as CSV.

Order cost is captured as a snapshot when the order is created. This prevents later bundle cost edits from rewriting the cost basis of new orders. Older orders created before cost snapshots were introduced have none; they remain included in revenue but not in cost of goods. The report displays cost coverage so older records are not presented as fully costed profit. Add or verify bundle cost prices in Products before relying on profit figures.

Business alerts are checked every five minutes. Current checks include paid orders still pending/processing after 45 minutes, elevated failed-order activity, and low Notify wallet balance when the Notify `/wallet` response contains a recognised numeric balance. Set `NOTIFY_LOW_BALANCE_GHS` (default GH₵50) to choose the low-balance threshold. Alerts are deduplicated, appear in the administrator console, and can be marked resolved. Supplier balance alerts cannot be produced if the provider does not expose a readable balance in its wallet response.

## Setup

Requirements: Node.js 20+, PostgreSQL, a Paystack account.

1. Copy `.env.example` to `.env` and fill it in (see comments in the file).
2. `JWT_SECRET`: 32+ random bytes. `ADMIN_PASSWORD_HASH`: an Argon2id hash (never the plaintext).
3. In production set `NODE_ENV=production`, `APP_ORIGIN=https://your-domain` (no trailing slash) and the live Paystack keys.
4. Paystack dashboard → webhook URL: `https://YOUR-DOMAIN/api/payments/paystack/webhook`
5. Install and migrate:

```bash
npm ci
npm run prisma:deploy
npm start
```

`prisma` is a normal dependency, so `npm ci --omit=dev` works in production. Dependency versions are pinned and `package-lock.json` is included. `npm run start:prod` runs `prisma migrate deploy` and then starts the server; use it as your start command, or run `npm run prisma:deploy` yourself on every deploy (it only applies new migrations). `robots.txt` and `sitemap.xml` are generated from `APP_ORIGIN`.

## Appearance

The site automatically uses the white-and-green light theme from 06:00 to 18:00 local time and dark mode overnight. Visitors can use the theme control to switch modes manually until the next scheduled change. The pages respect the device's reduced-motion preference.

Theme colours are defined in the CSS variables near the top of `public/index.html` and kept in sync with the administrator page.

## Checks

```bash
npm run check   # syntax check
npm test        # unit tests for payment-matching and delivery helpers
```

## Automatic data delivery

Notify Reseller is the active delivery integration. Keep its sandbox and live API keys in hosting environment variables (`NOTIFY_SANDBOX_API_KEY` and `NOTIFY_LIVE_API_KEY`). The selected `NOTIFY_MODE` determines which correctly prefixed key is used. Each active bundle needs its matching Notify package ID. The application does not use legacy generic delivery-provider records or fall back to them.

**GigPilot backup supplier.** Notify remains selected by default. GigPilot can be selected manually under Admin → Supplier routing after its production API key, webhook signing secret, package IDs and per-bundle backup costs have been configured. New orders snapshot the selected supplier, so changing the setting later does not move existing orders. Automatic failover is not implemented. An uncertain supplier response is held for reconciliation and is never blindly sent to the other supplier. Before switching live traffic to GigPilot, verify its wallet balance, package mappings and at least one low-value real order.

**Mode switching.** Switching Notify between sandbox and live is blocked while any submitted or held order could still need a callback signed with the current key. Resolve those orders first; do not override this protection.

**Manual completion.** An administrator can mark a paid order completed only with an explicit confirmation and a note. The note is stored in the audit log.

**Retries and refunds.** Delivery attempts use a controlled retry queue. Ambiguous supplier submissions are held for reconciliation rather than blindly resubmitted. If a provider reports a definite failure, the normal failure/refund workflow applies.

If the selected supplier key or package mapping is missing, new orders are blocked before payment. Paid orders are held safely if a delivery connection is unavailable; no legacy provider is used. Paystack initialization is protected by a database lock and reuses one server-issued reference per order to reduce duplicate-charge risk.

## Notifications

In-app notifications are stored for every account. WhatsApp/SMS go out only when an order is delivered, once per order and channel (WhatsApp first, SMS if WhatsApp fails).

- WhatsApp Cloud API: `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_DELIVERY_TEMPLATE` (approved template, 4 body variables: bundle, recipient, order ID, amount), `WHATSAPP_TEMPLATE_LANGUAGE`; or `WHATSAPP_WEBHOOK_URL`.
- SMS: `HUBTEL_SMS_URL`, `HUBTEL_CLIENT_ID`, `HUBTEL_CLIENT_SECRET`, `HUBTEL_SENDER_ID`; or `SMS_WEBHOOK_URL`.

Webhook adapters receive `{ phone, type, title, message }`.

## Customer growth features

Run `npm run prisma:deploy` before starting a release that includes these features.

- **Coupons:** the Super Admin can create fixed-amount or percentage codes in Admin → Rewards & referrals. Optional expiry, total-use and per-customer limits are enforced on the server. A single coupon may be used on a retail data order; coupons do not stack and are not accepted on agent-priced orders. Coupon management and backend validation remain available, but the customer checkout control is temporarily hidden.
- **Magic-link sign-in:** customers can request a one-time sign-in link by SMS or email from the login page. Links expire after 15 minutes, can only be used once, and the request response does not confirm whether an account exists. SMS uses the configured Hubtel or SMS webhook sender. Configure `EMAIL_WEBHOOK_URL` for email; it must be a public HTTPS endpoint and receives `POST` JSON `{ "to", "subject", "text" }`.
- **Agent API:** only approved agents can access the portal from My Account → Agent API or use their API keys. Sandbox requests never create real orders or payments. An agent requests live access in the portal; the Super Admin approves it before a live key can be created. Keys are shown once and only their hash is stored. API requests use `Authorization: Bearer <key>`. Endpoints are `GET /api/reseller/v1/catalog`, `POST /api/reseller/v1/quote` and `POST /api/reseller/v1/orders`; live order requests also require a unique `Idempotency-Key`. Orders can use the agent's wallet or the existing Paystack initialize/verify endpoints. Webhooks are HTTPS-only, sent only to public hosts, signed with HMAC-SHA256 in `x-nebula-signature`, and retried with bounded backoff.
- **Bulk quotes:** approved agents can validate and quote one bundle for up to 100 unique Ghana numbers. A quote creates no orders and collects no payment. Selecting a recipient fills the normal checkout; each order is created and paid for separately.
- **Home wallet balance:** signed-in customers see their current balance in full on the storefront home page; guests do not see account wallet details.
- **Data top-up help:** the home-page “Data top-up not reflecting?” card, troubleshooting guidance and refund-review actions are visible only to signed-in account holders. Guests can still use generic Track Order to check payment and delivery status, but do not see the account-only recovery guidance or refund form.

## Pricing and catalogue

Default bundles are created on first start. After that the database is the source of truth: prices, validity, cost and active flags edited in the admin panel are never overwritten by a restart or deploy. Bundles newly added to `DATA` in `server.js` are created on the next start; existing ones are left alone.

## Top-up not reflecting (Transaction Recovery Portal)
A customer who paid with Paystack but does not see the money in their wallet can open **Wallet & Rewards** and use the **Top-up not reflecting?** card. They paste the Paystack transaction reference from their receipt, email or SMS and press **Check my top-up**.
- This wallet-funding recovery is signed-in only and never credits an anonymous guest order. To check a data purchase that has not arrived, use the public data-order status checker with the order ID and recipient phone.
- The server asks Paystack what happened to that reference (`POST /api/wallet/recover`, signed-in customers only, 10 checks per 15 minutes).
- If it is a successful wallet top-up that this customer started, it is added to the wallet exactly once, through the same saved top-up record used by the normal verification. Checking again never adds it twice.
- Anything else gets a plain answer: still processing, not completed, failed, reversed, reference not found, not a wallet top-up, or not matched to this account. Nothing is shown about anyone else's payment.
- A real payment that cannot be matched safely (no saved top-up, a different amount, or a top-up already marked failed) is **never credited automatically**. The customer is told the team has been informed, and the Super Admin gets a "Payment needs matching" alert with the reference, once per reference.
- Every check is written to the audit log as `WALLET_RECOVERY_CHECK`.

## Loyalty and referrals

Everything here is configurable by the Super Admin in **Rewards & referrals** (no code change or redeploy). A new install starts with the standard values below, so nothing changes until you change it.

**Loyalty rewards**
- Points earned per GH₵1 spent (standard: 1), awarded once after a successful delivery. Fractions are allowed (for example 2.5); points are always whole numbers, rounded down.
- Redemption levels (standard: 100→GH₵1, 250→GH₵3, 500→GH₵5, 1,000→GH₵12, 2,500→GH₵30, 5,000→GH₵70). Add, edit or remove up to twelve; the cash value of each is yours to set.
- A minimum number of points to redeem, and an on/off switch. Switching rewards off pauses earning and redeeming; points customers already have are kept.
- Safety: a level that pays more than 10 pesewas per point is refused as a probable typing mistake, and the points-adjustment safety check always uses your current levels.
- Redemption requests are still reviewed by an administrator, and a request keeps the value it was made at even if you change the levels afterwards.

**Refer & Earn**
- Each customer gets a **referral link** (and still has a code). The link opens the sign-up page with the code filled in; it is remembered for 30 days. `/r/CODE` is a short form of the same link.
- Customers can **share on WhatsApp**, **copy the link** or **copy the code** from their wallet page.
- Every referral moves through **Pending** (signed up) → **Rewarded** (the friend's first successful paid delivery pays the referrer's wallet, once). If Refer & Earn is paused, or the referrer reached their limit, the reward is **Qualified** (earned, not yet paid) and the Super Admin is told, then pays it with one button.
- The standard reward is GH₵2 and is configurable. You can also set a limit on rewards paid per referrer.
- **Promotional campaigns** pay a different reward for a period (for example a weekend double). The reward is **locked in when the friend signs up**, so changing or ending a campaign never alters a promise already made. If several campaigns are live, the best-paying one applies.
- **Statistics:** signed up, waiting, earned unpaid, paid, amount paid out, conversion rate, a row per campaign, and top referrers. Customers see their own sign-ups (first names only), statuses and earnings.
- Protections: nobody can refer themselves, staff codes are not valid, a code cannot be added after a first delivery, one referral per friend, and many sign-ups under one code in an hour alert the Super Admin.
- Every settings change, campaign and payment is recorded in the change history with who did it.
- Unique constraints prevent duplicates; the worker repairs awards missed by a transient error.

## Who can see what (access control)

| Who | Can reach |
| --- | --- |
| Anyone (not logged in) | Public catalogue (network, size, price, validity only), settings text, masked live delivery board, order tracking by order number (recipient shown masked), checkout |
| Logged-in customer | Everything above plus **only their own** orders, wallet, loyalty points, referrals and notifications |
| Admin (password; MFA optional) | The `/api/admin/*` area: all orders, analytics and profit, cost prices, supplier settings, audit logs, website settings, reconciliation and manual order changes |

How it is enforced, always on the **server** (the page hiding a panel is only cosmetic):
- All 14 `/api/admin/*` routes require a valid session, the `admin` role read from the database (never from the browser), and a valid administrator session. In production, every administrator session must also complete MFA. Development can enable this requirement with `ADMIN_MFA_REQUIRED=true`. Customers get 403 and logged-out visitors get 401.
- The public product list returns only network, size, price, validity and the popular/featured flags. Your **cost price is never sent** to the browser; it exists only in admin responses.
- Customer routes always filter by the logged-in user's id; there is no endpoint that lets a user edit their own role. Sign-up ignores any `role` sent by a client and always creates a customer.
- Every response under `/api` is `Cache-Control: no-store`, so account and admin data cannot be replayed from a browser, proxy or CDN cache on a shared computer.
- `npm test` fails if any `/api/admin` route loses its `auth`/`requireAdmin` guard or if the public catalogue starts returning raw database rows. Keep that in mind when adding routes: anything admin-only must live under `/api/admin/` with both guards.

Things that are visible by design: anyone can open the separate `/admin` sign-in page, but it exposes no administrative records or controls before a valid admin session. Order tracking works for anyone who knows the order number and matching recipient verification details; only masked recipient details are displayed.

## Admin two-factor authentication (MFA)

Administrator two-factor authentication is mandatory in production. The server enforces MFA even if `ADMIN_MFA_REQUIRED=false` is accidentally configured. Development can enable MFA with `ADMIN_MFA_REQUIRED=true`. Production requires a separately generated `MFA_ENCRYPTION_KEY`. When enabled, the server enforces the second factor before creating an admin session.

**When enabling MFA:**
1. Set `MFA_ENCRYPTION_KEY` in the server environment (see `.env.example`). It is required in production when MFA is enabled.
2. Deploy (`npm run start:prod` applies the new migration) and open `https://YOUR-DOMAIN/admin`.
3. Sign in with the admin email and password, then complete the enrolment flow shown by the admin console.
4. Save the 10 **recovery codes** shown (copy or download). They are displayed only once; each works one time if you lose your phone.

For extra protection, set `ADMIN_MFA_SETUP_KEY` to a secret only the authorised setup person knows, then remove it after enrolment.

**Daily use when MFA is enabled:** password, then the 6-digit code (or a recovery code). Admin → **Security & two-factor authentication** shows the status and how many recovery codes are left, and lets you generate a new set (needs a current 6-digit code; the old codes stop working).

**Lost phone and lost recovery codes?** On the server run `npm run admin:mfa-reset -- admin@example.com`, then sign in and enrol again. If an admin is only locked out after too many wrong codes, `npm run admin:mfa-unlock -- admin@example.com` clears it (the lock also expires by itself after 15 minutes). These commands need server shell access and the database, so they cannot be triggered from the website.

**Production rule:** administrator MFA is always required in production. `ADMIN_MFA_REQUIRED=false` cannot disable it there. Development remains configurable. Existing administrator enrolments are retained; each administrator must complete MFA before receiving an admin session.

How it is protected:
- Standard TOTP (RFC 6238: SHA-1, 6 digits, 30 seconds, one step of clock drift allowed), verified against the RFC test vectors.
- Each code works **once**: the accepted time step is stored and a replayed or shoulder-surfed code is rejected.
- The authenticator secret is encrypted at rest with AES-256-GCM using `MFA_ENCRYPTION_KEY`. Recovery codes are stored only as keyed hashes and are single use.
- 5 wrong codes in a row lock that account for 15 minutes (`MFA_MAX_FAILURES`, `MFA_LOCK_MINUTES`). The counter is stored in the database, so it survives restarts and works across servers. All failures, locks, enrolments and recovery-code use go to the audit log.
- Between the password and the code the browser holds a 5-minute, `httpOnly`, `SameSite=Strict` challenge cookie that is scoped to the MFA endpoints and uses a different token audience, so it can never act as a session (and a session can never act as a challenge).
- Enabling or disabling MFA changes the required sign-in flow. Administrators should sign out and sign in again after changing the setting.
- Back up `MFA_ENCRYPTION_KEY` separately from the database. Do not change it afterwards: existing enrolments would become unreadable (recover with `admin:mfa-reset`). Do not reuse `JWT_SECRET` for it.

## Security notes

- Payments are matched by a server-issued reference, the order's own metadata, GHS and exact amount, in both verify and webhook.
- Webhook signature: HMAC-SHA512 over the raw body, constant-time comparison.
- Sessions: 2-hour JWT in an `httpOnly`, `sameSite=lax` cookie (`secure` in production). Browser POSTs must come from `APP_ORIGIN` (add the `www` variant to `ALLOWED_ORIGINS` if you use both).
- CSP defaults to report-only. After a test checkout with the browser console open, set `CSP_MODE=enforce`.
- Rate limits are in memory, per instance; use a shared store if you run several instances.

## Production checklist

- [ ] HTTPS, `NODE_ENV=production`, correct `APP_ORIGIN`.
- [ ] Live Paystack keys and webhook configured; one real test payment per network.
- [ ] Notify sandbox beneficiary verification, order submission and callback tested; each active bundle has the correct Notify package ID.
- [ ] Test a failed delivery end to end (account order → wallet refund; guest order → manual refund flag).
- [ ] Backups and monitoring; alert on `[CRITICAL]` and `[ACTION REQUIRED]` log lines.
- [ ] If MFA is enabled, `MFA_ENCRYPTION_KEY` is set and backed up separately; recovery codes are stored safely.
- [ ] Run `npm audit` regularly and review dependency advisories before deployment.
- [ ] Never commit `.env`.


## Refund handling
- Customers can submit a refund review request from **Track Order**. Signed-in orders require the matching account; guest orders require the exact recipient phone number. Requests are allowed only for confirmed paid, undelivered orders that have failed or have remained unresolved for at least 24 hours (failed orders can be reviewed immediately).
- The administrator reviews the case under **Admin Dashboard → Refund requests**. Approval is blocked unless the order's delivery status is finally `Failed`, payment is confirmed as `Paid`, and the order was not delivered.
- Paystack refunds are submitted server-side using `PAYSTACK_SECRET_KEY`. Do not put secret keys in frontend code or GitHub. Paystack's API is asynchronous; a refund is only marked completed after a `refund.processed` response or a processed API response.
- Configure the Paystack webhook URL as `https://YOUR-DOMAIN/api/payments/paystack/webhook` and enable the `charge.success`, `refund.pending`, `refund.processing`, `refund.needs-attention`, `refund.processed`, and `refund.failed` events. The existing webhook verifies Paystack's `x-paystack-signature`.
- A network timeout while submitting a refund creates `SubmissionUnknown`. Check the Paystack dashboard and reconcile it manually before any retry. Do not submit the same refund again blindly. Provider `needs-attention` and `failed` statuses also require admin follow-up.
- Wallet-paid orders that permanently fail are refunded to the customer's Nebula wallet by the existing idempotent wallet ledger. Guest orders that permanently fail create an admin refund case. A Paystack refund returning `processed` can still take additional time to appear in the customer's payment account. Paystack transaction fees may not be returned by the provider.
- Run `npm run prisma:deploy` during deployment to create the `refund_cases` table. Verify with Paystack test keys before live use.

## Notify Reseller API webhook integration
The admin dashboard now includes **Webhook Settings** for the Notify Reseller API. Set `NOTIFY_MODE=sandbox` and `NOTIFY_SANDBOX_API_KEY` in your hosting provider's environment settings first. You may store both sandbox and live keys, but only the key matching `NOTIFY_MODE` is used. Do not paste API keys into the browser or commit them to GitHub.

1. Set `APP_ORIGIN` to your final HTTPS website URL.
2. Add `NOTIFY_MODE=sandbox` and `NOTIFY_SANDBOX_API_KEY=nd_test_...` in Render Environment. Add `NOTIFY_LIVE_API_KEY=nd_live_...` as a separate secret if available, but leave it unused during testing.
3. Deploy/restart the service.
4. Sign in as admin, open **Webhook Settings**, select **Save Webhook**, then **Test Webhook**.
5. Use **Test API / Load Plans** to confirm the key can read plans.
6. Run sandbox-only tests. After they pass, change only `NOTIFY_MODE` to `live`; confirm `NOTIFY_LIVE_API_KEY` is a valid `nd_live_...` key. Restart/redeploy and verify the admin page reports live mode before accepting real orders.

Callback URL format: `https://YOUR-DOMAIN/api/notify/order-callback`. The receiver verifies `X-Webhook-Signature` with HMAC-SHA256 using the configured Notify API key. It updates local orders only when the provider reference matches a known local order ID or payment reference; unknown references are logged as unmatched and are not used to create or charge orders. Ensure the order-placement integration stores the provider's reference in a local order field before relying on callbacks to update fulfillment status.

**Scope note:** this update adds the authenticated API-key check, provider plans test, webhook registration/test controls, and signed webhook receiver. It does not automatically replace the current checkout/payment flow with Notify's separate Pay & Order flow. Confirm your checkout and provider-order creation integration before accepting live orders.


## Separate Notify sandbox and live environments
- `NOTIFY_MODE` defaults to `sandbox`. The server uses only `NOTIFY_SANDBOX_API_KEY` in sandbox mode and only `NOTIFY_LIVE_API_KEY` in live mode. A missing or wrongly-prefixed key disables Notify requests instead of falling back to the other environment.
- Sandbox orders are simulations and do not deliver real data. Keep Paystack in test mode while testing payment flows; configure matching Paystack test/live keys separately before accepting real payments.
- To go live, first verify stock blocking, payment confirmation, provider package mapping, webhook signature, delivery status, and refund review in sandbox. Then change `NOTIFY_MODE=live`, verify the admin status and webhook under the live key, and perform a controlled low-value live test.

## Bundle stock and Notify order flow
- Admin → Products lets you filter by network, stock status, and bundle search. Each bundle has its own **Out of stock** toggle; clicking **Update** persists it. Visitors still see the bundle marked unavailable, but cannot select it. The server independently rejects checkout for out-of-stock bundles.
- Add each provider `package_id` to the matching bundle Notify package ID field. Use IDs returned by Admin → Webhook Settings → Test API / Load Plans. AirtelTigo is sent to Notify as `AT`.
- With the selected Notify key configured, paid orders are submitted to Notify `/order`. A successful API response means submitted, not delivered; only a verified signed webhook marks an order delivered. Do not enable live sales until mappings, webhook test, and a real low-value order are verified.
- Use `NOTIFY_MODE=sandbox` with `NOTIFY_SANDBOX_API_KEY=nd_test_...` first. Switch `NOTIFY_MODE=live` only after sandbox checks and when `NOTIFY_LIVE_API_KEY=nd_live_...` is configured. Never paste API keys into chat, HTML, GitHub, or screenshots.
- Notify order API charges your reseller wallet. Customer payment remains handled by the site configured Paystack checkout. Confirm margins and wallet balance before live orders.
- Provider-reported failures create a refund review case. Admin must confirm the order was not delivered and reconcile payment before submitting a Paystack refund.

## Updated bundle prices and Notify package ID sync
The customer-facing catalogue prices are stored in `data/bundle-pricing.json`. To fetch current Notify package IDs and provider costs, and synchronize them into the configured database, set `DATABASE_URL`, `NOTIFY_MODE`, and the matching Notify API key in the environment, then run:

```bash
npm run notify:sync
```

Use `NOTIFY_MODE=sandbox` with an `nd_test_...` key for a test sync, or `NOTIFY_MODE=live` with an `nd_live_...` key to fetch live package IDs/costs. Keep API keys in deployment environment variables, never in source files or chat. Run the script from a trusted deployment shell with the intended database selected. It updates the selling prices from `data/bundle-pricing.json`, matches packages by network and exact GB size, and records the returned Notify `package_id` and provider cost. If a size is not returned by Notify, that bundle is left unchanged and listed in the output.

**Price check:** the supplied Telecel 30GB price was written as GH₵16.50, which is below the provider cost (about GH₵114), so it is stored as GH₵116.50 assuming a missing leading 1. Confirm this. The script prints a PRICE BELOW COST warning for any bundle that would sell at a loss. Run `npm run notify:sync -- --dry-run` first to preview package IDs, costs and warnings without touching the database.

This script synchronizes package metadata; it does not prove a successful live customer delivery. Test in sandbox first and verify package mapping and delivery behavior before switching live.

## Bulk stock controls
Admin → Products: tick bundles and use **Mark selected out of stock / back in stock**, or choose a network in the filter and use **Whole network out of stock / back in stock**. A summary line shows how many bundles are out of stock per network. If every bundle on a network is out of stock, visitors see a notice on that network.

## Refund handling (summary)
- Wallet-paid orders that fail at the provider are refunded to the customer wallet automatically (one ledger entry per order, so it cannot repeat).
- Paystack-paid orders: the customer submits a refund request (guests need the order ID and recipient phone; signed-in customers use their account). It is allowed only for paid, undelivered orders that have failed or stayed unresolved for at least 24 hours. A provider failure also opens a case automatically.
- Admin → Refund requests: approve or reject with a note. Approval is allowed only when delivery has finally failed; it then calls Paystack's refund API once, and the status follows Paystack (Processing, Completed, Failed, NeedsAttention). If Paystack's reply is lost the case is locked as SubmissionUnknown for manual checking.
- Delivered orders are not refundable.

## Notify Reseller integration
Nebula uses Notify as its only automatic data-delivery provider. The old generic provider settings may remain in the hosting environment for reference, but the application does not fall back to them. If the active Notify key is missing or invalid, new orders are paused rather than sent to another supplier.

Configure these environment variables on the existing host (never in public HTML or Git):

- `NOTIFY_MODE=sandbox` while testing.
- `NOTIFY_SANDBOX_API_KEY=nd_test_...` for sandbox tests.
- `NOTIFY_LIVE_API_KEY=nd_live_...` for production after sandbox acceptance.
- `NOTIFY_API_BASE_URL=https://onlinesmsnotifygh.com/api/reseller` (or leave the default).
- Keep `APP_ORIGIN` set to the exact public HTTPS website origin.

Only the key selected by `NOTIFY_MODE` is used. Start in sandbox, sync and review package mappings, configure the webhook from Admin → Webhook Settings, then use Notify's webhook test. Sandbox orders are simulations and do not deliver real data. Do not switch to live until the package mappings, retail margins, callback and test orders have been checked.

When a customer selects an MTN bundle and enters a complete 10-digit Ghana phone number, the website automatically checks it against Notify's beneficiary list after a short pause. Customers can also retry the check manually. This sends the number to Notify; its API may record ineligible numbers for future approval. The server independently checks eligibility during order processing; ineligible or temporarily unverified MTN orders follow the pending-verification queue below, and delivery proceeds only after Notify approves the number.

The existing Nebula Paystack checkout and wallet accounting remain active. Notify Pay & Order is not enabled in this release because it would move the payment confirmation and profit settlement path to Notify; it should only be adopted after reconciling the reseller user ID, checkout amount, profit ledger, refunds and customer wallet accounting.

Package sync: `npm run notify:sync` fetches plans using the currently selected environment. Run it against sandbox first and review the output. Existing customer-facing bundle prices are preserved; package IDs and provider costs are updated.

### MTN beneficiary verification queue
Unverified MTN numbers are allowed to place and pay for orders. Paid orders remain in a pending-verification queue until Notify reports the number as eligible. The delivery worker rechecks every 30 minutes by default; configure `NOTIFY_VERIFICATION_RECHECK_MINUTES` to change this interval (minimum 10 minutes). Orders are not automatically cancelled after seven working days and may remain pending longer. Once eligible, the existing order is submitted automatically. Administrators can manually recheck a pending order from the Orders section.


## Preview, change history and database backup
- Added a separate website preview that renders current editor values without publishing them.
- Added administrator change-history display with actor, timestamp, affected item and before/after values for website settings and bundle edits.
- Added full PostgreSQL custom-format backup download and guarded database restore from the admin console.
- Backup files include database business records but do not include hosting environment variables or API credentials.
- Backup and restore endpoints require administrator authentication.
- The hosting environment must provide PostgreSQL `pg_dump` and `pg_restore` binaries for in-dashboard backup and restore. If unavailable, use the hosting provider's database backup tools.

### Backup and restore operations
The admin console's Backup & Restore panel uses `pg_dump`/`pg_restore` against `DATABASE_URL`. Ensure the production host has these PostgreSQL client utilities installed and test a restore against a separate staging database before relying on it for disaster recovery. A restore replaces the current database contents. Keep backup files encrypted and stored in a restricted location. API keys, payment secrets and other environment variables must be backed up separately through the hosting provider's secret-management facility.

## Network status, agent pricing, WhatsApp button
- **Network status** (Admin → Website content): set MTN, AirtelTigo or Telecel to Delayed (banner) or Paused (banner and no new orders). Set back to Normal and save when resolved.
- **Agent pricing:** set an Agent price per bundle under Products. Approve applicants under Customers. Agents see the lower price on the Buy page after signing in. Run `npm run prisma:deploy` to add the new columns.
- **WhatsApp button:** shown on every customer page after you save a WhatsApp number in Website content.
- **Delivery messages:** a WhatsApp message (SMS as fallback) is sent when an order is delivered, once the provider values in `.env` are filled in.


## Supplier routing and reconciliation

Notify is the default supplier. GigPilot is supported through its own adapter and can be selected manually by an administrator. The order stores the selected supplier at creation, and every active bundle must have the corresponding supplier package ID. GigPilot also needs a per-bundle cost so the profit report uses the actual cost for orders sent through that supplier.

A supplier timeout, connection reset, HTTP 5xx response, malformed response or other uncertain result is held for reconciliation. It is never automatically submitted to the other supplier. This protects customers from receiving the same bundle twice and protects the business from paying two suppliers for one order. Verify a supplier's wallet, package mapping, callback signature and a low-value real order before switching production traffic.

Notify sandbox/live mode switching is blocked while submitted or held orders could still need a callback signed with the current Notify key. GigPilot callback secrets are likewise protected while submitted orders are awaiting confirmation.

## Airtime, MTN AFA, MTN Mashup and result checkers
Customers pay you (wallet or Paystack MoMo); your server then buys from Notify with your Notify wallet.

**Go-live checklist**
1. `npx prisma migrate deploy` (creates `service_products` and `service_orders`), then restart.
2. Set the live Notify key and `NOTIFY_MODE=live`. Keep the key in the host's environment, never in the code.
3. Fund the Notify wallet and use live Paystack keys.
4. Admin > Airtime, AFA & Checkers: save a selling price (and your cost) for AFA, WASSCE and BECE and set each to **Enabled**. Airtime works once the key is set. Add Mashup offers.
5. Make one small real purchase per service (for example GH₵1 airtime to your own number).

**Statuses** (per service and per product): *Enabled* = customers can buy; *Temporarily Unavailable* = visible but cannot be bought (the server refuses too); *Disabled* = hidden. A paused or disabled service overrides every product in it. Orders already paid always complete.

**Products** are managed in Admin > Airtime, AFA & Checkers: airtime amounts per network (with an optional 0-2% discount), AFA registration products, WASSCE/BECE checkers and Mashup offers, each with its own price and status. Default airtime amounts are created once on first start.

**Safety rules built in**
- Each order is sent to Notify at most once (its airtime / AFA / checker endpoints have no idempotency key). A definite refusal refunds the customer; an unclear answer (timeout, 5xx) puts the order **on hold** for an administrator and is never resent or auto-refunded.
- Every purchase attempt carries one idempotency key (wallet and Paystack), so double taps, retries and second tabs cannot charge twice; Paystack resumes the same payment and checks whether it was already paid first.
- A sandbox answer on a live site is held, never delivered. While Notify is in sandbox mode and Paystack is live, services stay closed unless `ALLOW_SERVICE_TEST_SALES=true`.
- MTN Mashup has no Notify API: those orders queue for you to fulfil and mark complete.
- Service sales are not included in the existing financial reports yet (see the overview in the admin section).

## Switching to a backup API key (what changes and what does not)

- **Selling prices never change.** They live in your database, not in the key. The package sync script never overwrites an existing selling price.
- **Costs and package IDs belong to the Notify account behind the key.** If the backup key is a different Notify account, run Admin > Supplier routing > **Run coverage check** after switching. "Does not exist" or "wrong size" rows mean the package IDs differ: run `node scripts/sync-notify-packages.js --dry-run`, review it, then run it without `--dry-run`. This updates costs and package IDs only.
- **Set the webhook again** (Configure webhook) so the new account can send delivery confirmations, and **fund the new account's wallet**.
- **Orders still waiting:** confirmations are signed with the key, so replacing it while orders are in flight is refused unless you confirm. Wait until "Orders in progress" is 0 where you can.
- **Airtime, AFA and result checkers** use the new key straight away. Their selling prices stay the same. Airtime cost is assumed to be 98% of face value and AFA/checker costs are the ones you typed, so re-check your margins.
- **There is no standby slot:** saving a key replaces the stored one. To go back, use "Use hosting value" (if the old key is in your hosting settings) or paste the old key again.
- **GigPilot** is a separate supplier for data bundles. An administrator must select it manually; automatic failover is not implemented. Each bundle needs a GigPilot package ID and backup cost.


## GigPilot second data supplier
GigPilot is configured as the optional second supplier. The latest integration instructions identify this as the production API endpoint:

```env
GIGPILOT_API_BASE_URL=https://gigpilotpro.org/api/v1
ACTIVE_DATA_SUPPLIER=primary
GIGPILOT_API_KEY=
GIGPILOT_WEBHOOK_SECRET=
GIGPILOT_WEBHOOK_SIGNATURE_HEADER=x-gigpilot-signature
```

Set `GIGPILOT_API_KEY` securely in Render Environment or save it from Admin → Supplier routing → API keys (requires `SECRETS_ENCRYPTION_KEY`). Do not place the key in browser code, source control, or this repository. The latest GigPilot instructions specify `https://gigpilotpro.org/api/v1` as the production API base URL. Use the sandbox URL only when GigPilot has supplied sandbox credentials and you explicitly set the sandbox endpoint.

The admin dashboard can check GigPilot wallet balance and packages, and its Import tool suggests matches by network and size. Review every package ID and supplier cost before importing: the server refuses a package whose network or size does not match the bundle. Map each matching bundle's GigPilot package ID and its actual supplier cost in Products. The primary cost and GigPilot cost are stored separately. When a supplier accepts an order, the order's cost snapshot is set from the selected supplier's configured cost, which is what financial reporting uses.

New data orders use the supplier selected in Admin → Supplier routing. Switching is password-confirmed and blocked while supplier orders remain unresolved. Automatic failover is intentionally disabled. Orders use the same stable client reference for safe retries, and ambiguous submissions are held for reconciliation rather than submitted to another supplier.

Configure GigPilot's webhook URL as `https://YOUR-DOMAIN/api/backup/order-callback`. Set `GIGPILOT_WEBHOOK_SECRET` in Render or save the signing secret in the encrypted secret manager. The receiver expects `X-GigPilot-Signature: t=UNIX_TIMESTAMP,v1=HEX_SIGNATURE` and verifies HMAC-SHA256 over the exact raw request body prefixed with `TIMESTAMP.`. Signatures older than five minutes are rejected. `order.completed` marks the matching order delivered. `order.failed` marks it failed and records `data.failure_reason`; wallet-paid orders are refunded to the Nebula wallet once, while other paid methods create a refund case for review rather than triggering an unreviewed external refund. The callback matches `data.client_reference` to the original Nebula order and never creates orders from callback data.

Apply the additive database migration during deployment with `npx prisma migrate deploy`.


## Payment and supplier safety additions
Wallet top-ups are recorded as server-side funding intents before Paystack is contacted. A top-up has one stable Paystack reference, a unique client idempotency key, a saved expected amount and account owner. The wallet balance and wallet ledger credit are committed atomically only after Paystack confirms the exact amount, currency, reference and account metadata. Repeated browser requests or webhook deliveries cannot credit the same top-up twice.

Supplier configuration changes, manual supplier switching, new data-order creation and delivery-worker claims are serialized with a PostgreSQL advisory lock. Key changes and supplier switches are blocked while paid orders remain unresolved. There is no force override for this protection. Runtime supplier credentials are reloaded from encrypted database settings before callbacks and delivery work so Render instances can observe admin changes.

**Deployment:** wallet top-ups use the `wallet_funding_intents` table. Run `npx prisma migrate deploy` (or deploy through `npm run start:prod`) before serving traffic. Take a database backup first. Test wallet top-up, failed initialization, pending payment, duplicate webhook and supplier key rotation on staging before production.

## Data Planner
The Buy Data page includes a Data Planner. It works from the public bundle list only: it skips out-of-stock bundles and paused networks, ranks networks by most data for a budget or lowest cost for a need, and never reads supplier costs. Usage estimates use rough averages (video 0.8 GB/hour, social 0.15 GB/hour, calls 0.5 GB/hour, music 0.06 GB/hour, plus a 15% margin). Adjust `planEstimate` in `public/index.html` if your customers' habits differ.

## Paystack fee passed to customers
By default the customer pays Paystack's processing fee on Mobile Money payments (data bundles, services, wallet top-ups). Wallet payments have no fee. Settings:
- `PAYSTACK_PASS_FEE=false` turns the fee off.
- `PAYSTACK_FEE_PERCENT=1.95` is the rate. Confirm the current local rate on your Paystack dashboard and change this value if it differs.
The charge is price / (1 - rate), rounded up to the pesewa. If you change the rate or switch it off while customers are mid-payment, those few payments are held for admin review instead of being auto-confirmed. Make the change at a quiet time.

## Before you go live (checklist)
1. Rotate any API key that was ever pasted into a chat, email or screenshot, then set the new keys only in your host's Environment settings.
2. Set `NOTIFY_MODE=live` with a valid live key, or use GigPilot only, and keep the go-live checklist in Admin, Supplier routing, fully green.
3. Run `npm run gigpilot:sync` (or the Admin Import tool) so every sellable bundle has a GigPilot package ID and cost.
4. Fix any bundle the checklist lists under "Selling prices cover supplier cost". Remember the Paystack fee is paid by the customer, so it does not reduce your margin.
5. Place one small real order on each network, and one wallet top-up.
6. Use an always-on paid host and enable automatic database backups. Point a free uptime monitor (for example UptimeRobot) at `/api/health` so you hear about outages first.
7. Set `GIGPILOT_LOW_BALANCE_GHS` and `NOTIFY_LOW_BALANCE_GHS` to the balance at which you want to be warned, and keep the alerts visible in Admin.
8. Decide your refund policy for the Paystack fee (the site currently refunds the order price only) and publish it.

## Connecting any supplier's API
Admin, Supplier routing, Other supplier APIs (any website):
1. Enter the supplier name, its API address (for example `https://api.supplier.com/v1`), the packages path (usually `/packages`), how the key is sent, the API key, and your admin password.
2. Press Fetch packages. If the list looks wrong, read the yellow warnings: they name what could not be read and list the fields the supplier sent.
3. Press Map to my bundles, check the suggested matches and costs, then Save mappings. Your selling prices never change.
4. Press Compare supplier costs to see the cheapest supplier for each bundle and your margin.
The key is used once and not stored. Only public https addresses are accepted. This release fetches, maps and compares; delivering orders through a new supplier still requires an order connection for that supplier's API. The new table is created automatically by `npm run start:prod` (it runs `prisma migrate deploy`).

## Speed notes
- Text responses are compressed by the server (`lib/compression.js`). If your host or a CDN already compresses responses, nothing breaks: it will not compress twice.
- Test real speed from Ghana with PageSpeed Insights (pagespeed.web.dev) and Chrome DevTools, Network tab, throttling set to Slow 4G or Fast 3G, on a real mid-range Android phone. Re-test after any large change to `public/index.html`.
- Keep `public/index.html` lean: it is the biggest download (about 85 KB compressed). Large images belong in `public/icons/` as WebP.

## Customer password resets
There is no email service, so resets are handled by support:
1. The customer contacts you from the phone number on their account. Confirm it is really them.
2. Admin, Customers and visitors: press Reset link on their row, enter your admin password, press Create reset link.
3. Send the link to the customer on that verified WhatsApp or phone number. It works once and expires in 30 minutes.
4. The customer opens it, chooses a new password and logs in. Their old sessions stop working.
Administrator passwords are changed in the server settings, not through this tool. If you later add an email or SMS provider, a self-service reset can be added on top of the same one-time links.

## Business details
Admin, Website content and appearance, Business details: registered name, address and registration number appear in the footer when filled in.

## Updating the website without customers seeing it (maintenance mode)
Small changes (prices, text, announcements, network status) are done in Admin and need no pause. For a code update, especially one that changes payments or the database, pause the website first:
1. Admin, Backup and restore: download a backup.
2. Admin, Website content and appearance, Maintenance mode: tick **Pause the website for customers**, add an optional message and expected return time, then press **Publish changes**. A red banner shows in your admin while it is on. It takes effect within seconds.
3. Deploy your update on Render (push to GitHub or press Manual Deploy). While the new version starts, Render may show its own short "service unavailable" page for up to a minute.
4. Test it yourself: sign in at `/admin`, then open the website in the same browser. You see the real website while customers still see the "we will be back soon" page. Place one small test order.
5. Untick the box and press **Publish changes**. The website opens for customers at once.

What keeps working while it is paused: payment and supplier confirmations (so anyone who paid just before still gets their data), the health check, sign-in and the whole admin console. What stops: browsing, ordering, wallet top-ups and every other customer action. Customers see a plain message that already-paid orders are safe, and search engines are told the pause is temporary.

Server setting (for an emergency, or if you cannot reach Admin): in your hosting Environment settings add `MAINTENANCE_MODE=true` to force the pause on, or `MAINTENANCE_MODE=false` to force it off whatever the Admin box says. Remove the setting to go back to the Admin switch. Changing it restarts the service, which takes a minute or two.
