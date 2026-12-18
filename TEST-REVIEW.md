# Nebula Data Plus: test review

**Release reviewed:** v1.31.0 (final deep clean). The detailed notes below this summary are kept from earlier releases for history.
**Purpose:** Record what the automated checks cover, what was fixed, and what still has to be tested on a staging site before real customers pay.

## Result at a glance

- Automated test suite (`npm test`): **694 tests: 671 passed, 0 failed, 23 skipped**. The 23 skipped tests need a scratch PostgreSQL database (`TEST_DATABASE_URL`): money checks, the redemption lock race and the shared rate-limit store. Run them before going live.
- Syntax checks (`npm run check`): **passed** for `server.js`, every file in `lib/` and `scripts/`, the service worker, and the scripts inside both pages.
- Static analysis for undefined and unused names (ESLint, run outside the project): **no errors**; two intentional empty `catch {}` blocks (best-effort audit logging and test cleanup) are reported as warnings.
- `npm audit`: **5 high-severity findings** (see "Known dependency findings").
- **Not run:** Prisma schema validation and migrations against PostgreSQL, Paystack and supplier calls, the GitHub backup workflows, browser and phone testing.

The tests are source-level regression tests. They do not prove that payments, supplier delivery, backups or the database work end to end. Do not treat the site as ready for live payments until the staging tests below pass.

## Fixed in the v1.31.0 final clean

- Removed unused code (`activeCampaign` import, `LOYALTY_REWARDS`) and unused test variables; fixed two regex-spacing lint errors in `test/support-rules.test.js`.
- Background requests no longer flash the full-screen loading overlay (it now appears only after 0.3 s and never for silent background calls); live-delivery polling pauses while the tab is hidden.
- Server keep-alive (65 s) is now longer than Render's proxy idle time, preventing random 502s on reused connections.
- Service-worker cache name updated to `nebula-data-plus-v1.31.0`; logos and icons load from the saved copy and refresh in the background.
- Sign-in, sign-up, order-tracking, wallet and admin sign-in fields now have proper labels for screen readers; preview images in the admin page have `alt` attributes.
- Referral invite links now fill the code into the sign-up form on their own (the function existed and was tested, but the page never called it, so the code was dropped). Two unused client functions were removed.
- Added the Transaction Recovery Portal ("Top-up not reflecting?") with its own tests.
- Schema and migrations were compared by script and match (Prisma's own validation could not run here).

## Known dependency findings

`npm audit` reports high-severity advisories in `zod` (memory use on very large inputs) and in `prisma`'s tooling (`effect`, `deepmerge-ts`). Fixing them means moving to `zod` 4 and `prisma` 7, which are breaking changes. Do that on a separate branch with the full staging test plan, not as a quick patch. Until then, keep request body limits as they are and keep the Prisma CLI out of any public path.

## Checklist coverage

| Area | Covered by automated checks | Still to test on staging |
|---|---|---|
| Customer account | Sign-up and login validation, duplicate accounts, generic failures, portal separation, rate limits | Real sign-up, duplicate sign-up, wrong passwords, rate limit |
| Buying a bundle | Payment matching, idempotency, stock re-check, payment-start lock, supplier safeguards | Successful, failed, cancelled, double-click and closed-tab payments with Paystack test mode and the Notify sandbox |
| Wallet | Debit and top-up logic, duplicate references, refund idempotency | Balance changes, insufficient balance, double-tap |
| Order tracking | Recipient phone required; phone shown masked | Right and wrong recipient numbers |
| Other services | Airtime, AFA, Mashup and result-checker rules, pricing and coverage helpers | Each service end to end in sandbox |
| Admin sign-in | Role separation, MFA logic | `ADMIN_MFA_REQUIRED=true`: enrol, wrong code, recovery code, Back after sign-out |
| Admin tasks | Route guards, supplier selection, key handling, backup password check | Dashboard figures, refunds, held orders, supplier switch, key changes |
| Access control | Admin routes need sign-in and the admin role; public bundle output is an allow-list | Direct API attempts as signed-out and customer users |
| Backups | Workflow files written; in-app backup needs password | First real daily run, first restore drill, a restore into a scratch database |
| Phones and browsers | Frontend syntax and handler wiring | Android, iPhone, Chrome, Safari, Firefox, both themes, dropped connection |

## Staging requirements

Use a separate Render web service and a separate PostgreSQL database, with:

- `NODE_ENV=production` if you are testing production cookie and security behaviour.
- `NOTIFY_MODE=sandbox` and an `nd_test_` key.
- Paystack test keys.
- `ACTIVE_DATA_SUPPLIER=primary`.
- `ADMIN_MFA_REQUIRED=true` with `MFA_ENCRYPTION_KEY` set, for the administrator checks.
- `SECRETS_ENCRYPTION_KEY` set, if you want to test saving keys from the admin page.

After deploying, confirm that the latest migration, `20261212090000_financial_controls`, is applied. Then follow the staging test plan in section 10 of `RENDER-DEPLOYMENT.md`, recording Pass, Fail or N/A with evidence for each test.

## Not verified

- Prisma validation and migration execution (the sandbox used for this review could not download Prisma's engine files).
- Any Paystack, Notify or GigPilot request.
- The GitHub backup and restore workflows against your Render database.
- Browser and phone behaviour.
