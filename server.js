import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import argon2 from 'argon2';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import { z } from 'zod';
import crypto from 'node:crypto';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import QRCode from 'qrcode';
import { compressionMiddleware } from './lib/compression.js';
import { createPrecompressedPage } from './lib/precompressed-page.js';
import { createTtlCache } from './lib/ttl-cache.js';
import { maintenanceMiddleware, maintenanceState, maintenanceFromEnv } from './lib/maintenance.js';
import { DEFAULT_REWARD_SETTINGS, validateRewardSettings, normalizeSettings, pointsForPrice, availableTiers, valuePerPoint, validateCampaign, campaignIsLive, referralRewardNow, decideQualification, QUALIFIED_REASONS, referralLink, validReferralCode, summarizeReferrals, describeSettingsChange , redemptionAllowance, REDEMPTION_WINDOW_DAYS } from './lib/rewards-config.js';
import { assessMoneyOut, loadConfig as loadAnomalyConfig, fingerprint as moneyFingerprint, severityFor, createActivityTracker, summarize as summarizeAlert, LEVELS as ANOMALY_LEVELS } from './lib/anomaly.js';
import { INTEGRITY_CHECKS, SUMMARY_QUERIES, evaluateChecks, buildMoneyTrail, trailToRows } from './lib/money-trail.js';
import { SharedRateLimitStore, sweepRateLimitHits } from './lib/shared-rate-limit-store.js';
import { installRedaction } from './lib/redact.js';
import { canManageAdmins, checkStatusChange, checkCreate, checkDelete, checkPasswordReset, checkSelfPasswordChange, checkAdminPassword, publicAdmin, isSuperAdmin } from './lib/admin-roles.js';
import { needsApproval, checkReview, checkCancel, diffSettings, diffFields, isStockOnly, mergeSettings, pickChangedFields, summarize, publicChangeRequest, MAX_PENDING_PER_ADMIN } from './lib/change-approval.js';
import { RESET_MINUTES, signResetToken, readResetToken, resetStillValid, sessionPredatesPasswordChange } from './lib/password-reset.js';
import { safeGetJson, safePostJson, parseSupplierUrl, buildAuthHeaders, SafeFetchError } from './lib/safe-fetch.js';
import { calculateCouponDiscount, couponIsActive, normalizeCouponCode } from './lib/coupons.js';
import { feeSettings, chargeInPesewas, feeInPesewas } from './lib/fees.js';
import { cleanReference, classifyPaystackLookup, describeOutcome } from './lib/top-up-recovery.js';
import { classifySubmission, classifyGigPilotSubmission, classifyLookup, CircuitBreaker, scopedIdempotencyKey, normalizeGigPilotPackageRows, findBelowCostBundles, describeGigPilotParse, buildCostComparison } from './lib/suppliers.js';
import {
  AIRTIME_MIN_GHS, AIRTIME_MAX_GHS, AIRTIME_NETWORKS, CHECKER_TYPES, SERVICE_KINDS, MASHUP_CODE_RE, NOTIFY_AIRTIME_COMMISSION_PCT,
  round2, airtimeCustomerPrice, airtimeCostPrice, validAirtimeAmount, normaliseGhanaCard, classifyServiceResponse, buildAirtimeRequest,
  buildCheckerRequest, buildAfaRequest, extractChecker, mapAirtimeStatus, publicServiceOrder, adminServiceOrder,
  checkPaystackTransactionForService, extractWalletBalance, isSandboxAnswer,
  SERVICE_ROWS, SERVICE_NAMES, AIRTIME_DENOMINATIONS, AIRTIME_ORDER_CODE_RE, AFA_ORDER_CODE_RE, DELETABLE_CODE_RE,
  airtimeProductCode, stateOfRow, combineStates, unavailableMessage
} from './lib/services.js';
import { normalisePlans, checkBundles, serviceCoverage, walletAdvice } from './lib/coverage.js';
import { PrismaClient, Prisma } from '@prisma/client';
import {
  generateSecret, verifyTotp, otpauthUri, formatSecretForDisplay, parseMasterKey, deriveKey, encryptText, decryptText,
  generateRecoveryCodes, hashRecoveryCode, looksLikeRecoveryCode
} from './lib/mfa.js';
import {
  ghPhone, maskPhone, retryDelaySeconds,
  toPesewas, checkPaystackTransactionForOrder, publicBundle, effectivePrice, parseDateOnly, csvCell
} from './lib/helpers.js';

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
installRedaction(console, process.env); // secrets never reach the logs
const app = express();
const prisma = new PrismaClient();
const isProd = process.env.NODE_ENV === 'production';
// Rate limits on sensitive actions (sign-in, sign-up, password reset, two-factor, purchases, wallet, secrets, backups, admin changes) are
// counted in the database in production, so they survive restarts and hold across more than one server. RATE_LIMIT_STORE=memory turns it off.
const SHARED_LIMITS = process.env.RATE_LIMIT_STORE === 'database' || (isProd && process.env.RATE_LIMIT_STORE !== 'memory');
const shared = name => SHARED_LIMITS ? { store: new SharedRateLimitStore({ prefix: name, query: (sql, ...params) => prisma.$queryRawUnsafe(sql, ...params), onError: e => console.error('[rate-limit] database unavailable, counting in memory for now:', e?.message || e) }) } : {};
const PORT = Number(process.env.PORT || 3000);
const PAYSTACK_SECRET_KEY = process.env.PAYSTACK_SECRET_KEY || 'sk_test_c90d479ae3f3da1f5b5949ce74550d6c294fb02c';
const PAYSTACK_PUBLIC_KEY = process.env.PAYSTACK_PUBLIC_KEY || 'pk_test_a9c3e579ce5ff7c4ecdb1f877133cd7c90462edb';
// Paystack's processing fee is added to what the customer pays (see lib/fees.js). Prices and wallet credit stay the same.
const PAYSTACK_FEE = feeSettings();
const paystackCharge = (netGhs) => chargeInPesewas(toPesewas(netGhs), PAYSTACK_FEE);
let NOTIFY_MODE = String(process.env.NOTIFY_MODE || 'sandbox').trim().toLowerCase() === 'live' ? 'live' : 'sandbox';
let NOTIFY_SANDBOX_API_KEY = (process.env.NOTIFY_SANDBOX_API_KEY || '').trim();
let NOTIFY_LIVE_API_KEY = (process.env.NOTIFY_LIVE_API_KEY || '').trim();
// Fail closed: live orders can only use an nd_live_ key; default mode is sandbox.
let NOTIFY_API_KEY = NOTIFY_MODE === 'live'
  ? (NOTIFY_LIVE_API_KEY.startsWith('nd_live_') ? NOTIFY_LIVE_API_KEY : '')
  : (NOTIFY_SANDBOX_API_KEY.startsWith('nd_test_') ? NOTIFY_SANDBOX_API_KEY : '');
const NOTIFY_API_BASE = String(process.env.NOTIFY_API_BASE_URL || 'https://onlinesmsnotifygh.com/api/reseller').replace(/\/+$/, '');
// Backup supplier (optional). Used only when an administrator manually selects GigPilot; never automatic failover.
const BACKUP_API_BASE = String(process.env.GIGPILOT_API_BASE_URL || 'https://gigpilotpro.org/api/v1').trim().replace(/\/+$/, '');
let BACKUP_API_KEY = String(process.env.GIGPILOT_API_KEY || '').trim();
const BACKUP_AUTH_HEADER = 'Authorization';
const BACKUP_AUTH_SCHEME = 'Bearer ';
const BACKUP_ORDER_PATH = '/orders';
const BACKUP_STATUS_PATH = '/orders/{key}';
const NOTIFY_STATUS_PATH = String(process.env.NOTIFY_STATUS_PATH || '');
let BACKUP_WEBHOOK_SECRET = String(process.env.GIGPILOT_WEBHOOK_SECRET || '').trim();
const BACKUP_WEBHOOK_SIGNATURE_HEADER = String(process.env.GIGPILOT_WEBHOOK_SIGNATURE_HEADER || 'x-gigpilot-signature').toLowerCase();
// GigPilot is available only when its production credentials are configured and an administrator selects it.
// There is no automatic failover path. Live wallet balance and real-order testing are still required.
let BACKUP_READY = Boolean(BACKUP_API_BASE && BACKUP_API_KEY);
let ACTIVE_DATA_SUPPLIER = String(process.env.ACTIVE_DATA_SUPPLIER || 'primary').toLowerCase() === 'backup' ? 'backup' : 'primary';
const ENV_ACTIVE_DATA_SUPPLIER = ACTIVE_DATA_SUPPLIER;
if (isProd && BACKUP_API_BASE && !BACKUP_API_BASE.startsWith('https://')) throw new Error('GIGPILOT_API_BASE_URL must use https:// in production.');
const SUPPLIER_LABEL = { primary: 'Notify Reseller API', backup: 'GigPilot' };
const supplierBreakers = {
  primary: new CircuitBreaker({ threshold: posIntEarly(process.env.SUPPLIER_BREAKER_THRESHOLD, 3), cooldownMs: posIntEarly(process.env.SUPPLIER_BREAKER_COOLDOWN_SECONDS, 120) * 1000 }),
  backup: new CircuitBreaker({ threshold: posIntEarly(process.env.SUPPLIER_BREAKER_THRESHOLD, 3), cooldownMs: posIntEarly(process.env.SUPPLIER_BREAKER_COOLDOWN_SECONDS, 120) * 1000 })
};
function posIntEarly(value, fallback) { const n = Number(value); return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback; }
const SUPPLIER_HOLD_UNTIL = new Date('2099-12-31T23:59:59.000Z');
// Unverified MTN purchases are held safely and rechecked until eligible. No automatic expiry/refund is applied.
const NOTIFY_VERIFICATION_RECHECK_MINUTES = Math.max(10, Math.min(1440, Number.parseInt(process.env.NOTIFY_VERIFICATION_RECHECK_MINUTES || '30', 10) || 30));
const NOTIFY_VERIFICATION_RECHECK_MS = NOTIFY_VERIFICATION_RECHECK_MINUTES * 60 * 1000;
const MTN_VERIFICATION_PENDING_PREFIX = 'MTN_VERIFICATION_PENDING:';
const isMtnVerificationPending = order => Boolean(order?.network === 'MTN' && String(order.lastDeliveryError || '').startsWith(MTN_VERIFICATION_PENDING_PREFIX));
if (isProd && !NOTIFY_API_BASE.startsWith('https://')) throw new Error('NOTIFY_API_BASE_URL must use https:// in production.');
const WHATSAPP_WEBHOOK_URL = process.env.WHATSAPP_WEBHOOK_URL || '';
const SMS_WEBHOOK_URL = process.env.SMS_WEBHOOK_URL || '';
const EMAIL_WEBHOOK_URL = process.env.EMAIL_WEBHOOK_URL || '';
const WHATSAPP_PHONE_NUMBER_ID = process.env.WHATSAPP_PHONE_NUMBER_ID || '';
const WHATSAPP_ACCESS_TOKEN = process.env.WHATSAPP_ACCESS_TOKEN || '';
const WHATSAPP_API_VERSION = process.env.WHATSAPP_API_VERSION || 'v23.0';
const WHATSAPP_DELIVERY_TEMPLATE = process.env.WHATSAPP_DELIVERY_TEMPLATE || '';
const WHATSAPP_TEMPLATE_LANGUAGE = process.env.WHATSAPP_TEMPLATE_LANGUAGE || 'en_US';
const HUBTEL_SMS_URL = process.env.HUBTEL_SMS_URL || '';
const HUBTEL_CLIENT_ID = process.env.HUBTEL_CLIENT_ID || '';
const HUBTEL_CLIENT_SECRET = process.env.HUBTEL_CLIENT_SECRET || '';
const HUBTEL_SENDER_ID = process.env.HUBTEL_SENDER_ID || 'Nebula';
const posInt = (value, fallback) => { const n = Number(value); return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback; };
const MAX_DELIVERY_ATTEMPTS = posInt(process.env.MAX_DELIVERY_ATTEMPTS, 5);
const DELIVERY_LOCK_SECONDS = posInt(process.env.DELIVERY_LOCK_SECONDS, 60);
const DELIVERY_RETRY_BASE_SECONDS = posInt(process.env.DELIVERY_RETRY_BASE_SECONDS, 60);
const DELIVERY_WORKER_INTERVAL_MS = posInt(process.env.DELIVERY_WORKER_INTERVAL_MS, 30000);
const MAX_LIVE_CLIENTS = posInt(process.env.MAX_LIVE_CLIENTS, 500);
const CSP_MODE = (process.env.CSP_MODE || 'report-only').toLowerCase();
const MFA_MAX_FAILURES = posInt(process.env.MFA_MAX_FAILURES, 5);
const MFA_LOCK_MINUTES = posInt(process.env.MFA_LOCK_MINUTES, 15);
const DEFAULT_SITE_NAME = 'Nebula Data Plus 🪐';
const PASSWORD_HASH_OPTIONS = { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 };
// Rewards and referrals are configured by the Super Admin (table reward_settings); DEFAULT_REWARD_SETTINGS is the built-in fallback used if the
// database cannot be read, so a customer's purchase is never blocked by a settings problem.
const ORIGIN = (process.env.APP_ORIGIN || `http://localhost:${PORT}`).trim().replace(/\/+$/, '');
const ALLOWED_ORIGINS = new Set([ORIGIN, ...(process.env.ALLOWED_ORIGINS || '').split(',').map(o => o.trim().replace(/\/+$/, '')).filter(Boolean)]);
const COOKIE = process.env.COOKIE_NAME || 'nebula_session';
const JWT_ISSUER = process.env.JWT_ISSUER || 'nebula-data-plus';
const JWT_AUDIENCE = process.env.JWT_AUDIENCE || 'nebula-data-plus-web';
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must be set in .env and be at least 32 characters long.');
}
if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL must be set in .env.');
}

// ---- Admin two-factor authentication (TOTP authenticator app + recovery codes)
// Production always requires administrator MFA. Development can opt in with ADMIN_MFA_REQUIRED=true.
// An explicit false value must never disable this production security control.
const ADMIN_MFA_REQUIRED = isProd || String(process.env.ADMIN_MFA_REQUIRED ?? 'false').toLowerCase() === 'true';
const ADMIN_MFA_SETUP_KEY = (process.env.ADMIN_MFA_SETUP_KEY || '').trim();
const MFA_ISSUER = 'Nebula Data Plus';
const MFA_COOKIE = process.env.MFA_COOKIE_NAME || 'nebula_mfa';
const MFA_AUDIENCE = `${JWT_AUDIENCE}-mfa`;
const MFA_CHALLENGE_SECONDS = 300;
let MFA_MASTER_KEY;
if (process.env.MFA_ENCRYPTION_KEY) {
  MFA_MASTER_KEY = parseMasterKey(process.env.MFA_ENCRYPTION_KEY);
} else if (isProd && ADMIN_MFA_REQUIRED) {
  throw new Error('MFA_ENCRYPTION_KEY must be set in production (32 random bytes). Generate one with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"');
} else {
  MFA_MASTER_KEY = crypto.createHash('sha256').update(`nebula-dev-mfa:${JWT_SECRET}`).digest();
  if (ADMIN_MFA_REQUIRED) console.warn('[mfa] MFA_ENCRYPTION_KEY is not set; using a development-only key derived from JWT_SECRET.');
}
const MFA_SECRET_KEY = deriveKey(MFA_MASTER_KEY, 'secret');
const MFA_RECOVERY_PEPPER = deriveKey(MFA_MASTER_KEY, 'recovery');
if (process.env.ADMIN_EMAIL && !process.env.ADMIN_PASSWORD_HASH) {
  throw new Error('ADMIN_PASSWORD_HASH must be set when ADMIN_EMAIL is configured.');
}
if (isProd && (!process.env.APP_ORIGIN || process.env.APP_ORIGIN.includes('localhost') || !/^https:\/\//i.test(process.env.APP_ORIGIN))) {
  throw new Error('APP_ORIGIN must be set to the real HTTPS site URL in production.');
}
if (isProd && !PAYSTACK_SECRET_KEY) {
  throw new Error('PAYSTACK_SECRET_KEY must be set in production.');
}

app.disable('x-powered-by');
app.set('trust proxy', posInt(process.env.TRUST_PROXY_HOPS, 1));
app.use(compressionMiddleware());
// CSP allows the inline script/handlers the single-page frontend uses plus Paystack checkout.
// Default is report-only; set CSP_MODE=enforce after confirming the browser console is clean on checkout.
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    reportOnly: CSP_MODE !== 'enforce',
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://js.paystack.co'],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
      imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
      connectSrc: ["'self'", 'https://api.paystack.co', 'https://*.paystack.co', 'https://*.paystack.com'],
      frameSrc: ["'self'", 'https://checkout.paystack.com', 'https://*.paystack.com'],
      objectSrc: ["'none'"],
      reportUri: ['/api/csp-report'],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'self'"],
      ...(isProd ? { upgradeInsecureRequests: [] } : {})
    }
  }
}));
app.use((_req, res, next) => { // switch off browser features this site never uses, so a compromised script cannot reach them. Payment stays allowed for Paystack checkout.
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), usb=(), bluetooth=(), serial=(), accelerometer=(), gyroscope=(), magnetometer=(), interest-cohort=(), payment=(self "https://checkout.paystack.com")');
  next();
});
app.use('/api/csp-report', express.json({ type: ['application/csp-report', 'application/reports+json', 'application/json'], limit: '16kb' }));
// Only the admin restore upload may be large; every other endpoint (all public) is capped at 1 MB.
app.use('/api/admin/backup/restore', express.json({ limit: '200mb' }));
app.use(express.json({ limit: '1mb', verify: (req, _res, buf) => { req.rawBody = Buffer.from(buf); } }));
app.use(cookieParser());

// ---- Maintenance mode (lib/maintenance.js): pause the website for customers while you update it ----
let maintenanceCache = { at: 0, state: { on: false } };
const publicSettingsCache = createTtlCache(10_000);
const publicBundlesCache = createTtlCache(5_000);
const invalidateMaintenance = () => { maintenanceCache.at = 0; publicSettingsCache.clear(); };
const invalidatePublicBundles = () => publicBundlesCache.clear();
async function getMaintenanceState() {
  if (Date.now() - maintenanceCache.at < 5000) return maintenanceCache.state;
  let settings = null;
  if (maintenanceFromEnv(process.env.MAINTENANCE_MODE) !== true) {
    try { settings = await getSettings(); } catch (error) { console.warn('[maintenance] could not read settings, leaving the website open:', error.message); }
  }
  const state = maintenanceState({ envValue: process.env.MAINTENANCE_MODE, content: settings?.content, siteName: settings?.name || DEFAULT_SITE_NAME, phone: settings?.phone });
  maintenanceCache = { at: Date.now(), state };
  return state;
}
// Administrators switched off in Admin Management. Checked by maintenance mode, which reads the session cookie without a database call.
const deactivatedAdminIds = new Set();
app.use(maintenanceMiddleware({
  getState: getMaintenanceState,
  isAdmin: (req) => { const p = verifySessionToken(req); return p?.role === 'admin' && !deactivatedAdminIds.has(p.sub) && (p.mfa === true || !adminMfaApplies()); }
}));

// Strict same-origin protection for state-changing browser requests.
app.use((req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const origin = req.get('origin');
    if (origin && !ALLOWED_ORIGINS.has(origin)) return res.status(403).json({ error: 'Invalid request origin.' });
  }
  next();
});

const accountLimiter = rateLimit({ ...shared('account'), windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many changes. Please wait a few minutes and try again.' } });
const resetLimiter = rateLimit({ ...shared('reset'), windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many attempts. Please wait a few minutes and try again.' } });
const RESET_AUDIENCE = `${process.env.JWT_AUDIENCE || 'nebula-data-plus-web'}-pwreset`;
const loginLimiter = rateLimit({ ...shared('login'), windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, keyGenerator: req => `${req.ip}:${String(req.body?.identifier || '').trim().toLowerCase().slice(0, 254)}`, message: { error: 'Too many login attempts. Please try again later.' },
  // The limit being hit is itself a signal (password guessing). Report it once per address per hour; never store the identifier typed.
  handler: (req, res, _next, options) => { alertOnce(`login-flood|${req.ip}`, 60 * 60 * 1000, { kind: 'login-flood', severity: 'medium', status: 'Open', ip: req.ip, summary: `Repeated failed sign-ins from ${req.ip}. The address was rate limited.` }); res.status(options.statusCode).json(options.message); } });
// Many Ghanaian mobile customers share one carrier IP address, so this is generous; SIGNUP_RATE_LIMIT can tune it.
const signupLimiter = rateLimit({ ...shared('signup'), windowMs: 60 * 60 * 1000, limit: posInt(process.env.SIGNUP_RATE_LIMIT, 20), standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many account creation attempts. Please try again later.' } });
const purchaseLimiter = rateLimit({ ...shared('purchase'), windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many purchase attempts. Please try again later.' } });
const generalLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false });
const mfaLimiter = rateLimit({ ...shared('mfa'), windowMs: 15 * 60 * 1000, limit: posInt(process.env.MFA_RATE_LIMIT, 30), standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many verification attempts. Please try again later.' } });
const trackLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 60, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many lookups. Please try again later.' } });
const liveLimiter = rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many requests. Please slow down.' } });
const liveStreamLimiter = rateLimit({ windowMs: 60 * 1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many live connections. Please slow down.' } });
const walletLimiter = rateLimit({ ...shared('wallet'), windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many wallet requests. Please try again later.' } });
const magicLinkLimiter = rateLimit({ ...shared('magic-link'), windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many sign-in link requests. Please wait and try again.' } });
const resellerLimiter = rateLimit({ ...shared('reseller-api'), windowMs: 60 * 1000, limit: 60, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many API requests. Please slow down.' } });
const recoveryLimiter = rateLimit({ ...shared('recovery'), windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many top-up checks. Please wait a few minutes and try again.' } });
const mtnVerificationLimiter = rateLimit({ ...shared('mtnVerification'), windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many MTN checks. Please try again later.' } });
const adminAccountsLimiter = rateLimit({ ...shared('adminAccounts'), windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many administrator account changes. Please wait a few minutes and try again.' } });
const visitorAnalyticsLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 180, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many analytics events.' } });
let lastVisitorCleanupAt = 0;

const phoneSchema = z.string().regex(/^0\d{9}$/, 'Enter a valid 10-digit Ghana number.');
const signupSchema = z.object({
  name: z.string().trim().min(2).max(100),
  phone: phoneSchema,
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(6).max(200),
  ref: z.string().trim().max(30).optional(),
  refVia: z.enum(['link', 'code']).optional()
});
const loginSchema = z.object({ identifier: z.string().trim().min(3).max(254), password: z.string().min(1).max(200), portal: z.enum(['customer', 'admin']).optional() });
const purchaseSchema = z.object({
  network: z.enum(['MTN', 'AirtelTigo', 'Telecel']),
  gb: z.number().positive(),
  phone: phoneSchema,
  method: z.enum(['Paystack', 'Wallet']),
  couponCode: z.string().trim().max(32).optional()
});
const websiteContentSchema = z.object({
  tagline: z.string().trim().max(100).default('Affordable Ghana data bundles.'),
  heroTitle: z.string().trim().max(100).default('Data that keeps you connected.'),
  heroSubtitle: z.string().trim().max(300).default('Buy affordable MTN, AirtelTigo and Telecel bundles in a few simple steps.'),
  logoUrl: z.string().trim().max(500).default(''),
  bannerUrl: z.string().trim().max(500).default(''),
  whatsapp: z.string().trim().max(30).default(''),
  supportEmail: z.string().trim().email().max(254).or(z.literal('')).default(''),
  businessName: z.string().trim().max(120).default(''),
  businessAddress: z.string().trim().max(200).default(''),
  businessRegistration: z.string().trim().max(60).default(''),
  maintenance: z.object({ enabled: z.boolean().default(false), message: z.string().trim().max(300).default(''), returnTime: z.string().trim().max(60).default('') }).default({ enabled: false, message: '', returnTime: '' }),
  primaryColor: z.string().regex(/^#[0-9a-fA-F]{6}$/).default('#067a3a'),
  accentColor: z.string().regex(/^#[0-9a-fA-F]{6}$/).default('#ffcc00'),
  networkStatus: z.object(Object.fromEntries(['MTN', 'AirtelTigo', 'Telecel'].map(n => [n, z.object({ state: z.enum(['normal', 'delayed', 'paused']).default('normal'), note: z.string().trim().max(160).default('') }).default({})]))).default({}),
  showPopularBundles: z.boolean().default(true),
  showLiveDelivery: z.boolean().default(true),
  showImportantNotice: z.boolean().default(true),
  faqs: z.array(z.object({ question: z.string().trim().min(3).max(160), answer: z.string().trim().min(2).max(600) })).max(15).default([])
}).default({});
const settingsSchema = z.object({
  name: z.string().trim().min(2).max(80),
  phone: z.string().trim().min(7).max(30),
  announcement: z.string().trim().max(180),
  content: websiteContentSchema.optional()
});
const statusSchema = z.object({ status: z.enum(['Pending', 'Processing', 'Completed', 'Failed']), manualDeliveryConfirmed: z.boolean().optional(), confirmationNote: z.string().trim().min(5).max(250).optional() });
const referralSchema = z.object({ code: z.string().trim().min(3).max(30) });

const DATA = {
  MTN: [[1, 5.50], [2, 10], [3, 15], [4, 21], [5, 25.50], [6, 30], [8, 38], [10, 44.50], [12, 53], [15, 67], [20, 84.50], [25, 105.50], [30, 125]],
  AirtelTigo: [[1, 4.90], [2, 9.50], [3, 14.50], [4, 19.70], [5, 22], [6, 27], [8, 34.50], [10, 42.50], [15, 63.50], [20, 79.50]],
  Telecel: [[10, 41.50], [12, 51], [15, 60], [20, 78], [25, 95], [30, 116.50], [40, 151], [45, 158], [50, 197]]
};

async function seedBundles() {
  for (const [network, bundles] of Object.entries(DATA)) {
    for (const [gb, price] of bundles) {
      await prisma.bundle.upsert({ where: { network_gb: { network, gb } }, update: {}, create: { network, gb, price, validityDays: 90, popular: network === 'MTN' && gb === 10, featured: network === 'MTN' && gb === 10, sortOrder: gb } });
    }
  }
}


// All outbound HTTP gets a timeout so a slow third party can never hang a request or the worker.
const httpFetch = (url, options = {}) => fetch(url, { signal: AbortSignal.timeout(10000), ...options });

// Notify is the only delivery provider for this deployment. Legacy providers are never used as a fallback.
async function verifyNotifyBeneficiary(phone) {
  if (!NOTIFY_API_KEY) return { unavailable: true, message: 'MTN verification is temporarily unavailable. Please try again later.' };
  try {
    const response = await httpFetch(`${NOTIFY_API_BASE}/verify-beneficiaries`, {
      method: 'POST',
      headers: { 'x-api-key': NOTIFY_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ phoneNumbers: [phone], network: 'MTN' })
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok || String(body.status || '').toLowerCase() !== 'success') {
      return { unavailable: true, message: 'We could not verify this MTN number right now. Please try again shortly.' };
    }
    const results = Array.isArray(body.results) ? body.results : [];
    const result = results.find(item => String(item.phoneNumber || item.normalizedPhone || '') === phone) || results[0];
    if (!result || typeof result.eligible !== 'boolean') return { unavailable: true, message: 'The MTN verification service returned an incomplete response. Please try again.' };
    return { eligible: result.eligible, message: String(result.message || (result.eligible ? 'This number is on our beneficiary list.' : 'This number is not yet on our beneficiary list. It has been recorded for future approval.')) };
  } catch (error) {
    console.error('[notify-beneficiary-check]', String(error?.message || error).slice(0, 180));
    return { unavailable: true, message: 'The MTN verification service is temporarily unavailable. Please try again later.' };
  }
}
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const isPrismaCode = (error, code) => error instanceof Prisma.PrismaClientKnownRequestError && error.code === code;
async function safely(label, fn) {
  try { return await fn(); } catch (error) { console.error(`[${label}]`, error?.message || error); }
}

async function logAudit(userId, action, entity, entityId, details, req) {
  try { await prisma.auditLog.create({ data: { userId: userId || null, action, entity, entityId: entityId || null, details: details ? JSON.stringify(details) : null, ip: req?.ip || null } }); } catch (error) { console.error('[audit]', error?.message || error); }
}

// In-app notification only. WhatsApp/SMS go out exclusively through sendDeliveryNotifications()
// (deduplicated per order and channel), so customers never receive duplicate messages.
async function notifyUser(userId, type, title, message) {
  if (!userId) return;
  try { await prisma.notification.create({ data: { userId, type, title, message } }); }
  catch (error) { console.error('[notify]', error?.message || error); }
}

async function notifyAdmins(type, title, message) {
  try {
    const admins = await prisma.user.findMany({ where: { role: 'admin', isActive: true }, select: { id: true } });
    await Promise.all(admins.map(admin => notifyUser(admin.id, type, title, message)));
  } catch (error) { console.error('[admin-notify]', error?.message || error); }
}

async function sendWhatsAppDelivery(order) {
  const phone = ghPhone(order.phone);
  const message = `🎉 DATA DELIVERED!\nYour ${order.network} ${Number(order.gb)}GB bundle has been successfully sent to ${order.phone}.\n\nOrder: ${order.id}\nAmount: GH₵${Number(order.price).toFixed(2)}\n\nThank you for using Nebula Data Plus 🪐`;
  if (WHATSAPP_PHONE_NUMBER_ID && WHATSAPP_ACCESS_TOKEN && WHATSAPP_DELIVERY_TEMPLATE) {
    const url = `https://graph.facebook.com/${WHATSAPP_API_VERSION}/${WHATSAPP_PHONE_NUMBER_ID}/messages`;
    const body = {
      messaging_product: 'whatsapp', to: phone, type: 'template', template: {
        name: WHATSAPP_DELIVERY_TEMPLATE, language: { code: WHATSAPP_TEMPLATE_LANGUAGE }, components: [{
          type: 'body', parameters: [
            { type: 'text', text: `${order.network} ${Number(order.gb)}GB` },
            { type: 'text', text: order.phone },
            { type: 'text', text: order.id },
            { type: 'text', text: `GH₵${Number(order.price).toFixed(2)}` }
          ]
        }]
      }
    };
    const r = await httpFetch(url, { method: 'POST', headers: { Authorization: `Bearer ${WHATSAPP_ACCESS_TOKEN}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error?.message || `WhatsApp HTTP ${r.status}`);
    return { provider: 'WhatsApp Cloud API', providerMessageId: data.messages?.[0]?.id || null };
  }
  if (WHATSAPP_WEBHOOK_URL) {
    const r = await httpFetch(WHATSAPP_WEBHOOK_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ phone: order.phone, type: 'Delivery', title: 'Data delivered successfully', message }) });
    if (!r.ok) throw new Error(`WhatsApp webhook HTTP ${r.status}`);
    return { provider: 'WhatsApp webhook', providerMessageId: null };
  }
  throw new Error('WhatsApp is not configured.');
}

async function sendSmsDelivery(order) {
  const phone = ghPhone(order.phone);
  const message = `NEBULA DATA PLUS: ${order.network} ${Number(order.gb)}GB has been delivered to ${order.phone}. Order ${order.id}. Amount GH₵${Number(order.price).toFixed(2)}.`;
  if (HUBTEL_SMS_URL && HUBTEL_CLIENT_ID && HUBTEL_CLIENT_SECRET) {
    const auth = Buffer.from(`${HUBTEL_CLIENT_ID}:${HUBTEL_CLIENT_SECRET}`).toString('base64');
    const url = new URL(HUBTEL_SMS_URL);
    url.searchParams.set('From', HUBTEL_SENDER_ID); url.searchParams.set('To', phone); url.searchParams.set('Content', message);
    const r = await httpFetch(url, { method: 'GET', headers: { Authorization: `Basic ${auth}` } });
    const data = await r.text();
    if (!r.ok) throw new Error(`Hubtel SMS HTTP ${r.status}: ${data.slice(0, 300)}`);
    return { provider: 'Hubtel SMS', providerMessageId: null };
  }
  if (SMS_WEBHOOK_URL) {
    const r = await httpFetch(SMS_WEBHOOK_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ phone: order.phone, type: 'Delivery', title: 'Data delivered successfully', message }) });
    if (!r.ok) throw new Error(`SMS webhook HTTP ${r.status}`);
    return { provider: 'SMS webhook', providerMessageId: null };
  }
  throw new Error('SMS is not configured.');
}

async function sendDeliveryNotifications(order) {
  if (!order?.id) return;
  const results = [];
  const dispatch = async (channel, fn) => {
    const key = `DELIVERY-${order.id}-${channel}`;
    const existing = await prisma.notificationDispatch.findUnique({ where: { dedupeKey: key } });
    if (existing?.status === 'Sent') return true;
    try {
      const sent = await fn();
      await prisma.notificationDispatch.upsert({ where: { dedupeKey: key }, update: { status: 'Sent', provider: sent.provider, providerMessageId: sent.providerMessageId, sentAt: new Date(), lastError: null }, create: { orderId: order.id, channel, status: 'Sent', provider: sent.provider, providerMessageId: sent.providerMessageId, sentAt: new Date(), dedupeKey: key } });
      results.push({ channel, status: 'Sent' }); return true;
    } catch (e) {
      await prisma.notificationDispatch.upsert({ where: { dedupeKey: key }, update: { status: 'Failed', attempts: { increment: 1 }, lastError: String(e.message || e).slice(0, 500) }, create: { orderId: order.id, channel, status: 'Failed', attempts: 1, lastError: String(e.message || e).slice(0, 500), dedupeKey: key } }).catch(() => { });
      results.push({ channel, status: 'Failed', error: String(e.message || e) }); return false;
    }
  };
  const whatsappSent = await dispatch('WhatsApp', () => sendWhatsAppDelivery(order));
  if (!whatsappSent) await dispatch('SMS', () => sendSmsDelivery(order));
  return results;
}

async function queueResellerWebhook(order, event) {
  if (!order?.userId) return;
  const profile = await prisma.resellerProfile.findUnique({ where: { userId: order.userId }, select: { webhookUrl: true, webhookSecretEnc: true } });
  if (!profile?.webhookUrl || !profile.webhookSecretEnc) return;
  const payload = {
    id: `${order.id}:${event}`,
    event,
    createdAt: new Date().toISOString(),
    data: {
      orderId: order.id,
      network: order.network,
      gb: Number(order.gb),
      phone: order.phone,
      price: Number(order.price),
      paymentStatus: order.paymentStatus,
      deliveryStatus: order.deliveryStatus
    }
  };
  try {
    await prisma.resellerWebhookDelivery.create({ data: { userId: order.userId, orderId: order.id, event, payload } });
  } catch (error) {
    if (!isPrismaCode(error, 'P2002')) throw error;
  }
}

async function dispatchResellerWebhooks() {
  await prisma.resellerWebhookDelivery.updateMany({
    where: { status: 'Delivering', nextAttemptAt: { lt: new Date() } },
    data: { status: 'Retrying', nextAttemptAt: new Date() }
  });
  const due = await prisma.resellerWebhookDelivery.findMany({
    where: { status: { in: ['Pending', 'Retrying'] }, nextAttemptAt: { lte: new Date() } },
    orderBy: { createdAt: 'asc' },
    take: 20
  });
  for (const delivery of due) {
    const claimed = await prisma.resellerWebhookDelivery.updateMany({
      where: { id: delivery.id, status: { in: ['Pending', 'Retrying'] } },
      data: { status: 'Delivering', nextAttemptAt: new Date(Date.now() + 5 * 60 * 1000) }
    });
    if (claimed.count !== 1) continue;
    try {
      const profile = await prisma.resellerProfile.findUnique({ where: { userId: delivery.userId } });
      if (!profile?.webhookUrl || !profile.webhookSecretEnc) throw new Error('Webhook configuration is missing.');
      const serialized = JSON.stringify(delivery.payload);
      const secret = decryptText(profile.webhookSecretEnc, MFA_SECRET_KEY);
      const signature = crypto.createHmac('sha256', secret).update(serialized).digest('hex');
      const response = await safePostJson({
        url: profile.webhookUrl,
        payload: delivery.payload,
        headers: { 'x-nebula-event': delivery.event, 'x-nebula-signature': `sha256=${signature}` }
      });
      if (response.status < 200 || response.status >= 300) throw new Error(`Webhook HTTP ${response.status}`);
      await prisma.resellerWebhookDelivery.update({ where: { id: delivery.id }, data: { status: 'Sent', attempts: { increment: 1 }, deliveredAt: new Date(), lastError: null } });
    } catch (error) {
      const attempts = delivery.attempts + 1;
      const exhausted = attempts >= 5;
      await prisma.resellerWebhookDelivery.update({ where: { id: delivery.id }, data: {
        status: exhausted ? 'Failed' : 'Retrying',
        attempts,
        nextAttemptAt: new Date(Date.now() + Math.min(60 * 60 * 1000, 60 * 1000 * (2 ** attempts))),
        lastError: String(error?.message || error).slice(0, 300)
      } });
    }
  }
}

async function queueDelivery(orderId) {
  const order = await prisma.order.findUnique({ where: { id: orderId } });
  if (!order || order.paymentStatus !== 'Paid' || order.deliveryStatus === 'Delivered') return;
  const verificationPending = isMtnVerificationPending(order);
  // Keep the scheduled recheck lock for unverified MTN numbers.
  await prisma.order.updateMany({
    where: { id: orderId, paymentStatus: 'Paid', deliveryStatus: { in: ['NotStarted', 'Queued'] } },
    data: {
      status: 'Processing',
      deliveryStatus: 'Queued',
      deliveryLockedUntil: verificationPending ? new Date(Date.now() + NOTIFY_VERIFICATION_RECHECK_MS) : null
    }
  });
  if (verificationPending) {
    await notifyUser(order.userId, 'Delivery', 'Order awaiting MTN number verification', `Payment is recorded for ${order.network} ${Number(order.gb)}GB. Your number is not yet eligible. We will recheck it every ${NOTIFY_VERIFICATION_RECHECK_MINUTES} minutes and send the data automatically once Notify approves it. Verification may take 7 working days or longer. Your order will remain pending; it will not be cancelled automatically.`);
  } else {
    await notifyUser(order.userId, 'Delivery', 'Your data is being delivered', `${order.network} ${Number(order.gb)}GB is being processed for ${maskPhone(order.phone)}.`);
  }
}

// Start delivering straight away instead of waiting for the next worker tick. Safe: claims are atomic.
function kickDelivery(orderId) {
  setImmediate(async () => {
    try {
      const order = await prisma.order.findUnique({ where: { id: orderId } });
      if (order) await processDelivery(order);
    } catch (error) { console.error('[kickDelivery]', error?.message || error); }
  });
}

// ---- Rewards and referral settings (live, from the database, cached for a few seconds) ----------------------------------
let rewardSettingsLast = { value: DEFAULT_REWARD_SETTINGS, at: 0 };
const currentRewardSettings = () => rewardSettingsLast.value; // last known values, for code that cannot wait for the database
async function loadRewardSettings(force = false) {
  if (!force && Date.now() - rewardSettingsLast.at < 10_000) return rewardSettingsLast.value;
  try {
    const row = await prisma.rewardSetting.findUnique({ where: { id: 1 } });
    rewardSettingsLast = { value: normalizeSettings(row), at: Date.now() };
  } catch (error) { console.error('[rewards] could not read settings, using the last known values:', error?.message || error); rewardSettingsLast = { ...rewardSettingsLast, at: Date.now() - 5_000 }; }
  return rewardSettingsLast.value;
}
const pointValueGhs = () => valuePerPoint(currentRewardSettings()); // GH₵ per point at the best redemption level
async function loadLiveCampaigns() {
  try { return await prisma.referralCampaign.findMany({ where: { active: true, startsAt: { lte: new Date() }, OR: [{ endsAt: null }, { endsAt: { gt: new Date() } }] } }); }
  catch (error) { console.error('[rewards] could not read campaigns:', error?.message || error); return []; }
}

async function awardLoyaltyAndReferral(order) {
  if (!order.userId) return;
  const settings = await loadRewardSettings();
  // Paused rewards earn nothing; existing points are kept.
  const points = settings.enabled ? pointsForPrice(order.price, settings.pointsPerGhs) : 0;
  if (points > 0) try {
    await prisma.$transaction(async (tx) => {
      // Unique orderId makes loyalty awarding idempotent even if delivery confirmation is retried.
      await tx.loyaltyTransaction.create({
        data: { userId: order.userId, orderId: order.id, points, note: `Earned from completed order ${order.id}` }
      });
      await tx.user.update({ where: { id: order.userId }, data: { loyaltyPoints: { increment: points } } });
    });
  } catch (e) {
    if (!(e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002')) throw e;
  }

  // The referral reward is earned only after the referred customer has a successful delivery. It does not depend on loyalty points.
  try {
    let paid = null, held = null;
    await prisma.$transaction(async (tx) => {
      const referral = await tx.referral.findUnique({ where: { referredId: order.userId } });
      if (!referral || referral.status !== 'Pending') return;
      const rewardedCount = await tx.referral.count({ where: { referrerId: referral.referrerId, status: 'Rewarded', reward: { gt: 0 } } });
      const verdict = decideQualification({ settings, promisedReward: referral.promisedReward === null ? undefined : Number(referral.promisedReward), referrerRewardedCount: rewardedCount });
      const now = new Date();
      // Claiming from Pending makes this happen exactly once, even if delivery confirmation is retried.
      const claimed = await tx.referral.updateMany({
        where: { id: referral.id, status: 'Pending' },
        data: { status: verdict.status, qualified: true, qualifiedAt: now, reward: verdict.amount, rewardedAt: verdict.status === 'Rewarded' ? now : null }
      });
      if (claimed.count !== 1) return;
      if (verdict.pay) {
        await tx.walletTransaction.create({ data: { userId: referral.referrerId, type: 'Credit', amount: verdict.amount, reference: `REF-${referral.id}`, note: `Qualified referral reward for ${order.id}` } });
        await tx.user.update({ where: { id: referral.referrerId }, data: { walletBalance: { increment: verdict.amount } } });
        paid = { referrerId: referral.referrerId, amount: verdict.amount };
      } else if (verdict.status === 'Qualified') held = { referrerId: referral.referrerId, amount: verdict.amount, reason: verdict.reason };
    });
    if (paid) await notifyUser(paid.referrerId, 'Promotion', 'Referral reward earned', `You earned GH₵${paid.amount.toFixed(2)} because your referral completed a successful data purchase.`);
    if (held) {
      await notifyUser(held.referrerId, 'Promotion', 'Referral reward earned', `Your referral completed a successful purchase and you have earned GH₵${held.amount.toFixed(2)}. ${QUALIFIED_REASONS[held.reason]}, so it will be paid after the administrator reviews it.`);
      await notifySuperAdmin('Referral reward waiting', `A referral reward of GH₵${held.amount.toFixed(2)} is earned but not yet paid (${QUALIFIED_REASONS[held.reason].toLowerCase()}). Open Rewards & referrals to pay it.`);
    }
  } catch (e) {
    if (!(e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002')) throw e;
  }
}

// Side effects after an order has been atomically marked Delivered. Each step is isolated:
// a failure here can never trigger another provider call, and the worker sweep repairs missed rewards.
async function runDeliveredEffects(orderId) {
  const updated = await safely('post-delivery:load', () => prisma.order.findUnique({ where: { id: orderId } }));
  if (!updated) return;
  liveDeliveryChanged();
  await safely('post-delivery:rewards', () => awardLoyaltyAndReferral(updated));
  await safely('post-delivery:in-app', () => notifyUser(updated.userId, 'Delivery', 'Data delivered successfully', `${updated.network} ${Number(updated.gb)}GB has been delivered successfully.`));
  await safely('post-delivery:messages', () => sendDeliveryNotifications(updated));
  await safely('post-delivery:reseller-webhook', () => queueResellerWebhook(updated, 'order.delivered'));
}

async function recordAttempt(orderId, attemptNo, providerName, status, response, error) {
  await safely('delivery-attempt', () => prisma.deliveryAttempt.create({
    data: { orderId, attempt: attemptNo, provider: providerName, status, response: response ? String(response).slice(0, 5000) : null, error: error ? String(error).slice(0, 500) : null }
  }));
}

async function finalizeDelivery(order, providerName, attemptNo) {
  let finalized = null;
  for (let i = 0; i < 3 && !finalized; i++) {
    try {
      finalized = await prisma.order.updateMany({
        where: { id: order.id, paymentStatus: 'Paid', deliveryStatus: 'Processing', deliveredAt: null },
        data: { status: 'Completed', deliveryStatus: 'Delivered', deliveryProvider: providerName, deliveryAttempts: attemptNo, deliveredAt: new Date(), deliveryLockedUntil: null, lastDeliveryError: null }
      });
    } catch (error) {
      console.error(`[finalize] ${order.id} attempt ${i + 1}:`, error?.message || error);
      await sleep(500 * (i + 1));
    }
  }
  if (!finalized) {
    // The provider already confirmed. The success is stored in delivery_attempts, so when the lock
    // expires the next worker run finalises this order WITHOUT calling a provider again.
    console.error(`[CRITICAL] ${order.id} was delivered by ${providerName} but could not be marked Delivered. It will be finalised automatically.`);
    return;
  }
  if (finalized.count === 1) await runDeliveredEffects(order.id);
}

async function failOrRetry(claimed, attemptNo, reason) {
  if (attemptNo < MAX_DELIVERY_ATTEMPTS) {
    const delay = retryDelaySeconds(attemptNo, DELIVERY_RETRY_BASE_SECONDS);
    await prisma.order.updateMany({
      where: { id: claimed.id, deliveryStatus: 'Processing', deliveredAt: null },
      data: { status: 'Processing', deliveryStatus: 'Retrying', deliveryAttempts: attemptNo, deliveryLockedUntil: new Date(Date.now() + delay * 1000), lastDeliveryError: String(reason).slice(0, 500) }
    });
    return;
  }

  // Out of attempts: only Wallet payments are refunded to the in-app wallet.
  // Paystack payments must go through the external refund workflow, never become wallet credit.
  const walletRefundable = claimed.method === 'Wallet' && Boolean(claimed.userId);
  const needsExternalRefund = claimed.method === 'Paystack' && Boolean(claimed.paymentReference);
  const reference = `REFUND-${claimed.id}`;
  const failed = await prisma.$transaction(async tx => {
    const moved = await tx.order.updateMany({
      where: { id: claimed.id, deliveryStatus: 'Processing', deliveredAt: null },
      data: {
        status: 'Failed', deliveryStatus: 'Failed', deliveryAttempts: attemptNo, deliveryLockedUntil: null,
        lastDeliveryError: walletRefundable ? String(reason).slice(0, 500) : `Delivery failed after ${attemptNo} attempts. ${needsExternalRefund ? 'PAYSTACK REFUND REVIEW REQUIRED' : 'MANUAL REFUND REVIEW REQUIRED'} (ref ${claimed.paymentReference || 'n/a'}).`,
        ...(walletRefundable ? { paymentStatus: 'Refunded' } : {})
      }
    });
    if (moved.count !== 1) return false;
    if (walletRefundable) {
      const existing = await tx.walletTransaction.findUnique({ where: { reference } });
      if (!existing) {
        await tx.user.update({ where: { id: claimed.userId }, data: { walletBalance: { increment: Number(claimed.price) } } });
        await tx.walletTransaction.create({ data: { userId: claimed.userId, type: 'Refund', amount: Number(claimed.price), reference, note: `Automatic refund for failed order ${claimed.id}` } });
      }
    } else if (needsExternalRefund) {
      const existingRefund = await tx.refundCase.findUnique({ where: { orderId: claimed.id } });
      if (!existingRefund) await tx.refundCase.create({ data: { orderId: claimed.id, userId: claimed.userId, requestedAmount: claimed.price, reason: `Delivery failed after ${attemptNo} attempts. ${String(reason).slice(0, 350)}`, status: 'Requested', refundMethod: 'Paystack' } });
    }
    return true;
  });
  if (!failed) return;
  liveDeliveryChanged();
  if (walletRefundable) {
    await notifyUser(claimed.userId, 'Payment', 'Order failed and wallet refund issued', `Order ${claimed.id} could not be delivered after ${attemptNo} attempts. GH₵${Number(claimed.price).toFixed(2)} has been returned to your Nebula wallet.`);
  } else {
    const detail = needsExternalRefund ? 'A Paystack refund case was created for administrator review.' : 'Please contact support for a payment review.';
    if (claimed.userId) await notifyUser(claimed.userId, 'Payment', 'Order failed, refund review opened', `Order ${claimed.id} could not be delivered. ${detail}`);
    console.error(`[ACTION REQUIRED] Order ${claimed.id} failed after ${attemptNo} attempts. Refund review required (ref ${claimed.paymentReference || 'n/a'}).`);
    await notifyAdmins('Payment', 'Failed order needs refund review', `Order ${claimed.id} failed after ${attemptNo} delivery attempts. Review the refund case and payment method in the admin dashboard.`);
    await logAudit(null, 'MANUAL_REFUND_REQUIRED', 'Order', claimed.id, { reference: claimed.paymentReference, amount: Number(claimed.price), method: claimed.method });
  }
}



// ---- Supplier keys and mode that an administrator can change from the admin page.
// Values are encrypted (AES-256-GCM) with SECRETS_ENCRYPTION_KEY, which lives only in the hosting environment.
// A saved value overrides the environment value; removing it falls back to the environment again.
let RUNTIME_SECRETS_KEY = null;
if (process.env.SECRETS_ENCRYPTION_KEY) {
  try { RUNTIME_SECRETS_KEY = deriveKey(parseMasterKey(process.env.SECRETS_ENCRYPTION_KEY), 'runtime-secrets'); }
  catch { throw new Error('SECRETS_ENCRYPTION_KEY must be 32 random bytes (64 hex characters).'); }
}
const SECRET_SLOTS = {
  notifySandbox: { label: 'Notify sandbox key', valid: v => /^nd_test_\S{8,190}$/.test(v), get: () => NOTIFY_SANDBOX_API_KEY, set: v => { NOTIFY_SANDBOX_API_KEY = v; }, hint: 'Starts with nd_test_' },
  notifyLive: { label: 'Notify live key', valid: v => /^nd_live_\S{8,190}$/.test(v), get: () => NOTIFY_LIVE_API_KEY, set: v => { NOTIFY_LIVE_API_KEY = v; }, hint: 'Starts with nd_live_' },
  backupKey: { label: 'GigPilot API key', valid: v => /^\S{8,200}$/.test(v), get: () => BACKUP_API_KEY, set: v => { BACKUP_API_KEY = v; }, hint: 'GigPilot API key (keep private)' },
  backupWebhook: { label: 'GigPilot webhook secret', valid: v => /^\S{8,200}$/.test(v), get: () => BACKUP_WEBHOOK_SECRET, set: v => { BACKUP_WEBHOOK_SECRET = v; }, hint: 'Used to verify backup callbacks' }
};
const ENV_SECRET_DEFAULTS = Object.fromEntries(Object.entries(SECRET_SLOTS).map(([k, v]) => [k, v.get()]));
const ENV_MODE_DEFAULT = NOTIFY_MODE;
const secretSource = {}; // slot -> 'admin' when the saved value is in use
let modeSource = 'environment';
const last4 = v => (v ? `…${String(v).slice(-4)}` : '');

function recomputeRuntimeSecrets() {
  NOTIFY_API_KEY = NOTIFY_MODE === 'live'
    ? (NOTIFY_LIVE_API_KEY.startsWith('nd_live_') ? NOTIFY_LIVE_API_KEY : '')
    : (NOTIFY_SANDBOX_API_KEY.startsWith('nd_test_') ? NOTIFY_SANDBOX_API_KEY : '');
  BACKUP_READY = Boolean(BACKUP_API_BASE && BACKUP_API_KEY);
  // A new key or mode starts with a clean health record.
  for (const b of Object.values(supplierBreakers)) b.success();
}

async function loadRuntimeSecrets(client = prisma) {
  const before = [NOTIFY_SANDBOX_API_KEY, NOTIFY_LIVE_API_KEY, BACKUP_API_KEY, BACKUP_WEBHOOK_SECRET, NOTIFY_MODE, ACTIVE_DATA_SUPPLIER].join('|');
  // Rebuild from environment defaults plus persisted overrides on every refresh. This
  // makes key deletion and admin changes visible to every Render instance.
  for (const [name, slot] of Object.entries(SECRET_SLOTS)) { slot.set(ENV_SECRET_DEFAULTS[name]); delete secretSource[name]; }
  NOTIFY_MODE = ENV_MODE_DEFAULT; modeSource = 'environment'; ACTIVE_DATA_SUPPLIER = ENV_ACTIVE_DATA_SUPPLIER;
  const rows = await client.runtimeSecret.findMany();
  for (const row of rows) {
    if (row.name === 'active_data_supplier') { if (row.value === 'primary' || row.value === 'backup') ACTIVE_DATA_SUPPLIER = row.value; continue; }
    if (row.name === 'notify_mode') {
      if (row.value === 'live' || row.value === 'sandbox') { NOTIFY_MODE = row.value; modeSource = 'admin'; }
      continue;
    }
    const slot = SECRET_SLOTS[row.name];
    if (!slot) continue;
    if (!RUNTIME_SECRETS_KEY) { console.warn(`[secrets] ${row.name} is saved in the database but SECRETS_ENCRYPTION_KEY is not set; using the environment value.`); continue; }
    try { const v = decryptText(row.value, RUNTIME_SECRETS_KEY); if (slot.valid(v)) { slot.set(v); secretSource[row.name] = 'admin'; } }
    catch { console.error(`[secrets] Could not decrypt ${row.name}; using the environment value.`); }
  }
  const after = [NOTIFY_SANDBOX_API_KEY, NOTIFY_LIVE_API_KEY, BACKUP_API_KEY, BACKUP_WEBHOOK_SECRET, NOTIFY_MODE, ACTIVE_DATA_SUPPLIER].join('|');
  if (before !== after) recomputeRuntimeSecrets();
}

async function confirmAdminPassword(req, password) {
  if (!password || typeof password !== 'string') return false;
  return argon2.verify(req.user.passwordHash, password).catch(() => false);
}
const secretsLimiter = rateLimit({ ...shared('secrets'), windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many key changes. Please wait a few minutes and try again.' } });
// A Notify mode change changes the webhook signing key. Do not switch while ANY submitted or held order
// could still need a callback signed with the previous key, including orders later marked failed/refunded.
const activeNotifySlot = () => (NOTIFY_MODE === 'live' ? 'notifyLive' : 'notifySandbox');
/** Notify signs its delivery confirmations with the API key itself, and the backup supplier with the callback secret.
 *  Replacing either while orders are still waiting makes their confirmations fail the signature check and strands the orders. */
// A single PostgreSQL advisory lock serializes supplier-key rotation, manual supplier
// switching, delivery claims and new order creation across all Render instances.
const SUPPLIER_CONFIG_LOCK_A = 741209;
const SUPPLIER_CONFIG_LOCK_B = 20261121;
async function withSupplierConfigLock(work) {
  return prisma.$transaction(async tx => {
    await tx.$queryRaw`SELECT 1 AS locked FROM (SELECT pg_advisory_xact_lock(${SUPPLIER_CONFIG_LOCK_A}, ${SUPPLIER_CONFIG_LOCK_B})) AS supplier_config_lock`;
    return work(tx);
  }, { maxWait: 10000, timeout: 30000 });
}
const inFlightSupplierOrders = (client = prisma, route = null) => client.order.count({
  where: {
    paymentStatus: { in: ['Paid', 'Refunded'] },
    deliveredAt: null,
    ...(route ? { deliveryRoute: route } : {}),
    OR: [
      { deliveryStatus: { in: ['NotStarted', 'Queued', 'Processing', 'Retrying'] } },
      { providerOrderReference: { not: null } }
    ]
  }
});
async function inFlightNotifyOrders(client = prisma) {
  const dataOrders = await inFlightSupplierOrders(client, 'primary');
  const serviceOrders = await client.serviceOrder.count({
    where: {
      paymentStatus: { in: ['Paid', 'Refunded'] },
      stage: { in: ['Queued', 'Submitting', 'Held', 'Submitted'] }
    }
  });
  return dataOrders + serviceOrders;
}
async function inFlightForSlot(slotName, client = prisma) {
  if (slotName === activeNotifySlot()) return inFlightNotifyOrders(client);
  if (slotName === 'backupWebhook' || slotName === 'backupKey') return inFlightSupplierOrders(client, 'backup');
  return 0;
}

// ---- Supplier calls (primary = Notify, backup = optional second supplier). Both receive the same idempotency key.
const pickField = (obj, field) => String(obj?.[field] ?? obj?.data?.[field] ?? '').trim();

async function submitToSupplier(route, order, bundle) {
  const primary = route === 'primary';
  const network = order.network === 'AirtelTigo' ? 'AT' : order.network;
  const url = primary ? `${NOTIFY_API_BASE}/order` : `${BACKUP_API_BASE}${BACKUP_ORDER_PATH}`;
  const headers = primary
    ? { 'x-api-key': NOTIFY_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json', 'Idempotency-Key': order.deliveryRequestKey }
    : { [BACKUP_AUTH_HEADER]: `${BACKUP_AUTH_SCHEME}${BACKUP_API_KEY}`, 'Content-Type': 'application/json', Accept: 'application/json', 'Idempotency-Key': order.deliveryRequestKey };
  const packageId = primary ? bundle.notifyPackageId : bundle.backupPackageId;
  const body = primary
    ? { package_id: packageId, phone_number: order.phone, network }
    : { package_id: packageId, phone: order.phone, client_reference: order.deliveryRequestKey };
  let response;
  try {
    response = await httpFetch(url, { method: 'POST', headers, body: JSON.stringify(body) });
  } catch (error) {
    return { ...classifySubmission({ error }), result: {}, reference: '' };
  }
  const result = await response.json().catch(() => ({}));
  const data = result?.data || result;
  const reference = primary ? pickField(result, 'reference') : String(data?.id || data?.order_id || data?.reference || data?.client_reference || '').trim();
  const providerStatus = primary ? pickField(result, 'status') : String(data?.status || '').trim();
  const classification = primary
    ? classifySubmission({ status: response.status, ok: response.ok || response.status === 409, reference, providerStatus })
    : classifyGigPilotSubmission({ status: response.status, ok: response.ok || response.status === 409, reference, providerStatus });
  return { ...classification, result, reference };
}

// Ask a supplier whether it already has an order for our idempotency key. Only used when a lookup path is configured.
async function lookupSupplierOrder(route, key) {
  const pathTemplate = route === 'primary' ? NOTIFY_STATUS_PATH : BACKUP_STATUS_PATH;
  if (!pathTemplate) return { known: false };
  const base = route === 'primary' ? NOTIFY_API_BASE : BACKUP_API_BASE;
  const headers = route === 'primary'
    ? { 'x-api-key': NOTIFY_API_KEY, Accept: 'application/json' }
    : { [BACKUP_AUTH_HEADER]: `${BACKUP_AUTH_SCHEME}${BACKUP_API_KEY}`, Accept: 'application/json' };
  try {
    const response = await httpFetch(`${base}${pathTemplate.replace('{key}', encodeURIComponent(key))}`, { headers });
    const data = await response.json().catch(() => ({}));
    const payload = data?.data || data;
    const reference = route === 'primary' ? pickField(data, 'reference') : String(payload?.id || payload?.order_id || payload?.reference || payload?.client_reference || '').trim();
    // A 404 can mean a bad lookup route, not necessarily that the supplier has no order.
    // Only a successful response with a reference or explicit found:false can resolve a held submission.
    return classifyLookup({ status: response.status, ok: response.ok, reference, found: data?.found === false });
  } catch { return { known: false }; }
}

const lastBreakerAlert = { primary: 0, backup: 0 };
async function noteSupplierFailure(route, reason) {
  supplierBreakers[route].failure(reason);
  if (supplierBreakers[route].state() === 'open' && Date.now() - lastBreakerAlert[route] > 30 * 60 * 1000) {
    lastBreakerAlert[route] = Date.now();
    await notifyAdmins('System', `${SUPPLIER_LABEL[route]} is failing`, `${SUPPLIER_LABEL[route]} has failed repeatedly (${reason}). New orders assigned to this supplier will wait until it recovers or an administrator manually changes the selected supplier.`);
  }
}

async function processDelivery(order) {
  // Atomic claim plus the shared supplier-config lock. A key rotation or manual route
  // switch cannot slip between the claim and the order becoming visible as in-flight.
  const claimed = await withSupplierConfigLock(async tx => {
    const now = new Date();
    const lockUntil = new Date(now.getTime() + DELIVERY_LOCK_SECONDS * 1000);
    const claim = await tx.order.updateMany({
      where: {
        id: order.id,
        paymentStatus: 'Paid',
        providerOrderReference: null,
        deliveredAt: null,
        deliveryStatus: { in: ['Queued', 'Retrying', 'Processing'] },
        deliveryAttempts: { lt: MAX_DELIVERY_ATTEMPTS },
        OR: [{ deliveryLockedUntil: null }, { deliveryLockedUntil: { lt: now } }]
      },
      data: { deliveryStatus: 'Processing', status: 'Processing', deliveryLockedUntil: lockUntil }
    });
    if (claim.count !== 1) return null;
    return tx.order.findUnique({ where: { id: order.id } });
  });
  if (!claimed || claimed.paymentStatus !== 'Paid' || claimed.deliveryStatus === 'Delivered') return;
  // Refresh database-managed credentials so all Render instances use the same current
  // key set. Existing submitted orders are protected by the in-flight key-rotation guard.
  await loadRuntimeSecrets();

  // Hold paid MTN orders while Notify has not yet approved the beneficiary.
  // Verification does not consume delivery attempts and the order is never auto-cancelled.
  if (isMtnVerificationPending(claimed)) {
    const verification = await verifyNotifyBeneficiary(claimed.phone);
    if (verification.unavailable || !verification.eligible) {
      const detail = verification.unavailable ? 'Notify verification is temporarily unavailable.' : 'Notify has not approved this number yet.';
      await prisma.order.updateMany({
        where: { id: claimed.id, deliveryStatus: 'Processing', providerOrderReference: null },
        data: {
          status: 'Processing',
          deliveryStatus: 'Queued',
          deliveryLockedUntil: new Date(Date.now() + NOTIFY_VERIFICATION_RECHECK_MS),
          lastDeliveryError: `${MTN_VERIFICATION_PENDING_PREFIX}${detail} Recheck every ${NOTIFY_VERIFICATION_RECHECK_MINUTES} minutes.`
        }
      });
      return;
    }
    await prisma.order.updateMany({
      where: { id: claimed.id, deliveryStatus: 'Processing', providerOrderReference: null },
      data: { lastDeliveryError: null, deliveryLockedUntil: null }
    });
    await notifyUser(claimed.userId, 'Delivery', 'MTN number verified', `Your MTN number has been approved. We are now submitting your ${Number(claimed.gb)}GB data order for delivery.`);
  }

  // Supplier orders are asynchronous. Submission is not proof of delivery.
  // Safety rule: an order is sent to a second supplier ONLY if the first one definitely did not create it.
  if ((claimed.deliveryRoute === 'backup' ? Boolean(BACKUP_READY) : Boolean(NOTIFY_API_KEY))) {
    const attemptNo = claimed.deliveryAttempts + 1;
    const holdForReconciliation = async (route, reason) => {
      await prisma.order.updateMany({ where: { id: claimed.id, deliveryStatus: 'Processing', providerOrderReference: null }, data: { status: 'Processing', deliveryStatus: 'Queued', deliveryAttempts: attemptNo, deliveryRoute: route, deliveryLockedUntil: SUPPLIER_HOLD_UNTIL, lastDeliveryError: String(reason).slice(0, 500) } });
      await notifyAdmins('System', 'Supplier order needs reconciliation', `Order ${claimed.id}: ${reason}`);
    };
    const acceptOrder = async (route, reference) => {
      await prisma.order.update({ where: { id: claimed.id }, data: { providerOrderReference: reference, deliveryProvider: route === 'backup' ? 'GigPilot' : SUPPLIER_LABEL[route], deliveryRoute: route, costPriceSnapshot: route === 'backup' ? (bundle.backupCostPrice ?? null) : (bundle.costPrice ?? null), deliveryAttempts: attemptNo, status: 'Processing', deliveryStatus: 'Processing', deliveryLockedUntil: null, lastDeliveryError: null } });
      supplierBreakers[route].success();
      if (route === 'backup') {
        await logAudit(null, 'SUPPLIER_MANUAL_BACKUP_ORDER', 'Order', claimed.id, { route, reference }, null);
        await notifyAdmins('System', 'Order submitted through GigPilot', `Order ${claimed.id} was submitted to GigPilot following the administrator's manual supplier selection. Reference ${reference}.`);
      }
      await notifyUser(claimed.userId, 'Delivery', 'Your data order was submitted', `${claimed.network} ${Number(claimed.gb)}GB is awaiting provider confirmation. Order ${claimed.id}.`);
    };
    let activeRoute = 'primary';
    let bundle = null;
    try {
      bundle = await prisma.bundle.findFirst({ where: { network: claimed.network, gb: claimed.gb, active: true } });
      if (!bundle || (claimed.deliveryRoute === 'backup' ? !bundle.backupPackageId : !bundle.notifyPackageId)) {
        const message = `No supplier package ID is mapped for ${claimed.network} ${Number(claimed.gb)}GB.`;
        await prisma.order.updateMany({ where: { id: claimed.id, deliveryStatus: 'Processing' }, data: { deliveryStatus: 'Queued', status: 'Processing', deliveryLockedUntil: SUPPLIER_HOLD_UNTIL, lastDeliveryError: message } });
        await notifyAdmins('System', 'Supplier package mapping required', message);
        return;
      }
      const selectedRoute = claimed.deliveryRoute === 'backup' ? 'backup' : 'primary';
      const selectedReady = selectedRoute === 'primary' ? Boolean(NOTIFY_API_KEY && bundle.notifyPackageId) : Boolean(BACKUP_READY && bundle.backupPackageId);
      const routes = selectedReady && supplierBreakers[selectedRoute].peek() ? [selectedRoute] : [];
      if (!routes.length) {
        // Nothing was sent anywhere, so waiting is completely safe.
        await prisma.order.updateMany({ where: { id: claimed.id, deliveryStatus: 'Processing' }, data: { deliveryStatus: 'Queued', status: 'Processing', deliveryLockedUntil: new Date(Date.now() + 60000), lastDeliveryError: 'Delivery suppliers are temporarily unavailable; will retry shortly.' } });
        return;
      }
      const refusals = [];
      let sentAnywhere = false;
      for (const route of routes) {
        if (!supplierBreakers[route].allow()) continue;
        sentAnywhere = true;
        activeRoute = route;
        // Persist a no-auto-retry guard BEFORE the external side effect. If the process dies between the supplier call and
        // saving its reference, nothing re-sends the order: staff (or the status check) must reconcile first.
        await prisma.order.updateMany({ where: { id: claimed.id, deliveryStatus: 'Processing', providerOrderReference: null }, data: { deliveryRoute: route, deliveryLockedUntil: SUPPLIER_HOLD_UNTIL, lastDeliveryError: `Submitting to ${SUPPLIER_LABEL[route]}; reconcile if interrupted.` } });
        const r = await submitToSupplier(route, claimed, bundle);
        await recordAttempt(claimed.id, attemptNo, SUPPLIER_LABEL[route], r.outcome === 'accepted' ? 'submitted' : r.outcome === 'rejected' ? 'failed' : 'unknown', JSON.stringify(r.result || {}), r.outcome === 'accepted' ? null : r.reason);
        if (r.outcome === 'accepted') { await acceptOrder(route, r.reference); return; }
        if (r.down) await noteSupplierFailure(route, r.reason); else supplierBreakers[route].release();
        if (r.outcome === 'unknown') {
          const lookup = await lookupSupplierOrder(route, claimed.deliveryRequestKey);
          if (lookup.known && lookup.found) { await acceptOrder(route, lookup.reference); return; }
          if (!(lookup.known && !lookup.found)) {
            await holdForReconciliation(route, `${SUPPLIER_LABEL[route]}: ${r.reason} The order was NOT sent to another supplier, to avoid delivering twice. It will be checked automatically when a status lookup is configured, or resolve it in Admin > Supplier routing.`);
            return;
          }
          // The supplier confirmed it has no such order, so the next supplier is safe to try.
        }
        refusals.push(`${SUPPLIER_LABEL[route]}: ${r.reason}`);
      }
      if (!sentAnywhere) {
        await prisma.order.updateMany({ where: { id: claimed.id, deliveryStatus: 'Processing' }, data: { deliveryStatus: 'Queued', status: 'Processing', deliveryLockedUntil: new Date(Date.now() + 60000), lastDeliveryError: 'Delivery suppliers are temporarily unavailable; will retry shortly.' } });
        return;
      }
      // Every supplier definitely did not create the order: a normal, safe retry with backoff (and a refund if attempts run out).
      await failOrRetry(claimed, attemptNo, refusals.join(' | ') || 'No supplier accepted the order.');
      return;
    } catch (error) {
      // An exception after a supplier call may hide an accepted order. Never auto-submit again.
      const message = `Supplier submission outcome unknown; reconcile before retrying. ${String(error?.message || error).slice(0, 250)}`;
      await recordAttempt(claimed.id, attemptNo, SUPPLIER_LABEL[activeRoute], 'unknown', null, message);
      await holdForReconciliation(activeRoute, message);
      return;
    }
  }

  // Fail closed: do not send paid orders to any legacy generic provider if Notify is not configured.
  if (claimed.deliveryRoute === 'backup' ? !BACKUP_READY : !NOTIFY_API_KEY) {
    await prisma.order.updateMany({ where: { id: claimed.id, deliveryStatus: 'Processing' }, data: { deliveryStatus: 'Queued', status: 'Processing', deliveryLockedUntil: new Date(Date.now() + 300000), lastDeliveryError: 'The selected data supplier is not configured. Order delivery is paused.' } });
    await notifyAdmins('System', 'Notify credentials missing', `Order ${claimed.id} is paused. Configure the selected supplier API key before resuming delivery.`);
    return;
  }

  // No legacy generic-provider fallback exists. If Notify is not configured, the order is held above.

}

let deliveryWorkerTimer = null;
let businessAlertTimer = null;
let serviceSweepTimer = null;
let deliveryTickRunning = false;

// Orders Notify accepted but never confirmed: tell the admin once, so a missed callback cannot go unnoticed.
// How long an order that has NOT failed must stay unresolved before the customer can ask for a refund review.
const REFUND_WAIT_HOURS = 24;
const STALE_PROVIDER_HOURS = posInt(process.env.STALE_PROVIDER_HOURS, 3);
const STALE_PROVIDER_ESCALATION_HOURS = posInt(process.env.STALE_PROVIDER_ESCALATION_HOURS, 24);
async function alertStaleProviderOrders() {
  const stale = await prisma.order.findMany({
    where: { paymentStatus: 'Paid', deliveredAt: null, deliveryStatus: 'Processing', providerOrderReference: { not: null }, createdAt: { lt: new Date(Date.now() - STALE_PROVIDER_HOURS * 3600000) } },
    select: { id: true, network: true, gb: true, deliveryRoute: true, providerOrderReference: true, createdAt: true }, take: 50
  });
  for (const order of stale) {
    const ageHours = Math.floor((Date.now() - order.createdAt.getTime()) / 3600000);
    const escalation = ageHours >= STALE_PROVIDER_ESCALATION_HOURS;
    const action = escalation ? 'STALE_PROVIDER_ORDER_24H' : 'STALE_PROVIDER_ORDER';
    if (await prisma.auditLog.findFirst({ where: { action, entityId: order.id }, select: { id: true } })) continue;
    const supplier = order.deliveryRoute === 'backup' ? 'GigPilot' : 'Notify';
    const message = escalation
      ? `URGENT: Order ${order.id} (${order.network} ${Number(order.gb)}GB) has been paid and remains Processing after ${ageHours} hours. ${supplier} reference: ${order.providerOrderReference}. Check the supplier dashboard and callback logs, confirm delivery with the recipient, and reconcile the order manually. Do not retry delivery or refund until the supplier's final status is confirmed.`
      : `Order ${order.id} (${order.network} ${Number(order.gb)}GB) was accepted by ${supplier} ${ageHours}+ hours ago but no delivery confirmation has arrived. Check the supplier dashboard and webhook settings. Do not retry delivery or refund while the supplier outcome is uncertain.`;
    await logAudit(null, action, 'Order', order.id, { providerReference: order.providerOrderReference, hours: ageHours, supplier }, null);
    await notifyAdmins('Delivery', escalation ? 'URGENT: paid order needs reconciliation' : 'Order awaiting provider confirmation', message);
  }
}

async function deliveryTick() {
  if (deliveryTickRunning) return;
  deliveryTickRunning = true;
  try {
    // Paid wallet orders whose queue step failed would otherwise sit in NotStarted forever.
    await safely('worker:requeue-stuck', () => prisma.order.updateMany({
      where: { paymentStatus: 'Paid', deliveryStatus: 'NotStarted', createdAt: { lt: new Date(Date.now() - 60000) } },
      data: { status: 'Processing', deliveryStatus: 'Queued', deliveryLockedUntil: null }
    }));

    const now = new Date();
    const orders = await prisma.order.findMany({
      where: {
        paymentStatus: 'Paid',
        deliveredAt: null,
        // Orders Notify has already accepted are waiting for its callback; they must not use up the 10 slots below,
        // or once ten of them are waiting no new paid order would ever be submitted.
        providerOrderReference: null,
        deliveryStatus: { in: ['Queued', 'Retrying', 'Processing'] },
        deliveryAttempts: { lt: MAX_DELIVERY_ATTEMPTS },
        OR: [{ deliveryLockedUntil: null }, { deliveryLockedUntil: { lt: now } }]
      },
      orderBy: { createdAt: 'asc' },
      take: 10
    });
    for (const order of orders) await safely(`worker:${order.id}`, () => processDelivery(order));
    await safely('worker:stale-provider-orders', alertStaleProviderOrders);
    await safely('worker:reconcile-held', reconcileHeldOrders);
    await safely('worker:escalate-held', escalateHeldOrders);
    await safely('worker:reseller-webhooks', dispatchResellerWebhooks);
    await safely('worker:money-trail', moneyTrailWatch);
    await safely('worker:rate-limit-sweep', sweepRateLimits);

    // Repair: delivered orders whose loyalty points were never recorded (awarding is idempotent).
    const missing = await prisma.order.findMany({
      where: { deliveryStatus: 'Delivered', userId: { not: null }, deliveredAt: { gte: new Date(Date.now() - 7 * 86400000) }, loyaltyTransaction: { is: null } },
      take: 20
    });
    for (const order of missing) await safely(`worker:rewards:${order.id}`, () => awardLoyaltyAndReferral(order));
  } catch (error) {
    console.error('Delivery worker:', error?.message || error);
  } finally {
    deliveryTickRunning = false;
  }
}


// Orders held because a supplier's answer was uncertain. If the supplier can be asked (status lookup configured),
// the question is settled automatically: found -> follow it; confirmed absent -> safe to send again. Otherwise a person decides.
const HELD_ORDER_WHERE = () => ({
  paymentStatus: 'Paid', deliveredAt: null, providerOrderReference: null, deliveryStatus: 'Queued', deliveryLockedUntil: SUPPLIER_HOLD_UNTIL,
  OR: [{ lastDeliveryError: { contains: 'Submitting to' } }, { lastDeliveryError: { contains: 'NOT sent to another supplier' } }, { lastDeliveryError: { contains: 'outcome unknown' } }, { lastDeliveryError: { contains: 'Notify submission' } }]
});
async function reconcileHeldOrders() {
  const held = await prisma.order.findMany({ where: { ...HELD_ORDER_WHERE(), updatedAt: { lt: new Date(Date.now() - 2 * 60 * 1000) } }, orderBy: { updatedAt: 'asc' }, take: 10 });
  for (const order of held) {
    const route = order.deliveryRoute === 'backup' ? 'backup' : 'primary';
    if (route === 'backup' && !BACKUP_READY) continue;
    const lookup = await lookupSupplierOrder(route, order.deliveryRequestKey);
    if (!lookup.known) continue;
    if (lookup.found) {
      const moved = await prisma.order.updateMany({ where: { id: order.id, providerOrderReference: null, deliveredAt: null }, data: { providerOrderReference: lookup.reference, deliveryProvider: SUPPLIER_LABEL[route], deliveryRoute: route, status: 'Processing', deliveryStatus: 'Processing', deliveryLockedUntil: null, lastDeliveryError: null } });
      if (moved.count) await logAudit(null, 'SUPPLIER_RECONCILED_FOUND', 'Order', order.id, { route, reference: lookup.reference }, null);
    } else {
      const moved = await prisma.order.updateMany({ where: { id: order.id, providerOrderReference: null, deliveredAt: null, deliveryStatus: 'Queued' }, data: { deliveryStatus: 'Retrying', deliveryLockedUntil: null, lastDeliveryError: 'Supplier confirmed it has no such order; sending again.' } });
      if (moved.count) await logAudit(null, 'SUPPLIER_RECONCILED_ABSENT', 'Order', order.id, { route }, null);
    }
  }
}

// Reminders for orders that stay held: after 1 hour and again after 6 hours. Never refunds or re-sends by itself.
async function escalateHeldOrders() {
  const stages = [{ hours: 1, label: 'HELD_ORDER_REMINDER_1H' }, { hours: 6, label: 'HELD_ORDER_REMINDER_6H' }];
  const held = await prisma.order.findMany({ where: { ...HELD_ORDER_WHERE(), updatedAt: { lt: new Date(Date.now() - 3600 * 1000) } }, orderBy: { updatedAt: 'asc' }, take: 50 });
  if (!held.length) return;
  const done = await prisma.auditLog.findMany({ where: { action: { in: stages.map(x => x.label) }, entityId: { in: held.map(o => o.id) } }, select: { action: true, entityId: true } });
  const sent = new Set(done.map(d => `${d.entityId}:${d.action}`));
  for (const order of held) {
    const ageHours = (Date.now() - order.updatedAt.getTime()) / 3600000;
    const stage = [...stages].reverse().find(x => ageHours >= x.hours && !sent.has(`${order.id}:${x.label}`));
    if (!stage || [...stages].some(x => ageHours >= x.hours && sent.has(`${order.id}:${x.label}`) && x.hours >= stage.hours)) continue;
    await notifyAdmins('Delivery', `Order still on hold (${Math.floor(ageHours)}h)`, `Order ${order.id} (${order.network} ${Number(order.gb)}GB) has waited ${Math.floor(ageHours)} hour(s) for a supplier decision. Open Admin > Supplier routing and check the supplier dashboard. The customer has already paid.`);
    await logAudit(null, stage.label, 'Order', order.id, { hoursOnHold: Math.floor(ageHours) }, null);
    if (stage.hours === 6) await logAudit(null, 'HELD_ORDER_REMINDER_1H', 'Order', order.id, { skipped: true }, null);
  }
}

function startDeliveryWorker() {
  deliveryWorkerTimer = setInterval(deliveryTick, DELIVERY_WORKER_INTERVAL_MS);
}

let dummyHash = null;
async function getDummyHash() {
  dummyHash ??= await argon2.hash(crypto.randomBytes(16).toString('hex'), PASSWORD_HASH_OPTIONS);
  return dummyHash;
}

// Sessions that were signed out stay unusable until they would have expired anyway (kept in memory; a restart clears the list,
// and the token itself still expires within 2 hours).
const revokedSessions = new Map();
// When a customer's password is reset, every session signed in before that moment stops working (kept in memory like the list above; tokens expire within 2 hours anyway).
const passwordChangedAt = new Map();
const revokeSession = async payload => { if (!payload?.jti) return; const expiresAt = new Date((payload.exp || Math.floor(Date.now() / 1000) + 7200) * 1000); revokedSessions.set(payload.jti, expiresAt.getTime()); try { await prisma.revokedSession.upsert({ where: { jti: payload.jti }, create: { jti: payload.jti, expiresAt }, update: { expiresAt } }); } catch (error) { console.error('[session] persistent revocation failed:', error.message); throw error; } };
setInterval(() => { const now = Date.now(); for (const [id, exp] of revokedSessions) if (exp <= now) revokedSessions.delete(id); for (const [id, at] of passwordChangedAt) if (now - at > 3 * 60 * 60 * 1000) passwordChangedAt.delete(id); }, 10 * 60 * 1000).unref();
setInterval(() => prisma.revokedSession.deleteMany({ where: { expiresAt: { lte: new Date() } } }).catch(error => console.warn('[session] expired revocation cleanup failed:', error.message)), 60 * 60 * 1000).unref();
setInterval(() => prisma.magicLoginToken.deleteMany({ where: { expiresAt: { lte: new Date() } } }).catch(error => console.warn('[magic-login] expired token cleanup failed:', error.message)), 60 * 60 * 1000).unref();

function issueSession(res, user, { mfa = false } = {}) {
  const token = jwt.sign({ sub: user.id, role: user.role, jti: crypto.randomUUID(), ...(mfa ? { mfa: true, mfaAt: Math.floor(Date.now() / 1000) } : {}) }, JWT_SECRET, {
    expiresIn: '2h', issuer: JWT_ISSUER, audience: JWT_AUDIENCE
  });
  res.cookie(COOKIE, token, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    path: '/',
    maxAge: 2 * 60 * 60 * 1000
  });
}

function verifySessionToken(req) {
  const token = req.cookies[COOKIE];
  if (!token) return null;
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: JWT_ISSUER, audience: JWT_AUDIENCE });
    if (payload?.jti && revokedSessions.has(payload.jti)) return null;
    if (sessionPredatesPasswordChange(payload, passwordChangedAt.get(payload?.sub))) return null;
    return payload;
  } catch {
    return null;
  }
}

async function getActiveSessionPayload(req) {
  const payload = verifySessionToken(req);
  if (!payload?.jti) return payload;
  const revoked = await prisma.revokedSession.findUnique({ where: { jti: payload.jti }, select: { jti: true } });
  return revoked ? null : payload;
}

async function auth(req, res, next) {
  try {
    const payload = verifySessionToken(req);
    if (!payload?.sub) return res.status(401).json({ error: 'Authentication required.' });
    const user = await prisma.user.findUnique({ where: { id: payload.sub } });
    if (!user) return res.status(401).json({ error: 'User not found.' });
    // Admin sessions only count when they were created through the second factor.
    // This also retires any admin session issued before MFA was introduced.
    if (payload?.jti && await prisma.revokedSession.findUnique({ where: { jti: payload.jti }, select: { jti: true } })) return res.status(401).json({ error: 'This session has been revoked. Please sign in again.' });
    // A deactivated administrator loses access immediately, even with a still-valid session cookie.
    if (user.role === 'admin' && user.isActive === false) return res.status(401).json({ error: 'This administrator account has been deactivated.', code: 'ACCOUNT_DEACTIVATED' });
    if (user.role === 'admin' && adminMfaApplies() && payload.mfa !== true) {
      return res.status(401).json({ error: 'Please sign in again with your two-factor code.', code: 'MFA_REQUIRED' });
    }
    req.user = user;
    next();
  } catch (error) { next(error); }
}

function adminMfaApplies() {
  // When two-factor is switched off it applies to nobody, including admins who enrolled earlier (their enrolment is kept for if you switch it back on).
  return ADMIN_MFA_REQUIRED;
}

// ---- MFA challenge (short-lived, separate audience and cookie, so it can never act as a session)
function issueMfaChallenge(res, user, purpose, extra = {}) {
  const token = jwt.sign({ sub: user.id, purpose, ...extra }, JWT_SECRET, { expiresIn: MFA_CHALLENGE_SECONDS, issuer: JWT_ISSUER, audience: MFA_AUDIENCE });
  res.cookie(MFA_COOKIE, token, { httpOnly: true, secure: isProd, sameSite: 'strict', path: '/api/auth/mfa', maxAge: MFA_CHALLENGE_SECONDS * 1000 });
}
function readMfaChallenge(req, purpose) {
  const token = req.cookies?.[MFA_COOKIE];
  if (!token) return null;
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: JWT_ISSUER, audience: MFA_AUDIENCE });
    return payload?.purpose === purpose && payload.sub ? payload : null;
  } catch { return null; }
}
function clearMfaChallenge(res) {
  res.clearCookie(MFA_COOKIE, { httpOnly: true, secure: isProd, sameSite: 'strict', path: '/api/auth/mfa' });
}

const mfaCodeSchema = z.object({ code: z.string().trim().min(6).max(20) });

function lockMessage(user) {
  const minutes = Math.max(1, Math.ceil((user.mfaLockedUntil.getTime() - Date.now()) / 60000));
  return `Too many incorrect codes. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`;
}

// Count a wrong code against the ACCOUNT (persisted, so it works across restarts and instances) and lock after repeated misses.
async function registerMfaFailure(user, req, context) {
  const { mfaFailedAttempts } = await prisma.user.update({ where: { id: user.id }, data: { mfaFailedAttempts: { increment: 1 } }, select: { mfaFailedAttempts: true } });
  await logAudit(user.id, 'ADMIN_MFA_FAILED', 'User', user.id, { context }, req);
  if (mfaFailedAttempts >= MFA_MAX_FAILURES) {
    await prisma.user.update({ where: { id: user.id }, data: { mfaFailedAttempts: 0, mfaLockedUntil: new Date(Date.now() + MFA_LOCK_MINUTES * 60000) } });
    await logAudit(user.id, 'ADMIN_MFA_LOCKED', 'User', user.id, { minutes: MFA_LOCK_MINUTES, context }, req);
    return true;
  }
  return false;
}

// Verify an authenticator code against the stored secret; the step is consumed atomically so a code works exactly once.
async function consumeTotp(user, code) {
  const secret = decryptText(user.mfaSecretEnc, MFA_SECRET_KEY);
  const step = verifyTotp(secret, code, { lastStep: user.mfaLastStep });
  if (step === null) return false;
  const advanced = await prisma.user.updateMany({ where: { id: user.id, OR: [{ mfaLastStep: null }, { mfaLastStep: { lt: step } }] }, data: { mfaLastStep: step } });
  return advanced.count === 1;
}

// Actions that change what the website sells, how orders are fulfilled, stored keys, or the whole database are never queued
// for approval (there is nothing safe to "preview"): only the one Super Admin may do them. Refused attempts are audited.
async function requireSuperAdmin(req, res, next) {
  if (isSuperAdmin(req.user)) return next();
  try { await logAudit(req.user.id, 'ADMIN_ACTION_BLOCKED', 'Route', null, { code: 'SUPER_ADMIN_REQUIRED', method: req.method, route: `${req.baseUrl || ''}${req.route?.path || ''}`.slice(0, 120) }, req); } catch {}
  return res.status(403).json({ error: 'Only the Super Admin can do this.', code: 'SUPER_ADMIN_REQUIRED' });
}

// The server owner is the account named by ADMIN_EMAIL. It is re-seeded at every start and is always an active Super Admin.
function isOwnerEmail(email) {
  const owner = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  return Boolean(owner) && String(email || '').trim().toLowerCase() === owner;
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== 'admin' || req.user.isActive === false) return res.status(403).json({ error: 'Administrator privileges required.' });
  // An account created or reset by a Super Admin has a temporary password: nothing else works until it is changed.
  if (req.user.mustChangePassword && req.originalUrl.split('?')[0] !== '/api/admin/me/password') {
    return res.status(403).json({ error: 'Change your temporary password before using the administrator console.', code: 'PASSWORD_CHANGE_REQUIRED' });
  }
  // Watch the pace of changes. A person cannot make dozens of changes a minute: that is a script or a stolen session.
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    const seen = (isSuperAdmin(req.user) ? superAdminActivity : adminActivity).note(req.user.id);
    if (seen.alert) alertOnce(`admin-burst|${req.user.id}`, 10 * 60 * 1000, { kind: 'admin-burst', severity: seen.pause ? 'high' : 'medium', status: 'Open', actorId: req.user.id, ip: req.ip, summary: `${req.user.name} has made ${seen.count || 'a very large number of'} changes in 10 minutes${seen.pause ? ' and has been paused for 15 minutes' : ''}.` });
    if (seen.pause) return res.status(429).set('Retry-After', String(seen.retryAfterSeconds)).json({ error: 'You are making changes too quickly. This account is paused for a few minutes and the Super Admin has been told.', code: 'ACTIVITY_PAUSED' });
  }
  next();
}

function requireFreshAdminMfa(req, res, next) {
  const payload = verifySessionToken(req);
  if (req.user?.role !== 'admin' || !payload?.mfa || !Number.isFinite(payload?.mfaAt) || Date.now() - payload.mfaAt * 1000 > 10 * 60 * 1000) return res.status(403).json({ error: 'Sign in again with administrator two-factor authentication within the last 10 minutes before this financial action.', code: 'ADMIN_MFA_REQUIRED' });
  next();
}

// Agents are customer accounts with approved pricing, not staff accounts. Keep all customer tools
// unavailable to admin sessions even if an administrator opens the storefront in another tab.
function requireCustomer(req, res, next) {
  if (req.user?.role !== 'customer') return res.status(403).json({ error: 'Customer account access required.' });
  next();
}

function requireAgent(req, res, next) {
  if (req.user?.role !== 'customer' || !req.user.isAgent) return res.status(403).json({ error: 'Approved agent access required.' });
  next();
}

async function authenticateResellerApi(req, res, next) {
  try {
    const match = /^Bearer (nd_(?:test|live)_[A-Za-z0-9_-]{32,})$/.exec(req.get('authorization') || '');
    if (!match) return res.status(401).json({ error: 'A valid reseller API key is required.' });
    const key = match[1];
    const mode = key.startsWith('nd_live_') ? 'live' : 'sandbox';
    const keyHash = crypto.createHash('sha256').update(key).digest('hex');
    const apiKey = await prisma.resellerApiKey.findUnique({ where: { keyHash }, include: { user: { include: { resellerProfile: true } } } });
    if (!apiKey || apiKey.revokedAt || apiKey.mode !== mode || apiKey.user.role !== 'customer') return res.status(401).json({ error: 'A valid reseller API key is required.' });
    if (!apiKey.user.isAgent) return res.status(403).json({ error: 'Approved agent access required.' });
    if (mode === 'live' && !apiKey.user.resellerProfile?.liveApprovedAt) return res.status(403).json({ error: 'Live API access has not been approved.' });
    await prisma.resellerApiKey.update({ where: { id: apiKey.id }, data: { lastUsedAt: new Date() } });
    req.apiReseller = { user: apiKey.user, mode };
    next();
  } catch (error) { next(error); }
}

function optionalResellerApi(req, res, next) {
  return /^Bearer nd_(?:test|live)_/.test(req.get('authorization') || '')
    ? authenticateResellerApi(req, res, next)
    : next();
}

async function assessCoupon(codeValue, { userId = null, isAgent = false, subtotal, tx = prisma } = {}) {
  const code = normalizeCouponCode(codeValue);
  if (!code) return { error: 'Enter a valid coupon code.' };
  if (isAgent) return { error: 'Coupons are available for retail orders only.' };
  const coupon = await tx.promoCode.findUnique({ where: { code } });
  const now = new Date();
  if (!coupon || !couponIsActive(coupon, now)) return { error: 'This coupon is not available.' };
  const redemptionsWhere = {
    couponId: coupon.id,
    OR: [{ status: 'Redeemed' }, { status: 'Reserved', reservedUntil: { gt: now } }]
  };
  const [used, userUsed] = await Promise.all([
    coupon.maxUses == null ? 0 : tx.couponRedemption.count({ where: redemptionsWhere }),
    userId && coupon.perUserLimit != null ? tx.couponRedemption.count({ where: { ...redemptionsWhere, userId } }) : 0
  ]);
  if (coupon.maxUses != null && used >= coupon.maxUses) return { error: 'This coupon has reached its usage limit.' };
  if (coupon.perUserLimit != null && userId && userUsed >= coupon.perUserLimit) return { error: 'You have already used this coupon the maximum number of times.' };
  const discount = calculateCouponDiscount(coupon, subtotal);
  if (discount <= 0 || discount >= Number(subtotal)) return { error: 'This coupon cannot be applied to this order.' };
  return { coupon, code, discount, total: Math.round((Number(subtotal) - discount) * 100) / 100 };
}

function publicUser(user) {
  return { id: user.id, name: user.name, phone: user.phone, email: user.email, role: user.role, isAgent: Boolean(user.isAgent), agentRequested: Boolean(user.agentRequestedAt && !user.isAgent),
    ...(user.role === 'admin' ? { adminLevel: user.adminLevel || 'admin', isSuperAdmin: isSuperAdmin(user), mustChangePassword: Boolean(user.mustChangePassword), isOwner: isOwnerEmail(user.email) } : {}) };
}

function publicOrder(order) {
  return {
    id: order.id,
    network: order.network,
    gb: Number(order.gb),
    price: Number(order.price),
    method: order.method === 'Wallet' ? 'Wallet' : order.method === 'MTN_MoMo' ? 'MTN MoMo' : 'Paystack',
    status: order.status,
    paymentStatus: order.paymentStatus,
    deliveryStatus: order.deliveryStatus,
    couponCode: order.couponCodeSnapshot || null,
    discountAmount: Number(order.discountAmount || 0),
    verificationStatus: isMtnVerificationPending(order) ? 'Pending' : (order.network === 'MTN' ? 'Verified' : null),
    validityDays: order.validityDays,
    deliveredAt: order.deliveredAt?.toISOString() || null,
    recipient: maskPhone(order.phone),
    createdAt: order.createdAt.toISOString()
  };
}

function adminOrder(order) {
  return {
    id: order.id,
    userId: order.userId,
    network: order.network,
    gb: Number(order.gb),
    phone: maskPhone(order.phone),
    price: Number(order.price),
    method: order.method === 'Wallet' ? 'Wallet' : order.method === 'MTN_MoMo' ? 'MTN MoMo' : 'Paystack',
    paymentReference: order.paymentReference,
    status: order.status,
    paymentStatus: order.paymentStatus,
    deliveryStatus: order.deliveryStatus,
    verificationStatus: isMtnVerificationPending(order) ? 'Pending' : (order.network === 'MTN' ? 'Verified' : null),
    validityDays: order.validityDays,
    deliveryProvider: order.deliveryProvider,
    deliveryAttempts: order.deliveryAttempts,
    lastDeliveryError: order.lastDeliveryError,
    createdAt: order.createdAt.toISOString(),
    updatedAt: order.updatedAt.toISOString()
  };
}

async function getSettings() {
  const settings = await prisma.setting.upsert({
    where: { id: 1 },
    update: {},
    create: { id: 1, name: DEFAULT_SITE_NAME, phone: '024 223 8345', announcement: 'Affordable Ghana data bundles', content: {} }
  });
  // The very first migration seeded the site name "Emma's Data Hub"; replace that leftover once.
  if (/^emma/i.test(settings.name)) return prisma.setting.update({ where: { id: 1 }, data: { name: DEFAULT_SITE_NAME } });
  return settings;
}

async function bootstrapAdmin() {
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD_HASH) return;
  const ownerEmail = process.env.ADMIN_EMAIL.trim().toLowerCase();
  // There is exactly one Super Admin: the owner. Anyone else left at that level (older releases) becomes Admin first,
  // because the database refuses a second Super Admin.
  await prisma.user.updateMany({ where: { role: 'admin', adminLevel: 'super_admin', NOT: { email: ownerEmail } }, data: { adminLevel: 'admin' } });
  await prisma.user.upsert({
    where: { email: ownerEmail },
    // The server owner is always an active Super Admin. This is also the recovery path if every other Super Admin is locked out.
    update: { passwordHash: process.env.ADMIN_PASSWORD_HASH, role: 'admin', name: 'Administrator', adminLevel: 'super_admin', isActive: true, deactivatedAt: null, mustChangePassword: false },
    create: {
      name: 'Administrator',
      phone: `9${crypto.randomInt(100000000, 1000000000)}`.slice(0, 10),
      email: process.env.ADMIN_EMAIL.trim().toLowerCase(),
      passwordHash: process.env.ADMIN_PASSWORD_HASH,
      role: 'admin',
      adminLevel: 'super_admin'
    }
  });
}

// Nothing under /api may be stored by a browser, proxy or CDN (account and admin data must not resurface from a cache).
// The live stream sets its own streaming headers after this.
app.use('/api', (_req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });

app.get('/api/health', async (_req, res) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    res.json({ ok: true, database: 'connected' });
  } catch {
    res.status(503).json({ ok: false, database: 'unavailable' });
  }
});

app.post('/api/auth/signup', signupLimiter, async (req, res, next) => {
  try {
    const parsed = signupSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid signup details.', details: parsed.error.flatten().fieldErrors });
    const { name, phone, email, password } = parsed.data;
    const passwordHash = await argon2.hash(password, PASSWORD_HASH_OPTIONS);
    const user = await prisma.user.create({ data: { name, phone, email, passwordHash, role: 'customer' } });
    // A referral code (from a link or typed in) is recorded after the account exists, and can never stop the signup.
    let referral = null;
    if (parsed.data.ref) { referral = await registerReferral({ userId: user.id, code: parsed.data.ref, via: parsed.data.refVia === 'link' ? 'link' : 'code' }); }
    issueSession(res, user);
    res.status(201).json({ user: publicUser(user), referral: referral ? { applied: referral.ok, reward: referral.reward, campaign: referral.campaign, message: referral.ok ? undefined : referral.error } : undefined });
  } catch (error) {
    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
      return res.status(409).json({ error: 'An account with that email or phone already exists.' });
    }
    next(error);
  }
});

// ---- Password reset: support creates a one-time link after verifying the customer; the customer sets a new password ----
app.post('/api/auth/reset-password', resetLimiter, async (req, res, next) => {
  try {
    const invalid = () => res.status(400).json({ error: 'This reset link is invalid or has expired. Please ask support for a new one.' });
    const passwordRule = signupSchema.shape?.password ?? z.string().min(6).max(200);
    const body = z.object({ token: z.string().min(20).max(2000), password: passwordRule }).safeParse(req.body);
    if (!body.success) return body.error.issues.some(i => i.path[0] === 'password') ? res.status(400).json({ error: 'Your new password must be at least 6 characters.' }) : invalid();
    const claims = readResetToken(body.data.token, { secret: JWT_SECRET, issuer: JWT_ISSUER, audience: RESET_AUDIENCE });
    if (!claims) return invalid();
    const user = await prisma.user.findUnique({ where: { id: claims.userId } });
    if (!resetStillValid(claims, user)) return invalid();
    const passwordHash = await argon2.hash(body.data.password, PASSWORD_HASH_OPTIONS);
    // Only succeeds while the old password is still in place, so a link can be used exactly once even if opened twice at the same moment.
    const changed = await prisma.user.updateMany({ where: { id: user.id, passwordHash: user.passwordHash }, data: { passwordHash } });
    if (changed.count !== 1) return invalid();
    passwordChangedAt.set(user.id, Date.now());
    await logAudit(user.id, 'PASSWORD_RESET_COMPLETED', 'User', user.id, {}, req);
    await notifyUser(user.id, 'System', 'Password changed', 'Your password was changed. If this was not you, contact support immediately.');
    res.json({ ok: true });
  } catch (error) { next(error); }
});

app.post('/api/auth/login', loginLimiter, async (req, res, next) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid login details.' });
    const identifier = parsed.data.identifier.toLowerCase();
    const user = await prisma.user.findFirst({ where: { OR: [{ email: identifier }, { phone: parsed.data.identifier }] } });
    // Always run one Argon2 verification (against a dummy hash when the account is unknown) so response time does not reveal which accounts exist.
    const passwordOk = await argon2.verify(user?.passwordHash ?? await getDummyHash(), parsed.data.password).catch(() => false);
    if (!user || !passwordOk) return res.status(401).json({ error: 'Incorrect login details.' });
    // The customer site and /admin are separate doors. Each refuses the other's accounts with the same generic message,
    // so neither page confirms that an account of the other kind exists.
    const portal = parsed.data.portal || 'customer';
    if ((portal === 'admin') !== (user.role === 'admin')) {
      await logAudit(user.id, 'LOGIN_WRONG_PORTAL', 'User', user.id, { portal }, req);
      return res.status(401).json({ error: 'Incorrect login details.' });
    }
    if (user.role === 'admin' && user.isActive === false) {
      await logAudit(user.id, 'ADMIN_LOGIN_BLOCKED_DEACTIVATED', 'User', user.id, null, req);
      return res.status(401).json({ error: 'Incorrect login details.' });
    }
    if (user.role === 'admin' && adminMfaApplies()) {
      // Password is only the first factor. No session is created until the second factor succeeds.
      if (user.mfaLockedUntil && user.mfaLockedUntil > new Date()) return res.status(423).json({ error: lockMessage(user), code: 'MFA_LOCKED' });
      await logAudit(user.id, 'ADMIN_PASSWORD_OK', 'User', user.id, null, req);
      if (user.mfaEnabledAt && user.mfaSecretEnc) {
        issueMfaChallenge(res, user, 'verify');
        return res.json({ mfaRequired: true });
      }
      issueMfaChallenge(res, user, 'setup');
      return res.json({ mfaSetupRequired: true, setupKeyRequired: Boolean(ADMIN_MFA_SETUP_KEY) });
    }
    if (user.role === 'admin') { await flagUnusualAdminLogin(user, req); await logAudit(user.id, 'ADMIN_LOGIN', 'User', user.id, { mfa: false }, req); }
    issueSession(res, user);
    res.json({ user: publicUser(user) });
  } catch (error) { next(error); }
});

async function deliverMagicLoginLink(user, channel, token) {
  const link = `${ORIGIN}/?magicToken=${encodeURIComponent(token)}`;
  if (channel === 'email') {
    if (!EMAIL_WEBHOOK_URL) throw new Error('Email magic-link webhook is not configured.');
    const response = await safePostJson({
      url: EMAIL_WEBHOOK_URL,
      payload: { to: user.email, subject: 'Your Nebula Data Plus sign-in link', text: `Use this one-time link to sign in. It expires in 15 minutes:\n\n${link}\n\nIf you did not request this link, you can ignore this message.` }
    });
    if (response.status < 200 || response.status >= 300) throw new Error(`Email webhook HTTP ${response.status}`);
    return;
  }
  const phone = ghPhone(user.phone);
  const message = `Nebula Data Plus sign-in link (expires in 15 minutes): ${link}`;
  if (HUBTEL_SMS_URL && HUBTEL_CLIENT_ID && HUBTEL_CLIENT_SECRET) {
    const authHeader = Buffer.from(`${HUBTEL_CLIENT_ID}:${HUBTEL_CLIENT_SECRET}`).toString('base64');
    const url = new URL(HUBTEL_SMS_URL);
    url.searchParams.set('From', HUBTEL_SENDER_ID);
    url.searchParams.set('To', phone);
    url.searchParams.set('Content', message);
    const response = await httpFetch(url, { method: 'GET', headers: { Authorization: `Basic ${authHeader}` } });
    if (!response.ok) throw new Error(`Hubtel SMS HTTP ${response.status}`);
    return;
  }
  if (SMS_WEBHOOK_URL) {
    const response = await safePostJson({
      url: SMS_WEBHOOK_URL,
      payload: { phone: user.phone, type: 'Authentication', title: 'Your sign-in link', message }
    });
    if (response.status < 200 || response.status >= 300) throw new Error(`SMS webhook HTTP ${response.status}`);
    return;
  }
  throw new Error('SMS magic-link delivery is not configured.');
}

app.post('/api/auth/magic/request', magicLinkLimiter, async (req, res, next) => {
  try {
    const body = z.object({ identifier: z.string().trim().min(3).max(254), channel: z.enum(['sms', 'email']) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter your email or phone and choose a delivery method.' });
    const identifier = body.data.identifier.toLowerCase();
    const user = await prisma.user.findFirst({ where: { OR: [{ email: identifier }, { phone: body.data.identifier }] } });
    const emailReady = body.data.channel !== 'email' || Boolean(EMAIL_WEBHOOK_URL);
    const smsReady = body.data.channel !== 'sms' || Boolean((HUBTEL_SMS_URL && HUBTEL_CLIENT_ID && HUBTEL_CLIENT_SECRET) || SMS_WEBHOOK_URL);
    if (user?.role === 'customer' && emailReady && smsReady) {
      const recent = await prisma.magicLoginToken.count({ where: { userId: user.id, createdAt: { gte: new Date(Date.now() - 15 * 60 * 1000) } } });
      if (recent < 3) {
        const token = crypto.randomBytes(32).toString('base64url');
        const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
        await prisma.magicLoginToken.create({ data: { tokenHash, userId: user.id, expiresAt: new Date(Date.now() + 15 * 60 * 1000) } });
        setImmediate(() => deliverMagicLoginLink(user, body.data.channel, token).catch(async error => {
          await prisma.magicLoginToken.updateMany({ where: { tokenHash, usedAt: null }, data: { usedAt: new Date() } }).catch(() => {});
          console.error('[magic-login-delivery]', String(error?.message || error).slice(0, 180));
        }));
      }
    }
    res.status(202).json({ message: 'If an account matches those details and delivery is available, a sign-in link will arrive shortly.' });
  } catch (error) { next(error); }
});

app.post('/api/auth/magic/consume', magicLinkLimiter, async (req, res, next) => {
  try {
    const body = z.object({ token: z.string().min(32).max(200) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'This sign-in link is invalid or has expired.' });
    const tokenHash = crypto.createHash('sha256').update(body.data.token).digest('hex');
    const now = new Date();
    const token = await prisma.magicLoginToken.findUnique({ where: { tokenHash }, include: { user: true } });
    if (!token || token.usedAt || token.expiresAt <= now || token.user.role !== 'customer') return res.status(400).json({ error: 'This sign-in link is invalid or has expired.' });
    const claimed = await prisma.magicLoginToken.updateMany({ where: { id: token.id, usedAt: null, expiresAt: { gt: now } }, data: { usedAt: now } });
    if (claimed.count !== 1) return res.status(400).json({ error: 'This sign-in link is invalid or has expired.' });
    issueSession(res, token.user);
    res.json({ user: publicUser(token.user) });
  } catch (error) { next(error); }
});

// Step 2 of admin sign-in: authenticator code or one-time recovery code.
app.post('/api/auth/mfa/verify', mfaLimiter, async (req, res, next) => {
  try {
    const challenge = readMfaChallenge(req, 'verify');
    if (!challenge) return res.status(401).json({ error: 'Your sign-in session expired. Please enter your password again.', code: 'MFA_CHALLENGE_EXPIRED' });
    const parsed = mfaCodeSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter the 6-digit code from your authenticator app, or a recovery code.' });
    const user = await prisma.user.findUnique({ where: { id: challenge.sub } });
    if (!user || user.role !== 'admin' || user.isActive === false || !user.mfaEnabledAt || !user.mfaSecretEnc) return res.status(401).json({ error: 'Your sign-in session expired. Please enter your password again.', code: 'MFA_CHALLENGE_EXPIRED' });
    if (user.mfaLockedUntil && user.mfaLockedUntil > new Date()) return res.status(423).json({ error: lockMessage(user), code: 'MFA_LOCKED' });

    const code = parsed.data.code;
    const viaRecovery = looksLikeRecoveryCode(code);
    let ok = false;
    if (viaRecovery) {
      // Single use, enforced by the database in one atomic statement.
      const used = await prisma.mfaRecoveryCode.updateMany({ where: { userId: user.id, codeHash: hashRecoveryCode(code, MFA_RECOVERY_PEPPER), usedAt: null }, data: { usedAt: new Date() } });
      ok = used.count === 1;
    } else {
      ok = await consumeTotp(user, code);
    }
    if (!ok) {
      const locked = await registerMfaFailure(user, req, viaRecovery ? 'recovery' : 'totp');
      if (locked) return res.status(423).json({ error: `Too many incorrect codes. This account is locked for ${MFA_LOCK_MINUTES} minutes.`, code: 'MFA_LOCKED' });
      return res.status(401).json({ error: 'That code is not valid. Check your authenticator app and try again.', code: 'MFA_INVALID' });
    }

    await prisma.user.update({ where: { id: user.id }, data: { mfaFailedAttempts: 0, mfaLockedUntil: null } });
    clearMfaChallenge(res);
    issueSession(res, user, { mfa: true });
    await flagUnusualAdminLogin(user, req);
    await logAudit(user.id, 'ADMIN_LOGIN', 'User', user.id, { mfa: viaRecovery ? 'recovery_code' : 'totp' }, req);
    const remaining = viaRecovery ? await prisma.mfaRecoveryCode.count({ where: { userId: user.id, usedAt: null } }) : null;
    res.json({ user: publicUser(user), usedRecoveryCode: viaRecovery, recoveryCodesRemaining: remaining });
  } catch (error) { next(error); }
});

// First-time enrolment. Reached only through the password step; the new secret is held (encrypted) in the challenge cookie
// and written to the database only after the admin proves their app generates valid codes.
app.post('/api/auth/mfa/setup/start', mfaLimiter, async (req, res, next) => {
  try {
    const challenge = readMfaChallenge(req, 'setup');
    if (!challenge) return res.status(401).json({ error: 'Your sign-in session expired. Please enter your password again.', code: 'MFA_CHALLENGE_EXPIRED' });
    const user = await prisma.user.findUnique({ where: { id: challenge.sub } });
    if (!user || user.role !== 'admin' || user.isActive === false) return res.status(401).json({ error: 'Your sign-in session expired. Please enter your password again.', code: 'MFA_CHALLENGE_EXPIRED' });
    if (user.mfaEnabledAt) { clearMfaChallenge(res); return res.status(409).json({ error: 'Two-factor authentication is already set up. Please sign in again.' }); }
    let setupKeyOk = challenge.sk === true;
    if (ADMIN_MFA_SETUP_KEY && !setupKeyOk) {
      const supplied = String(req.body?.setupKey ?? '');
      const a = crypto.createHash('sha256').update(supplied).digest();
      const b = crypto.createHash('sha256').update(ADMIN_MFA_SETUP_KEY).digest();
      if (!crypto.timingSafeEqual(a, b)) {
        await logAudit(user.id, 'ADMIN_MFA_SETUPKEY_FAILED', 'User', user.id, null, req);
        return res.status(403).json({ error: 'The setup key is not correct.', code: 'MFA_SETUPKEY_INVALID' });
      }
      setupKeyOk = true;
    }
    const secret = generateSecret();
    issueMfaChallenge(res, user, 'setup', { ps: encryptText(secret, MFA_SECRET_KEY), ...(setupKeyOk ? { sk: true } : {}) });
    const uri = otpauthUri({ issuer: MFA_ISSUER, account: user.email, secret });
    const svg = await QRCode.toString(uri, { type: 'svg', margin: 1, errorCorrectionLevel: 'M' });
    res.json({ secret: formatSecretForDisplay(secret), otpauthUri: uri, qrDataUrl: `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}` });
  } catch (error) { next(error); }
});

app.post('/api/auth/mfa/setup/confirm', mfaLimiter, async (req, res, next) => {
  try {
    const challenge = readMfaChallenge(req, 'setup');
    if (!challenge || !challenge.ps) return res.status(401).json({ error: 'Your setup session expired. Please enter your password again.', code: 'MFA_CHALLENGE_EXPIRED' });
    if (ADMIN_MFA_SETUP_KEY && challenge.sk !== true) return res.status(403).json({ error: 'The setup key is required.', code: 'MFA_SETUPKEY_INVALID' });
    const parsed = mfaCodeSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter the 6-digit code shown in your authenticator app.' });
    const user = await prisma.user.findUnique({ where: { id: challenge.sub } });
    if (!user || user.role !== 'admin' || user.isActive === false) return res.status(401).json({ error: 'Your setup session expired. Please enter your password again.', code: 'MFA_CHALLENGE_EXPIRED' });
    if (user.mfaEnabledAt) { clearMfaChallenge(res); return res.status(409).json({ error: 'Two-factor authentication is already set up. Please sign in again.' }); }
    if (user.mfaLockedUntil && user.mfaLockedUntil > new Date()) return res.status(423).json({ error: lockMessage(user), code: 'MFA_LOCKED' });

    const secret = decryptText(challenge.ps, MFA_SECRET_KEY);
    const step = verifyTotp(secret, parsed.data.code);
    if (step === null) {
      const locked = await registerMfaFailure(user, req, 'setup');
      if (locked) return res.status(423).json({ error: `Too many incorrect codes. This account is locked for ${MFA_LOCK_MINUTES} minutes.`, code: 'MFA_LOCKED' });
      return res.status(401).json({ error: 'That code is not valid. Make sure the account in your app is the one you just added, then try the next code.', code: 'MFA_INVALID' });
    }

    const recoveryCodes = generateRecoveryCodes();
    const enrolled = await prisma.$transaction(async tx => {
      const updated = await tx.user.updateMany({
        where: { id: user.id, mfaEnabledAt: null },
        data: { mfaSecretEnc: encryptText(secret, MFA_SECRET_KEY), mfaEnabledAt: new Date(), mfaLastStep: step, mfaFailedAttempts: 0, mfaLockedUntil: null }
      });
      if (updated.count !== 1) return false;
      await tx.mfaRecoveryCode.deleteMany({ where: { userId: user.id } });
      await tx.mfaRecoveryCode.createMany({ data: recoveryCodes.map(code => ({ userId: user.id, codeHash: hashRecoveryCode(code, MFA_RECOVERY_PEPPER) })) });
      return true;
    });
    if (!enrolled) { clearMfaChallenge(res); return res.status(409).json({ error: 'Two-factor authentication is already set up. Please sign in again.' }); }

    clearMfaChallenge(res);
    issueSession(res, user, { mfa: true });
    await logAudit(user.id, 'ADMIN_MFA_ENROLLED', 'User', user.id, null, req);
    await flagUnusualAdminLogin(user, req);
    await logAudit(user.id, 'ADMIN_LOGIN', 'User', user.id, { mfa: 'enrolment' }, req);
    res.json({ user: publicUser(user), recoveryCodes });
  } catch (error) { next(error); }
});

app.post('/api/auth/logout', async (req, res) => {
  let revoked = true;
  try { const t = req.cookies?.[COOKIE]; if (t) await revokeSession(jwt.decode(t)); } catch (error) { revoked = false; console.error('[session] logout revocation failed:', error.message); }
  res.clearCookie(COOKIE, { httpOnly: true, secure: isProd, sameSite: 'lax', path: '/' });
  clearMfaChallenge(res);
  if (!revoked) return res.status(503).json({ error: 'Your browser session was cleared, but the server could not confirm persistent revocation. Please contact support if you suspect the session was copied.' });
  res.status(204).end();
});

app.get('/api/auth/me', auth, (req, res) => res.json({ user: publicUser(req.user) }));

app.post('/api/mtn/verify', mtnVerificationLimiter, async (req, res, next) => {
  try {
    const parsed = z.object({ phone: phoneSchema }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter a valid 10-digit Ghana number.' });
    const result = await verifyNotifyBeneficiary(parsed.data.phone);
    if (result.unavailable) return res.status(503).json({ error: result.message, verified: false, retryable: true });
    return res.json({ verified: result.eligible, eligible: result.eligible, message: result.message });
  } catch (error) { next(error); }
});

app.post('/api/coupons/validate', purchaseLimiter, async (req, res, next) => {
  try {
    const body = z.object({ code: z.string().trim().min(3).max(32), network: z.enum(['MTN', 'AirtelTigo', 'Telecel']), gb: z.number().positive() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter a coupon code and select a bundle.' });
    const bundle = await prisma.bundle.findFirst({ where: { network: body.data.network, gb: body.data.gb, active: true } });
    if (!bundle || bundle.outOfStock) return res.status(409).json({ error: 'This bundle is no longer available.' });
    let userId = null;
    let isAgent = false;
    const session = await getActiveSessionPayload(req);
    if (session?.sub) {
      const user = await prisma.user.findUnique({ where: { id: session.sub }, select: { id: true, role: true, isAgent: true } });
      if (user?.role === 'customer') { userId = user.id; isAgent = user.isAgent; }
    }
    const assessment = await assessCoupon(body.data.code, { userId, isAgent, subtotal: effectivePrice(bundle, isAgent) });
    if (assessment.error) return res.status(400).json({ error: assessment.error });
    res.json({ code: assessment.code, discount: assessment.discount, total: assessment.total });
  } catch (error) { next(error); }
});

app.get('/api/reseller/profile', auth, requireCustomer, requireAgent, async (req, res, next) => {
  try {
    const [profile, keys] = await Promise.all([
      prisma.resellerProfile.findUnique({ where: { userId: req.user.id } }),
      prisma.resellerApiKey.findMany({ where: { userId: req.user.id }, select: { mode: true, keyPrefix: true, createdAt: true, lastUsedAt: true, revokedAt: true } })
    ]);
    res.json({ profile: profile ? { liveRequestedAt: profile.liveRequestedAt, liveApproved: Boolean(profile.liveApprovedAt), webhookUrl: profile.webhookUrl } : { liveRequestedAt: null, liveApproved: false, webhookUrl: null }, keys });
  } catch (error) { next(error); }
});

app.post('/api/reseller/keys', accountLimiter, auth, requireCustomer, requireAgent, async (req, res, next) => {
  try {
    const body = z.object({ mode: z.enum(['sandbox', 'live']) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose sandbox or live key mode.' });
    const profile = await prisma.resellerProfile.findUnique({ where: { userId: req.user.id } });
    if (body.data.mode === 'live' && !profile?.liveApprovedAt) return res.status(403).json({ error: 'Request and receive live API approval before creating a live key.' });
    const prefix = body.data.mode === 'live' ? 'nd_live_' : 'nd_test_';
    const secret = `${prefix}${crypto.randomBytes(32).toString('base64url')}`;
    const keyHash = crypto.createHash('sha256').update(secret).digest('hex');
    await prisma.resellerApiKey.upsert({
      where: { userId_mode: { userId: req.user.id, mode: body.data.mode } },
      create: { userId: req.user.id, mode: body.data.mode, keyHash, keyPrefix: secret.slice(0, 18) },
      update: { keyHash, keyPrefix: secret.slice(0, 18), createdAt: new Date(), lastUsedAt: null, revokedAt: null }
    });
    await logAudit(req.user.id, 'RESELLER_API_KEY_ROTATED', 'ResellerApiKey', body.data.mode, {}, req);
    res.status(201).json({ key: secret, mode: body.data.mode, warning: 'Copy this key now. It cannot be viewed again.' });
  } catch (error) { next(error); }
});

app.post('/api/reseller/live-request', accountLimiter, auth, requireCustomer, requireAgent, async (req, res, next) => {
  try {
    const profile = await prisma.resellerProfile.upsert({
      where: { userId: req.user.id },
      create: { userId: req.user.id, liveRequestedAt: new Date() },
      update: { liveRequestedAt: new Date() }
    });
    await notifySuperAdmins('System', 'Reseller live API approval requested', `${req.user.name} (${req.user.email}) requested live API access.`);
    await logAudit(req.user.id, 'RESELLER_LIVE_ACCESS_REQUESTED', 'ResellerProfile', req.user.id, {}, req);
    res.status(202).json({ requested: true, liveRequestedAt: profile.liveRequestedAt });
  } catch (error) { next(error); }
});

app.put('/api/reseller/webhook', accountLimiter, auth, requireCustomer, requireAgent, async (req, res, next) => {
  try {
    const body = z.object({ url: z.string().trim().url().max(500) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter a valid HTTPS webhook URL.' });
    const target = new URL(body.data.url);
    if (target.hash || target.username || target.password) return res.status(400).json({ error: 'The webhook URL must not include credentials or a fragment.' });
    parseSupplierUrl(target.origin, `${target.pathname || '/'}${target.search}`);
    const secret = crypto.randomBytes(32).toString('base64url');
    const profile = await prisma.resellerProfile.upsert({
      where: { userId: req.user.id },
      create: { userId: req.user.id, webhookUrl: target.toString(), webhookSecretEnc: encryptText(secret, MFA_SECRET_KEY) },
      update: { webhookUrl: target.toString(), webhookSecretEnc: encryptText(secret, MFA_SECRET_KEY) }
    });
    await logAudit(req.user.id, 'RESELLER_WEBHOOK_UPDATED', 'ResellerProfile', req.user.id, { host: target.hostname }, req);
    res.json({ webhookUrl: profile.webhookUrl, signingSecret: secret, warning: 'Copy this signing secret now. It will not be shown again.' });
  } catch (error) {
    if (error instanceof SafeFetchError) return res.status(400).json({ error: error.message });
    next(error);
  }
});

app.get('/api/reseller/v1/catalog', resellerLimiter, authenticateResellerApi, async (req, res, next) => {
  try {
    const bundles = await prisma.bundle.findMany({ where: { active: true, outOfStock: false }, orderBy: [{ network: 'asc' }, { sortOrder: 'asc' }] });
    res.json({ mode: req.apiReseller.mode, bundles: bundles.map(bundle => ({ network: bundle.network, gb: Number(bundle.gb), price: effectivePrice(bundle, req.apiReseller.user.isAgent), validityDays: bundle.validityDays })) });
  } catch (error) { next(error); }
});

app.post('/api/reseller/v1/quote', resellerLimiter, authenticateResellerApi, async (req, res, next) => {
  try {
    const body = z.object({ network: z.enum(['MTN', 'AirtelTigo', 'Telecel']), gb: z.number().positive(), quantity: z.number().int().min(1).max(100).default(1) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid quote details.' });
    const bundle = await prisma.bundle.findFirst({ where: { network: body.data.network, gb: body.data.gb, active: true, outOfStock: false } });
    if (!bundle) return res.status(409).json({ error: 'This bundle is not available.' });
    const unitPrice = effectivePrice(bundle, req.apiReseller.user.isAgent);
    res.json({ mode: req.apiReseller.mode, network: bundle.network, gb: Number(bundle.gb), quantity: body.data.quantity, unitPrice, total: Math.round(unitPrice * body.data.quantity * 100) / 100, separateOrders: true });
  } catch (error) { next(error); }
});

app.get('/api/admin/resellers', auth, requireAdmin, async (_req, res, next) => {
  try {
    const profiles = await prisma.resellerProfile.findMany({ select: { userId: true, liveRequestedAt: true, liveApprovedAt: true, createdAt: true, user: { select: { id: true, name: true, email: true, phone: true, isAgent: true } } }, orderBy: { liveRequestedAt: 'desc' }, take: 500 });
    res.json({ resellers: profiles.map(({ user, ...profile }) => ({ ...profile, user })) });
  } catch (error) { next(error); }
});

app.patch('/api/admin/resellers/:userId', auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const body = z.object({ approved: z.boolean() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose whether to approve live API access.' });
    const profile = await prisma.resellerProfile.findUnique({ where: { userId: req.params.userId } });
    if (!profile) return res.status(404).json({ error: 'Reseller profile not found.' });
    const updated = await prisma.resellerProfile.update({ where: { userId: profile.userId }, data: { liveApprovedAt: body.data.approved ? new Date() : null } });
    if (!body.data.approved) await prisma.resellerApiKey.updateMany({ where: { userId: profile.userId, mode: 'live', revokedAt: null }, data: { revokedAt: new Date() } });
    await logAudit(req.user.id, body.data.approved ? 'RESELLER_LIVE_ACCESS_APPROVED' : 'RESELLER_LIVE_ACCESS_REVOKED', 'ResellerProfile', profile.userId, {}, req);
    res.json({ approved: Boolean(updated.liveApprovedAt) });
  } catch (error) { next(error); }
});

app.post('/api/bulk/quote', purchaseLimiter, auth, requireCustomer, async (req, res, next) => {
  try {
    const body = z.object({
      network: z.enum(['MTN', 'AirtelTigo', 'Telecel']),
      gb: z.number().positive(),
      recipients: z.array(phoneSchema).min(1).max(100)
    }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose a bundle and enter between 1 and 100 valid recipient numbers.' });
    if (!req.user.isAgent) return res.status(403).json({ error: 'Bulk quotes are available to approved agents.' });
    if (new Set(body.data.recipients).size !== body.data.recipients.length) return res.status(400).json({ error: 'Remove duplicate recipient numbers before requesting a quote.' });
    const bundle = await prisma.bundle.findFirst({ where: { network: body.data.network, gb: body.data.gb, active: true } });
    if (!bundle || bundle.outOfStock) return res.status(409).json({ error: 'This bundle is no longer available.' });
    const unitPrice = effectivePrice(bundle, true);
    res.json({
      network: bundle.network,
      gb: Number(bundle.gb),
      recipientCount: body.data.recipients.length,
      unitPrice,
      total: Math.round(unitPrice * body.data.recipients.length * 100) / 100,
      paymentNote: 'This is a quote only. Each recipient is a separate order and must be paid for individually.'
    });
  } catch (error) { next(error); }
});

app.post('/api/orders', purchaseLimiter, async (req, res, next) => {
  try {
    const parsed = purchaseSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid purchase details.' });
    // Note: the client can no longer choose a paymentReference. The server assigns it when Paystack is initialised.
    const { network, gb, phone, method, couponCode } = parsed.data;
    await loadRuntimeSecrets();
    // Idempotency: the same key (sent by the browser for one purchase attempt) always returns the same order, never a second one.
    const sessionPayload = await getActiveSessionPayload(req);
    const requestScope = sessionPayload?.sub || `ip-${req.ip}`;
    const suppliedIdemKey = scopedIdempotencyKey(requestScope, req.get('Idempotency-Key'));
    const fallbackFingerprint = crypto.createHash('sha256').update(`${requestScope}|${network}|${gb}|${phone}|${method}|${normalizeCouponCode(couponCode) || ''}|${Math.floor(Date.now() / 300000)}`).digest('hex').slice(0, 40);
    const idemKey = suppliedIdemKey || `auto:${fallbackFingerprint}`;
    const replay = order => res.status(200).json({ order: publicOrder(order), replayed: true });
    if (idemKey) {
      const existing = await prisma.order.findUnique({ where: { clientIdempotencyKey: idemKey } });
      if (existing) {
        if (existing.network !== network || Number(existing.gb) !== Number(gb) || existing.phone !== phone || existing.method !== method || existing.couponCodeSnapshot !== (normalizeCouponCode(couponCode) || null)) return res.status(422).json({ error: 'This request key was already used for a different purchase. Please start the purchase again.' });
        return replay(existing);
      }
    }
    const selectedRoute = ACTIVE_DATA_SUPPLIER === 'backup' ? 'backup' : 'primary';
    const selectedSupplierReady = selectedRoute === 'backup' ? BACKUP_READY : Boolean(NOTIFY_API_KEY);
    if (!selectedSupplierReady) return res.status(503).json({ error: `${SUPPLIER_LABEL[selectedRoute]} is not configured. No payment has been taken.` });
    let mtnVerificationPending = false;
    let mtnVerificationNote = '';
    if (network === 'MTN') {
      const beneficiary = await verifyNotifyBeneficiary(phone);
      mtnVerificationPending = Boolean(beneficiary.unavailable || !beneficiary.eligible);
      if (mtnVerificationPending) {
        mtnVerificationNote = `${MTN_VERIFICATION_PENDING_PREFIX}${beneficiary.message || 'This number is awaiting Notify approval.'}`;
      }
    }
    const settingsNow = await getSettings();
    const netStatus = settingsNow?.content?.networkStatus?.[network];
    if (netStatus?.state === 'paused') return res.status(503).json({ error: `${network} orders are paused right now.${netStatus.note ? ' ' + netStatus.note : ''} No payment has been taken. Please try again later.` });
    const bundle = await prisma.bundle.findFirst({ where: { network, gb, active: true } });
    if (!bundle) return res.status(409).json({ error: 'This bundle is no longer available. Please choose another bundle.' });
    if (bundle.outOfStock) return res.status(409).json({ error: 'This bundle is currently out of stock. Please choose another bundle.' });
    const selectedPackageId = selectedRoute === 'backup' ? bundle.backupPackageId : bundle.notifyPackageId;
    if (!selectedPackageId) {
      await notifyAdmins('System', `Bundle not linked to ${SUPPLIER_LABEL[selectedRoute]}`, `A customer tried to buy ${network} ${Number(gb)}GB, but the selected supplier has no package ID mapped for it. Add the mapping under Products.`);
      return res.status(409).json({ error: `This bundle is not yet available through ${SUPPLIER_LABEL[selectedRoute]}. Please choose another bundle or try again later.` });
    }
    const payload = await getActiveSessionPayload(req);
    let userId = null;
    let isAgent = false;
    if (payload?.sub) {
      const user = await prisma.user.findUnique({ where: { id: payload.sub }, select: { id: true, role: true, isAgent: true } });
      if (user?.role === 'customer') { userId = user.id; isAgent = user.isAgent; }
    }
    // The server decides the price. Agents pay the agent price; everyone else pays retail.
    const price = effectivePrice(bundle, isAgent);
    let appliedCoupon = null;
    if (couponCode) {
      const assessment = await assessCoupon(couponCode, { userId, isAgent, subtotal: price });
      if (assessment.error) return res.status(400).json({ error: assessment.error });
      appliedCoupon = assessment;
    }

    if (method === 'Wallet' && !userId) return res.status(401).json({ error: 'Login is required to pay with your wallet.' });

    let order;
    for (let attempt = 0; attempt < 5; attempt++) {
      const id = `NEBULA-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
      try {
        order = await prisma.$transaction(async tx => {
          await tx.$queryRaw`SELECT 1 AS locked FROM (SELECT pg_advisory_xact_lock(${SUPPLIER_CONFIG_LOCK_A}, ${SUPPLIER_CONFIG_LOCK_B})) AS supplier_config_lock`;
          await loadRuntimeSecrets(tx);
          const activeRouteRow = await tx.runtimeSecret.findUnique({ where: { name: 'active_data_supplier' } });
          const orderRoute = activeRouteRow?.value === 'backup' ? 'backup' : 'primary';
          const routeReady = orderRoute === 'backup' ? BACKUP_READY : Boolean(NOTIFY_API_KEY);
          if (!routeReady) { const e = new Error(`${SUPPLIER_LABEL[orderRoute]} is not configured. No payment has been taken.`); e.statusCode = 503; throw e; }
          const lockedBundle = await tx.bundle.findFirst({ where: { network, gb, active: true } });
          if (!lockedBundle || lockedBundle.outOfStock) { const e = new Error('This bundle is no longer available. Please choose another bundle.'); e.statusCode = 409; throw e; }
          const lockedPackageId = orderRoute === 'backup' ? lockedBundle.backupPackageId : lockedBundle.notifyPackageId;
          if (!lockedPackageId) { const e = new Error(`This bundle is not yet available through ${SUPPLIER_LABEL[orderRoute]}. Please try again later.`); e.statusCode = 409; throw e; }
          let lockedCoupon = null;
          let orderPrice = effectivePrice(lockedBundle, isAgent);
          if (couponCode) {
            const initialCoupon = await tx.promoCode.findUnique({ where: { code: normalizeCouponCode(couponCode) } });
            if (!initialCoupon) { const e = new Error('This coupon is not available.'); e.statusCode = 409; throw e; }
            await tx.$queryRaw`SELECT "id" FROM "promo_codes" WHERE "id" = ${initialCoupon.id}::uuid FOR UPDATE`;
            const assessment = await assessCoupon(couponCode, { userId, isAgent, subtotal: orderPrice, tx });
            if (assessment.error) { const e = new Error(assessment.error); e.statusCode = 409; throw e; }
            lockedCoupon = assessment;
            orderPrice = assessment.total;
          }
          if (method === 'Wallet') {
            const debited = await tx.user.updateMany({ where: { id: userId, walletBalance: { gte: orderPrice } }, data: { walletBalance: { decrement: orderPrice } } });
            if (debited.count !== 1) { const e = new Error('Insufficient wallet balance.'); e.statusCode = 400; throw e; }
          }
          const created = await tx.order.create({
            data: {
              id,
              deliveryRequestKey: `DEL-${crypto.randomUUID()}`,
              clientIdempotencyKey: idemKey,
              userId,
              network,
              gb,
              phone,
              price: orderPrice,
              couponCodeSnapshot: lockedCoupon?.code ?? null,
              discountAmount: lockedCoupon?.discount ?? 0,
              costPriceSnapshot: orderRoute === 'backup' ? (lockedBundle.backupCostPrice ?? null) : (lockedBundle.costPrice ?? null),
              deliveryRoute: orderRoute,
              method: method === 'Wallet' ? 'Wallet' : 'Paystack',
              paymentReference: null,
              paymentStatus: method === 'Wallet' ? 'Paid' : 'Pending',
              paymentProvider: method === 'Wallet' ? 'Wallet' : 'Paystack',
              paidAt: method === 'Wallet' ? new Date() : null,
              validityDays: bundle.validityDays,
              status: 'Pending',
              deliveryStatus: 'NotStarted',
              lastDeliveryError: mtnVerificationPending ? mtnVerificationNote : null,
              deliveryLockedUntil: mtnVerificationPending ? new Date(Date.now() + NOTIFY_VERIFICATION_RECHECK_MS) : null
            }
          });
          if (method === 'Wallet') await tx.walletTransaction.create({ data: { userId, type: 'Debit', amount: created.price, reference: `ORDER-${created.id}`, note: `Wallet payment for ${created.id}` } });
          if (lockedCoupon) await tx.couponRedemption.create({ data: {
            couponId: lockedCoupon.coupon.id,
            orderId: created.id,
            userId,
            codeSnapshot: lockedCoupon.code,
            discountAmount: lockedCoupon.discount,
            status: method === 'Wallet' ? 'Redeemed' : 'Reserved',
            reservedUntil: method === 'Wallet' ? null : new Date(Date.now() + 30 * 60 * 1000)
          } });
          return created;
        });
        break;
      } catch (error) {
        if (error?.statusCode) return res.status(error.statusCode).json({ error: error.message });
        if (idemKey && isPrismaCode(error, 'P2002')) {
          // Two identical requests raced; the database let only one win. Answer with that one (the loser's wallet debit was rolled back).
          const winner = await prisma.order.findUnique({ where: { clientIdempotencyKey: idemKey } });
          if (winner) {
            if (winner.network !== network || Number(winner.gb) !== Number(gb) || winner.phone !== phone || winner.method !== method || winner.couponCodeSnapshot !== (normalizeCouponCode(couponCode) || null)) return res.status(422).json({ error: 'This request key was already used for a different purchase. Please start the purchase again.' });
            return replay(winner);
          }
        }
        if (!isPrismaCode(error, 'P2002')) throw error;
      }
    }
    if (!order) return res.status(503).json({ error: 'Could not create a unique order number. Please try again.' });

    if (order.method === 'Wallet') {
      // The wallet is already debited. If queueing hiccups, the worker's stuck-order sweep picks the order up.
      await safely('queue-delivery', () => queueDelivery(order.id));
      await safely('reseller-webhook-payment', () => queueResellerWebhook(order, 'payment.paid'));
      kickDelivery(order.id);
    liveDeliveryChanged();
    }
    res.status(201).json({ order: publicOrder(order) });
  } catch (error) { next(error); }
});

app.post('/api/reseller/v1/orders', resellerLimiter, authenticateResellerApi, async (req, res, next) => {
  let requestBody = null;
  try {
    const body = z.object({
      network: z.enum(['MTN', 'AirtelTigo', 'Telecel']),
      gb: z.number().positive(),
      phone: phoneSchema,
      method: z.enum(['Paystack', 'Wallet'])
    }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid order details.' });
    requestBody = body.data;
    const idemKey = scopedIdempotencyKey(req.apiReseller.user.id, req.get('Idempotency-Key'));
    if (!idemKey) return res.status(400).json({ error: 'Send a valid Idempotency-Key header for each order attempt.' });
    const existing = await prisma.order.findUnique({ where: { clientIdempotencyKey: idemKey } });
    if (existing) {
      if (existing.network !== body.data.network || Number(existing.gb) !== body.data.gb || existing.phone !== body.data.phone || existing.method !== body.data.method) return res.status(422).json({ error: 'This idempotency key was already used for a different order.' });
      return res.json({ mode: 'live', order: publicOrder(existing), replayed: true });
    }
    const bundle = await prisma.bundle.findFirst({ where: { network: body.data.network, gb: body.data.gb, active: true } });
    if (!bundle || bundle.outOfStock) return res.status(409).json({ error: 'This bundle is no longer available.' });
    const user = req.apiReseller.user;
    const price = effectivePrice(bundle, user.isAgent);
    if (req.apiReseller.mode === 'sandbox') {
      return res.status(202).json({
        mode: 'sandbox',
        order: { id: `TEST-${crypto.randomBytes(6).toString('hex').toUpperCase()}`, network: bundle.network, gb: Number(bundle.gb), price, paymentMethod: body.data.method, status: 'simulated' },
        message: 'Sandbox orders are simulated and no payment or delivery is created.'
      });
    }
    const route = ACTIVE_DATA_SUPPLIER === 'backup' ? 'backup' : 'primary';
    const packageId = route === 'backup' ? bundle.backupPackageId : bundle.notifyPackageId;
    const routeReady = route === 'backup' ? BACKUP_READY : Boolean(NOTIFY_API_KEY);
    if (!routeReady || !packageId) return res.status(503).json({ error: 'The selected data supplier is not ready for this bundle. No payment has been taken.' });
    let mtnVerificationNote = null;
    if (body.data.network === 'MTN') {
      const beneficiary = await verifyNotifyBeneficiary(body.data.phone);
      if (beneficiary.unavailable || !beneficiary.eligible) mtnVerificationNote = `${MTN_VERIFICATION_PENDING_PREFIX}${beneficiary.message || 'This number is awaiting Notify approval.'}`;
    }
    if (body.data.method === 'Wallet' && Number(user.walletBalance) < price) return res.status(400).json({ error: 'Insufficient wallet balance.' });
    let order;
    const id = `NEBULA-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
    order = await prisma.$transaction(async tx => {
      await tx.$queryRaw`SELECT 1 AS locked FROM (SELECT pg_advisory_xact_lock(${SUPPLIER_CONFIG_LOCK_A}, ${SUPPLIER_CONFIG_LOCK_B})) AS supplier_config_lock`;
      await loadRuntimeSecrets(tx);
      const selectedRouteRow = await tx.runtimeSecret.findUnique({ where: { name: 'active_data_supplier' } });
      const lockedRoute = selectedRouteRow?.value === 'backup' ? 'backup' : 'primary';
      const lockedReady = lockedRoute === 'backup' ? BACKUP_READY : Boolean(NOTIFY_API_KEY);
      if (!lockedReady) throw Object.assign(new Error('The selected data supplier is not configured. No payment has been taken.'), { statusCode: 503 });
      const lockedBundle = await tx.bundle.findFirst({ where: { network: body.data.network, gb: body.data.gb, active: true } });
      const lockedPackage = lockedRoute === 'backup' ? lockedBundle?.backupPackageId : lockedBundle?.notifyPackageId;
      if (!lockedBundle || lockedBundle.outOfStock || !lockedPackage) throw Object.assign(new Error('This bundle is no longer available through the selected supplier.'), { statusCode: 409 });
      if (body.data.method === 'Wallet') {
        const debited = await tx.user.updateMany({ where: { id: user.id, walletBalance: { gte: effectivePrice(lockedBundle, user.isAgent) } }, data: { walletBalance: { decrement: effectivePrice(lockedBundle, user.isAgent) } } });
        if (debited.count !== 1) throw Object.assign(new Error('Insufficient wallet balance.'), { statusCode: 400 });
      }
      const created = await tx.order.create({ data: {
        id,
        deliveryRequestKey: `DEL-${crypto.randomUUID()}`,
        clientIdempotencyKey: idemKey,
        userId: user.id,
        network: lockedBundle.network,
        gb: lockedBundle.gb,
        phone: body.data.phone,
        price: effectivePrice(lockedBundle, user.isAgent),
        costPriceSnapshot: lockedRoute === 'backup' ? (lockedBundle.backupCostPrice ?? null) : (lockedBundle.costPrice ?? null),
        deliveryRoute: lockedRoute,
        method: body.data.method,
        paymentReference: null,
        paymentStatus: body.data.method === 'Wallet' ? 'Paid' : 'Pending',
        paymentProvider: body.data.method === 'Wallet' ? 'Wallet' : 'Paystack',
        paidAt: body.data.method === 'Wallet' ? new Date() : null,
        validityDays: lockedBundle.validityDays,
        status: 'Pending',
        deliveryStatus: 'NotStarted',
        lastDeliveryError: mtnVerificationNote,
        deliveryLockedUntil: mtnVerificationNote ? new Date(Date.now() + NOTIFY_VERIFICATION_RECHECK_MS) : null
      } });
      if (body.data.method === 'Wallet') await tx.walletTransaction.create({ data: { userId: user.id, type: 'Debit', amount: created.price, reference: `ORDER-${created.id}`, note: `Wallet payment for ${created.id}` } });
      return created;
    });
    if (order.method === 'Wallet') {
      await safely('queue-delivery', () => queueDelivery(order.id));
      kickDelivery(order.id);
      await safely('reseller-webhook-payment', () => queueResellerWebhook(order, 'payment.paid'));
    }
    res.status(201).json({ mode: 'live', order: publicOrder(order), paymentRequired: order.method === 'Paystack' });
  } catch (error) {
    if (error?.statusCode) return res.status(error.statusCode).json({ error: error.message });
    if (isPrismaCode(error, 'P2002')) {
      const key = scopedIdempotencyKey(req.apiReseller?.user?.id, req.get('Idempotency-Key'));
      const winner = key ? await prisma.order.findUnique({ where: { clientIdempotencyKey: key } }) : null;
      if (winner) {
        if (!requestBody || winner.network !== requestBody.network || Number(winner.gb) !== requestBody.gb || winner.phone !== requestBody.phone || winner.method !== requestBody.method) return res.status(422).json({ error: 'This idempotency key was already used for a different order.' });
        return res.json({ mode: 'live', order: publicOrder(winner), replayed: true });
      }
    }
    next(error);
  }
});

app.get('/api/orders/mine', auth, requireCustomer, async (req, res, next) => {
  try {
    const orders = await prisma.order.findMany({ where: { userId: req.user.id }, orderBy: { createdAt: 'desc' } });
    res.json({ orders: orders.map(publicOrder) });
  } catch (error) { next(error); }
});

app.patch('/api/account/profile', accountLimiter, auth, requireCustomer, async (req, res, next) => {
  try {
    const parsed = z.object({ name: z.string().trim().min(2).max(100), email: z.string().trim().email().max(254) }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter a valid name and email address.' });
    const email = parsed.data.email.toLowerCase();
    const duplicate = await prisma.user.findFirst({ where: { email, id: { not: req.user.id } }, select: { id: true } });
    if (duplicate) return res.status(409).json({ error: 'That email address is already linked to another account.' });
    const previous = await prisma.user.findUnique({ where: { id: req.user.id }, select: { name: true, email: true } });
    let user;
    try { user = await prisma.user.update({ where: { id: req.user.id }, data: { name: parsed.data.name, email } }); }
    catch (error) { if (isPrismaCode(error, 'P2002')) return res.status(409).json({ error: 'That email address is already linked to another account.' }); throw error; }
    const changes = {};
    if (previous?.name !== user.name) changes.name = { from: previous?.name ?? null, to: user.name };
    if (previous?.email !== user.email) changes.email = { from: previous?.email ?? null, to: user.email };
    if (Object.keys(changes).length) await logAudit(req.user.id, 'CUSTOMER_PROFILE_UPDATED', 'User', user.id, { changes }, req);
    res.json({ user: publicUser(user), message: 'Your profile has been updated.' });
  } catch (error) { next(error); }
});

const MAX_OPEN_SUPPORT_CASES = 10;
app.get('/api/support-cases/mine', auth, requireCustomer, async (req, res, next) => {
  try { const cases = await prisma.supportCase.findMany({ where: { userId: req.user.id }, orderBy: { createdAt: 'desc' }, take: 100 }); res.json({ cases }); } catch (error) { next(error); }
});
app.post('/api/support-cases', trackLimiter, auth, requireCustomer, async (req, res, next) => {
  try {
    const parsed = z.object({ orderId: z.string().trim().max(40).optional().nullable(), category: z.enum(['Order delivery','Payment','Refund','Account','Service','Other']), subject: z.string().trim().min(4).max(120), message: z.string().trim().min(10).max(1500) }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Complete the support form. Your message must contain at least 10 characters.' });
    const orderId = parsed.data.orderId || null;
    if (orderId) { const [owned, ownedService] = await Promise.all([prisma.order.findFirst({ where: { id: orderId, userId: req.user.id }, select: { id: true } }), prisma.serviceOrder.findFirst({ where: { id: orderId, userId: req.user.id }, select: { id: true } })]); if (!owned && !ownedService) return res.status(404).json({ error: 'That order could not be found in your account.' }); }
    const openCases = await prisma.supportCase.count({ where: { userId: req.user.id, status: { in: ['Open', 'In Progress'] } } });
    if (openCases >= MAX_OPEN_SUPPORT_CASES) return res.status(429).json({ error: `You already have ${MAX_OPEN_SUPPORT_CASES} open support requests. Please wait for a reply before sending more.` });
    const supportCase = await prisma.supportCase.create({ data: { userId: req.user.id, orderId, category: parsed.data.category, subject: parsed.data.subject, message: parsed.data.message } });
    try { await prisma.notification.create({ data: { userId: req.user.id, type: 'System', title: 'Support request received', message: `Your support reference ${supportCase.id.slice(0,8).toUpperCase()} has been received.` } }); } catch (notifyError) { console.error('[support-notification]', notifyError?.message || notifyError); }
    res.status(201).json({ supportCase, message: 'Your support request has been submitted.' });
  } catch (error) { next(error); }
});
app.get('/api/admin/support-cases', auth, requireAdmin, async (_req, res, next) => {
  try { const cases = await prisma.supportCase.findMany({ include: { user: { select: { name: true, email: true, phone: true } } }, orderBy: { createdAt: 'desc' }, take: 500 }); res.json({ cases }); } catch (error) { next(error); }
});
app.patch('/api/admin/support-cases/:id', auth, requireAdmin, async (req, res, next) => {
  try {
    const id = z.string().uuid().safeParse(req.params.id);
    if (!id.success) return res.status(404).json({ error: 'Support request not found.' });
    const parsed = z.object({ status: z.enum(['Open', 'In Progress', 'Resolved', 'Closed']), adminNote: z.string().trim().max(1000).optional().nullable() }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid support case update.' });
    let item;
    try { item = await prisma.supportCase.update({ where: { id: id.data }, data: parsed.data }); }
    catch (error) { if (isPrismaCode(error, 'P2025')) return res.status(404).json({ error: 'Support request not found.' }); throw error; }
    await logAudit(req.user.id, 'SUPPORT_CASE_UPDATED', 'SupportCase', item.id, { status: item.status, hasResponse: Boolean(item.adminNote) }, req);
    await notifyUser(item.userId, 'System', 'Support request updated', `Your support request ${item.id.slice(0, 8).toUpperCase()} is now ${item.status}.${item.adminNote ? ` Note: ${item.adminNote.slice(0, 350)}` : ''}`);
    res.json({ supportCase: item });
  } catch (error) { next(error); }
});



// Public live delivery feed. This is backed by PostgreSQL order records and is
// pushed to connected browsers over Server-Sent Events (SSE). No screenshot or
// hard-coded delivery figures are used.
const liveDeliveryClients = new Set();
let liveDeliveryLastSignature = '';
let liveDeliveryTimer = null;

async function buildLiveDeliverySnapshot() {
  const now = Date.now();
  const recentSince = new Date(now - 24 * 60 * 60 * 1000);
  const activeWhere = { paymentStatus: 'Paid', deliveryStatus: { in: ['Queued', 'Processing', 'Retrying'] } };
  const [active, delivered, activeTotal] = await Promise.all([
    prisma.order.findMany({
      where: activeWhere,
      orderBy: { createdAt: 'asc' },
      take: 8,
      select: { id: true, network: true, gb: true, createdAt: true, deliveredAt: true, deliveryStatus: true }
    }),
    prisma.order.findMany({
      where: { deliveryStatus: 'Delivered', deliveredAt: { gte: recentSince } },
      orderBy: { deliveredAt: 'desc' },
      take: 8,
      select: { id: true, network: true, gb: true, createdAt: true, deliveredAt: true, deliveryStatus: true }
    }),
    // The list above is capped at 8 rows for display; the headline number must be the true count.
    prisma.order.count({ where: activeWhere })
  ]);

  const recentDurations = delivered
    .map(o => Math.max(0, Math.round((new Date(o.deliveredAt).getTime() - new Date(o.createdAt).getTime()) / 60000)))
    .filter(n => Number.isFinite(n));
  const averageMinutes = recentDurations.length
    ? Math.round(recentDurations.reduce((a, b) => a + b, 0) / recentDurations.length)
    : null;
  const oldestActiveMinutes = active.length
    ? Math.max(...active.map(o => Math.max(0, Math.round((now - new Date(o.createdAt).getTime()) / 60000))))
    : 0;

  // Current queue health takes precedence over historical averages so the public
  // banner cannot say "moving well" while an active order has already waited too long.
  let condition = 'waiting';
  let headline = 'Live delivery status';
  let message = 'Your delivery activity will appear here in real time.';
  if (oldestActiveMinutes > 60) {
    condition = 'delayed';
    headline = 'Experiencing delays';
    message = 'Some deliveries are taking longer than usual. We are working on it.';
  } else if (averageMinutes !== null && averageMinutes > 60) {
    condition = 'delayed';
    headline = 'Slightly delayed';
    message = 'Recent deliveries are taking longer than usual.';
  } else if (averageMinutes !== null && averageMinutes <= 15 && oldestActiveMinutes <= 30) {
    condition = 'fast';
    headline = 'Within the hour';
    message = '🔥 Deliveries are moving well.';
  } else if (active.length || averageMinutes !== null) {
    condition = 'normal';
    headline = 'Within the hour';
    message = active.length ? 'Deliveries are moving normally.' : 'Recent deliveries are moving normally.';
  }

  return {
    ok: true,
    updatedAt: new Date(now).toISOString(),
    condition,
    headline,
    message,
    // Public feed: totals and delivered times only. No order references, phone numbers or placed-at times.
    processingCount: activeTotal,
    averageMinutes,
    lastDeliveredAt: delivered[0]?.deliveredAt ? new Date(delivered[0].deliveredAt).toISOString() : null,
    recent: delivered.slice(0, 5).map(o => ({ network: o.network, gb: Number(o.gb), deliveredAt: new Date(o.deliveredAt).toISOString() }))
  };
}

// Cache the snapshot for a few seconds so many visitors cost one pair of queries, not one pair each.
let liveSnapshotCache = { at: 0, data: null, pending: null };
async function getLiveDeliverySnapshot() {
  if (liveSnapshotCache.data && Date.now() - liveSnapshotCache.at < 3000) return liveSnapshotCache.data;
  if (liveSnapshotCache.pending) return liveSnapshotCache.pending;
  const pending = buildLiveDeliverySnapshot()
    .then(data => { liveSnapshotCache = { at: Date.now(), data, pending: null }; return data; })
    .catch(error => { liveSnapshotCache.pending = null; throw error; });
  liveSnapshotCache.pending = pending;
  return pending;
}

// Something real changed (paid, delivered, failed ...): drop the cached snapshot so the next read is fresh.
const invalidateLiveSnapshot = () => { liveSnapshotCache = { at: 0, data: null, pending: null }; };
function liveDeliveryChanged() { invalidateLiveSnapshot(); return broadcastLiveDelivery(true).catch(() => { }); }

async function broadcastLiveDelivery(force = false) {
  if (!liveDeliveryClients.size) return;
  try {
    // A forced push must never re-send a cached (stale) snapshot.
    if (force) invalidateLiveSnapshot();
    const snapshot = await getLiveDeliverySnapshot();
    // updatedAt changes on every build, so leave it out or the "only push on change" check would never match.
    const stable = { ...snapshot };
    delete stable.updatedAt;
    const signature = JSON.stringify(stable);
    if (!force && signature === liveDeliveryLastSignature) return;
    liveDeliveryLastSignature = signature;
    const payload = `event: delivery\ndata: ${JSON.stringify(snapshot)}\n\n`;
    for (const client of [...liveDeliveryClients]) {
      try { client.write(payload); } catch { liveDeliveryClients.delete(client); }
    }
  } catch (error) {
    console.error('Live delivery feed error:', error);
  }
}

function startLiveDeliveryStream() {
  if (liveDeliveryTimer) return;
  liveDeliveryTimer = setInterval(() => broadcastLiveDelivery(), 4000);
}

app.get('/api/live-deliveries', liveLimiter, async (_req, res, next) => {
  try { res.json(await getLiveDeliverySnapshot()); } catch (error) { next(error); }
});

app.get('/api/live-deliveries/stream', liveStreamLimiter, (req, res) => {
  if (liveDeliveryClients.size >= MAX_LIVE_CLIENTS) return res.status(503).json({ error: 'The live feed is busy. Please try again shortly.' });
  res.status(200);
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  liveDeliveryClients.add(res);
  const keepAlive = setInterval(() => { try { res.write(': ping\n\n'); } catch { /* connection already closed */ } }, 20000);
  // Register cleanup BEFORE any await, so an early disconnect can never leak the timer or the client.
  const cleanup = () => { clearInterval(keepAlive); liveDeliveryClients.delete(res); };
  req.on('close', cleanup);
  res.on('close', cleanup);
  res.write(': connected\n\n');
  getLiveDeliverySnapshot()
    .then(snapshot => { if (!res.writableEnded && !res.destroyed) res.write(`event: delivery\ndata: ${JSON.stringify(snapshot)}\n\n`); })
    .catch(() => { });
});

// POST (not GET) so the recipient's phone number never appears in URLs, browser history or server access logs.
app.post('/api/orders/track', trackLimiter, async (req, res, next) => {
  try {
    const body = z.object({ orderId: z.string().trim().min(4).max(60), phone: z.string().max(30) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter the order reference and the recipient phone number used for this order.' });
    const id = body.data.orderId.toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 40);
    const recipient = phoneSchema.safeParse(body.data.phone);
    if (!recipient.success) return res.status(400).json({ error: 'Enter the recipient phone number used for this order.' });
    const order = await prisma.order.findUnique({ where: { id } });
    // Use the same response for an unknown order and a mismatched recipient.
    if (!order || order.phone !== recipient.data) return res.status(404).json({ error: 'Order not found. Check the order reference and recipient phone number.' });
    res.json({ order: publicOrder(order) });
  } catch (error) { next(error); }
});

app.get('/api/payment-config', (_req, res) => {
  res.json({ publicKey: PAYSTACK_PUBLIC_KEY || null, passFee: PAYSTACK_FEE.enabled, feePercent: PAYSTACK_FEE.enabled ? PAYSTACK_FEE.percent : 0 });
});

async function paystackVerifyTransaction(reference) {
  const response = await httpFetch(`https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`, { headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}` } });
  const body = await response.json().catch(() => ({}));
  return { httpOk: response.ok, body };
}

// Atomically move an order from unpaid to paid. Safe to call from verify, webhook and initialize at the same time.
async function markOrderPaid(order, reference, paidAmount, req) {
  const claimed = await prisma.order.updateMany({
    where: { id: order.id, paymentReference: reference, paymentStatus: { in: ['Unpaid', 'Pending'] } },
    data: { status: 'Processing', paymentStatus: 'Paid', paymentProvider: 'Paystack', paidAt: new Date(), deliveryStatus: 'Queued', deliveryLockedUntil: null }
  });
  if (claimed.count !== 1) return false;
  await prisma.couponRedemption.updateMany({ where: { orderId: order.id, status: 'Reserved' }, data: { status: 'Redeemed', reservedUntil: null } });
  await safely('reseller-webhook-payment', () => queueResellerWebhook({ ...order, paymentStatus: 'Paid', deliveryStatus: 'Queued' }, 'payment.paid'));
  await logAudit(order.userId, 'PAYMENT_VERIFIED', 'Order', order.id, { reference, amount: paidAmount }, req);
  await notifyUser(order.userId, 'Payment', 'Payment confirmed', `Payment for ${order.network} ${Number(order.gb)}GB has been confirmed.`);
  await safely('queue-delivery', () => queueDelivery(order.id));
  kickDelivery(order.id);
    liveDeliveryChanged();
  return true;
}

// New wallet top-ups are credited only against a server-created intent. The intent,
// balance increment and immutable ledger row commit in one database transaction.
async function completeWalletFundingIntent({ reference, userId, amount }) {
  const intent = await prisma.walletFundingIntent.findUnique({ where: { reference } });
  if (!intent) return { matched: false, credited: false };
  if (intent.userId !== userId || paystackCharge(intent.amount) !== Math.round(Number(amount) * 100)) {
    return { matched: true, credited: false, invalid: true };
  }
  if (intent.status === 'Completed') return { matched: true, credited: false, alreadyCompleted: true };
  if (intent.status !== 'Pending') return { matched: true, credited: false, invalid: true };
  const credited = await prisma.$transaction(async tx => {
    const claim = await tx.walletFundingIntent.updateMany({
      where: { id: intent.id, status: 'Pending' },
      data: { status: 'Completed' }
    });
    if (claim.count !== 1) return false;
    await tx.user.update({ where: { id: userId }, data: { walletBalance: { increment: Number(intent.amount) } } });
    await tx.walletTransaction.create({
      data: { userId, type: 'Credit', amount: intent.amount, reference, note: 'Paystack wallet funding' }
    });
    return true;
  });
  return { matched: true, credited };
}

app.post('/api/payments/paystack/initialize', purchaseLimiter, optionalResellerApi, async (req, res, next) => {
  let claimedOrderId = null;
  let claimedReference = null;
  let claimUntil = null;
  try {
    if (!PAYSTACK_SECRET_KEY) return res.status(503).json({ error: 'Paystack is not configured.' });
    const body = z.object({ orderId: z.string().trim().min(1).max(40), email: z.string().email().max(254).optional() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid payment initialization details.' });
    const order = await prisma.order.findUnique({ where: { id: body.data.orderId } });
    if (!order) return res.status(404).json({ error: 'Order not found.' });
    if (order.method !== 'Paystack') return res.status(400).json({ error: 'This order is not payable with Paystack.' });
    if (req.apiReseller?.mode === 'sandbox') return res.status(403).json({ error: 'Sandbox API keys cannot initialize real payments.' });
    const token = await getActiveSessionPayload(req);
    if (order.userId && token?.sub !== order.userId && req.apiReseller?.user.id !== order.userId) return res.status(403).json({ error: 'You cannot initialize payment for this order.' });
    let payerEmail = body.data.email || req.apiReseller?.user.email;
    if (!payerEmail && order.userId) payerEmail = (await prisma.user.findUnique({ where: { id: order.userId }, select: { email: true } }))?.email;
    if (!payerEmail) return res.status(400).json({ error: 'A valid payment email is required.' });
    if (order.paymentStatus === 'Paid') return res.status(409).json({ error: 'Order is already paid.' });
    if (!['Unpaid', 'Pending'].includes(order.paymentStatus)) return res.status(409).json({ error: 'This order can no longer be paid.' });

    // A previous attempt may have reached Paystack even if the browser never received its response.
    // Verify the existing reference before attempting initialization again.
    if (order.paymentReference) {
      const previous = await paystackVerifyTransaction(order.paymentReference);
      const previousData = previous.body?.data;
      if (previous.httpOk && previousData?.status === 'success') {
        const previousCheck = checkPaystackTransactionForOrder(previousData, order, paystackCharge(order.price));
        if (previousCheck.ok) {
          await markOrderPaid(order, order.paymentReference, Number(previousData.amount) / 100, req);
          return res.status(409).json({ error: 'This order has already been paid.' });
        }
        await notifyAdmins('Payment', 'Paystack transaction needs review', `Order ${order.id} has an existing successful Paystack transaction that did not match the order checks: ${previousCheck.reason}. Do not request another payment until this is reviewed.`);
        return res.status(409).json({ error: 'A payment was found but could not be matched safely to this order. Please contact support. Do not pay again.' });
      }
      if (previous.httpOk && ['pending', 'ongoing', 'processing'].includes(previousData?.status)) {
        return res.status(202).json({ pending: true, reference: order.paymentReference, message: 'Payment is already being processed. Please wait for confirmation.' });
      }
      if (previous.httpOk && ['failed', 'abandoned'].includes(previousData?.status)) {
        await prisma.order.updateMany({ where: { id: order.id, paymentReference: order.paymentReference, paymentStatus: { in: ['Unpaid', 'Pending'] } }, data: { paymentStatus: 'Failed', paymentInitLockedUntil: null } });
        return res.status(409).json({ error: 'The previous payment attempt failed. Please create a new order.' });
      }
    }

    // Re-check stock immediately before requesting money.
    const liveBundle = await prisma.bundle.findFirst({ where: { network: order.network, gb: order.gb, active: true } });
    const selectedRoute = order.deliveryRoute === 'backup' ? 'backup' : 'primary';
    const selectedPackage = selectedRoute === 'backup' ? liveBundle?.backupPackageId : liveBundle?.notifyPackageId;
    if (!liveBundle || liveBundle.outOfStock || !selectedPackage) return res.status(409).json({ error: 'This bundle has just become unavailable through the selected supplier, so no payment was taken. Please choose another bundle.' });

    // Database compare-and-set: only one request can initialize a Paystack transaction for this order at a time.
    // Retries reuse the same reference, so an uncertain network response cannot create a second charge reference.
    claimUntil = new Date(Date.now() + 180000);
    const reference = order.paymentReference || `PAY-${crypto.randomBytes(12).toString('hex')}`;
    const claimed = await prisma.order.updateMany({
      where: {
        id: order.id,
        paymentStatus: { in: ['Unpaid', 'Pending'] },
        ...(order.paymentReference ? { paymentReference: order.paymentReference } : { paymentReference: null }),
        OR: [{ paymentInitLockedUntil: null }, { paymentInitLockedUntil: { lt: new Date() } }]
      },
      data: { paymentReference: reference, paymentStatus: 'Pending', paymentProvider: 'Paystack', paymentInitLockedUntil: claimUntil }
    });
    if (claimed.count !== 1) return res.status(202).json({ pending: true, message: 'Payment setup is already in progress. Please wait a moment and check your order status.' });
    claimedOrderId = order.id;
    claimedReference = reference;

    const response = await httpFetch('https://api.paystack.co/transaction/initialize', {
      method: 'POST',
      headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: payerEmail,
        amount: paystackCharge(order.price),
        currency: 'GHS',
        reference,
        metadata: { orderId: order.id, phone: order.phone, network: order.network, bundle: `${Number(order.gb)}GB`, price: Number(order.price).toFixed(2), processingFee: (feeInPesewas(toPesewas(order.price), PAYSTACK_FEE) / 100).toFixed(2) },
        channels: ['mobile_money']
      })
    });
    const data = await response.json().catch(() => ({}));
    await prisma.order.updateMany({ where: { id: order.id, paymentReference: reference, paymentInitLockedUntil: claimUntil }, data: { paymentInitLockedUntil: null } });
    claimedOrderId = null;
    if (!response.ok || !data.status) {
      // Keep the same reference. A retry verifies it first and cannot silently create another charge.
      return res.status(502).json({ error: data.message || 'Paystack could not initialize the payment. Please retry or contact support before making another payment.', reference });
    }
    res.json({ accessCode: data.data.access_code, reference });
  } catch (error) {
    if (claimedOrderId && claimedReference && claimUntil) {
      await prisma.order.updateMany({ where: { id: claimedOrderId, paymentReference: claimedReference, paymentInitLockedUntil: claimUntil }, data: { paymentInitLockedUntil: null } }).catch(() => {});
    }
    next(error);
  }
});

app.post('/api/payments/paystack/verify', purchaseLimiter, optionalResellerApi, async (req, res, next) => {
  try {
    if (!PAYSTACK_SECRET_KEY) return res.status(503).json({ error: 'Paystack verification is not configured.' });
    const body = z.object({ orderId: z.string().trim().min(1).max(40), reference: z.string().trim().min(3).max(150) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid payment verification details.' });
    const { orderId, reference } = body.data;
    const order = await prisma.order.findUnique({ where: { id: orderId } });
    if (!order) return res.status(404).json({ error: 'Order not found.' });
    if (req.apiReseller?.mode === 'sandbox') return res.status(403).json({ error: 'Sandbox API keys cannot verify real payments.' });
    if (order.userId) {
      const token = await getActiveSessionPayload(req);
      if (token?.sub !== order.userId && req.apiReseller?.user.id !== order.userId) return res.status(403).json({ error: 'You cannot verify payment for this order.' });
    }
    if (order.paymentStatus === 'Paid') return res.json({ verified: true, order: publicOrder(order), alreadyPaid: true });
    if (!['Unpaid', 'Pending'].includes(order.paymentStatus)) return res.status(409).json({ error: 'This order can no longer be paid.' });
    // The reference must be the one the SERVER issued for this order (never one the client picked).
    if (!order.paymentReference || order.paymentReference !== reference) return res.status(400).json({ error: 'Payment reference does not match this order.' });

    const { httpOk, body: result } = await paystackVerifyTransaction(reference);
    const tx = result?.data;
    if (httpOk && result?.status && ['pending', 'ongoing', 'processing'].includes(tx?.status)) {
      return res.status(202).json({ verified: false, pending: true, order: publicOrder(order) });
    }
    if (!httpOk || !result?.status || tx?.status !== 'success') return res.status(400).json({ error: 'Paystack payment could not be verified.' });
    const check = checkPaystackTransactionForOrder(tx, order, paystackCharge(order.price));
    if (!check.ok) return res.status(400).json({ error: check.reason });

    const paid = await markOrderPaid(order, reference, Number(tx.amount) / 100, req);
    const latest = await prisma.order.findUnique({ where: { id: order.id } });
    res.json({ verified: latest?.paymentStatus === 'Paid', order: latest ? publicOrder(latest) : null, alreadyPaid: !paid });
  } catch (error) { next(error); }
});

app.post('/api/payments/paystack/webhook', async (req, res) => {
  try {
    if (!PAYSTACK_SECRET_KEY) return res.status(503).end();
    const signature = req.get('x-paystack-signature') || '';
    const expected = crypto.createHmac('sha512', PAYSTACK_SECRET_KEY).update(req.rawBody || Buffer.from(JSON.stringify(req.body))).digest('hex');
    if (!signature || signature.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return res.status(401).end();
    const event = req.body;
    if (event?.event === 'charge.success') {
      const data = event.data || {};
      const reference = String(data.reference || '');
      if (reference.startsWith('WALLET-')) {
        const userId = data.metadata?.userId;
        const amount = Number(data.amount || 0) / 100;
        if (userId && data.status === 'success' && data.currency === 'GHS' && amount > 0 && data.metadata?.type === 'wallet_funding') {
          try {
            const intent = await prisma.walletFundingIntent.findUnique({ where: { reference } });
            if (intent) {
              if (intent.userId !== userId || paystackCharge(intent.amount) !== Math.round(amount * 100)) {
                await notifyAdmins('Payment', 'Wallet webhook mismatch', `Paystack wallet reference ${reference} did not match its saved intent. No wallet credit was issued.`);
                return res.sendStatus(200);
              }
              const result = await completeWalletFundingIntent({ reference, userId, amount });
              if (result.credited) await notifyUser(userId, 'Payment', 'Wallet funded', `GH₵${Number(intent.amount).toFixed(2)} has been added to your wallet.`);
            } else {
              // Every top-up starts as a saved intent, so a payment with no intent is not one of ours to credit blindly.
              await reportUnmatchedPayment({ reference, amount, userId });
            }
          } catch (error) {
            // Unknown user: acknowledge so Paystack stops retrying, but leave a trace for reconciliation.
            if (!isPrismaCode(error, 'P2025') && !isPrismaCode(error, 'P2003')) throw error;
            console.error('[webhook] wallet funding for unknown user', userId, reference);
          }
        }
        return res.sendStatus(200);
      }
      if (reference.startsWith('SVC-PAY-')) {
        const svc = await prisma.serviceOrder.findUnique({ where: { paymentReference: reference } });
        if (svc && ['Unpaid', 'Pending'].includes(svc.paymentStatus)) {
          const check = checkPaystackTransactionForService(data, svc, paystackCharge(svc.price));
          if (check.ok) { if (await markServiceOrderPaid(svc, reference, Number(data.amount) / 100)) safely('service-fulfil', () => fulfilServiceOrder(svc.id)); }
          else console.error(`[webhook] ${reference} rejected for ${svc.id}: ${check.reason}`);
        }
        return res.sendStatus(200);
      }
      const order = reference ? await prisma.order.findUnique({ where: { paymentReference: reference } }) : null;
      if (order && ['Unpaid', 'Pending'].includes(order.paymentStatus)) {
        const check = checkPaystackTransactionForOrder(data, order, paystackCharge(order.price));
        if (check.ok) await markOrderPaid(order, reference, Number(data.amount) / 100);
        else console.error(`[webhook] ${reference} rejected for ${order.id}: ${check.reason}`);
      }
    } else if (typeof event?.event === 'string' && event.event.startsWith('refund.')) {
      const data = event.data || {};
      const paymentRef = String(data.transaction_reference || data.transaction?.reference || '');
      const refundId = Number(data.id || data.refund_id || 0) || null;
      const order = paymentRef ? await prisma.order.findUnique({ where: { paymentReference: paymentRef } }) : null;
      let refundCase = order ? await prisma.refundCase.findUnique({ where: { orderId: order.id } }) : null;
      if (!refundCase && refundId) refundCase = await prisma.refundCase.findUnique({ where: { paystackRefundId: refundId } });
      if (refundCase) {
        const statusMap = { 'refund.pending': 'Processing', 'refund.processing': 'Processing', 'refund.needs-attention': 'NeedsAttention', 'refund.processed': 'Completed', 'refund.failed': 'Failed' };
        const mapped = statusMap[event.event];
        // A late 'processing' must never move a completed refund backwards.
        if (mapped && refundCase.status !== 'Completed') {
          await prisma.$transaction(async tx => {
            await tx.refundCase.update({ where: { id: refundCase.id }, data: { status: mapped, ...(refundId ? { paystackRefundId: refundId } : {}), ...(data.transaction_reference ? { refundReference: String(data.transaction_reference).slice(0, 150) } : {}), ...(mapped === 'Completed' ? { processedAt: new Date() } : {}) } });
            if (mapped === 'Completed') await tx.order.update({ where: { id: refundCase.orderId }, data: { paymentStatus: 'Refunded' } });
          });
          if (refundCase.userId && mapped === 'Completed') await notifyUser(refundCase.userId, 'Payment', 'Refund processed', `Your refund for order ${refundCase.orderId} has been processed by the payment provider. Your bank or mobile money provider may take additional time to show the funds.`);
          if (refundCase.userId && mapped === 'NeedsAttention') await notifyUser(refundCase.userId, 'Payment', 'Refund needs attention', `The payment provider needs additional information to complete the refund for order ${refundCase.orderId}. Our team is reviewing it.`);
          if (refundCase.userId && mapped === 'Failed') await notifyUser(refundCase.userId, 'Payment', 'Refund delayed', `The payment provider could not complete the refund for order ${refundCase.orderId}. Please contact support while we investigate.`);
          if (mapped === 'NeedsAttention' || mapped === 'Failed') await notifyAdmins('Payment', 'Refund requires attention', `Refund for order ${refundCase.orderId} is now ${mapped}. Check the refund dashboard and Paystack.`);
          if (mapped === 'Failed') await logAudit(null, 'REFUND_PROVIDER_FAILED', 'RefundCase', refundCase.id, { event: event.event, refundId }, null);
        }
      }
    }
    res.sendStatus(200);
  } catch (error) { console.error('Paystack webhook:', error); res.sendStatus(500); }
});

// Notify Reseller API integration. Keep keys in hosting environment variables, never in browser code.
const notifyWebhookUrl = () => `${String(process.env.APP_ORIGIN || '').replace(/\/$/, '')}/api/notify/order-callback`;
const handleSupplierCallback = route => async (req, res, next) => {
  const signatureHeader = route === 'primary' ? 'x-webhook-signature' : BACKUP_WEBHOOK_SIGNATURE_HEADER;
  // Whatever the callback decided, the public live board must reflect it straight away.
  res.on('finish', () => { liveDeliveryChanged(); });
  try {
    await loadRuntimeSecrets();
    const secret = route === 'primary' ? NOTIFY_API_KEY : BACKUP_WEBHOOK_SECRET;
    if (!secret) return res.status(503).json({ error: 'This callback is not configured.' });
    const raw = Buffer.isBuffer(req.rawBody) ? req.rawBody : Buffer.from(JSON.stringify(req.body || {}));
    const supplied = String(req.get(signatureHeader) || '');
    const event = req.body || {};
    if (route === 'backup') {
      const parts = Object.fromEntries(supplied.split(',').map(part => part.trim().split('=', 2)));
      const timestamp = Number(parts.t);
      if (!parts.t || !parts.v1 || !Number.isInteger(timestamp) || Math.abs(Date.now() / 1000 - timestamp) > 300) return res.status(401).json({ error: 'Missing, invalid or expired GigPilot webhook signature.' });
      // GigPilot signs the exact raw request body, prefixed by the timestamp: HMAC-SHA256(secret, `${t}.${rawBody}`).
      const expected = crypto.createHmac('sha256', secret).update(`${parts.t}.${raw.toString('utf8')}`).digest('hex');
      const a = Buffer.from(parts.v1, 'hex'); const b = Buffer.from(expected, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'Invalid GigPilot webhook signature.' });
    } else {
      const expected = crypto.createHmac('sha256', secret).update(raw).digest('hex');
      const a = Buffer.from(supplied); const b = Buffer.from(expected);
      if (!supplied || a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'Invalid webhook signature.' });
    }
    const payload = route === 'backup' ? (event.data || event) : event;
    if (event.event === 'test.ping') return res.status(200).json({ status: 'acknowledged' });
    const ref = String(payload.client_reference || payload.reference || payload.id || payload.order_id || '').trim();
    if (!ref) return res.status(400).json({ error: 'Missing order reference.' });
    // Match only references already known to this application; never trust callback amount or phone to create an order.
    // An order only accepts callbacks from the supplier that holds it, so two suppliers can never both settle one order.
    const order = await prisma.order.findFirst({ where: { deliveryRoute: route, OR: [{ id: ref }, { paymentReference: ref }, { providerOrderReference: ref }, { deliveryRequestKey: ref }] } });
    if (!order) {
      await notifyAdmins('System', 'Unmatched data-provider webhook', `A ${route === 'backup' ? 'GigPilot' : SUPPLIER_LABEL[route]} callback with reference ${ref.slice(0, 100)} was authenticated but did not match an order handled by that supplier.`);
      return res.status(200).json({ status: 'acknowledged', matched: false });
    }
    const eventName = String(event.event || '').toLowerCase();
    const status = String(payload.status || payload.api_status || (eventName === 'order.completed' ? 'completed' : eventName === 'order.failed' ? 'failed' : '')).toLowerCase();
    const failureReason = String(payload.failure_reason || payload.message || 'No failure reason supplied by GigPilot').slice(0, 500);
    if (['delivered', 'completed'].includes(status)) {
      if (order.deliveryStatus === 'Failed' || order.paymentStatus === 'Refunded') {
        // We already failed (and possibly refunded) this order, yet the provider now says delivered: a human must decide.
        await notifyAdmins('Delivery', 'Provider says DELIVERED for a failed/refunded order', `Order ${order.id} was already marked failed or refunded here, but ${SUPPLIER_LABEL[route]} now reports it delivered. Check the supplier dashboard before doing anything else.`);
      } else if (order.paymentStatus === 'Paid' && !order.deliveredAt) {
        await prisma.order.updateMany({ where: { id: order.id, deliveryStatus: { in: ['Queued','Processing','Retrying'] }, deliveredAt: null }, data: { deliveryStatus: 'Processing', status: 'Processing', deliveryLockedUntil: null } });
        await finalizeDelivery({ ...order, deliveryStatus: 'Processing' }, SUPPLIER_LABEL[route], Math.max(1, order.deliveryAttempts || 1));
      }
    } else if (['failed', 'cancelled'].includes(status)) {
      if (order.deliveredAt || order.deliveryStatus === 'Delivered') {
        // A late or replayed "failed" must not turn a delivered order into a failed one.
        await notifyAdmins('Delivery', 'Provider reports FAILURE for a delivered order', `Order ${order.id} is marked delivered here, but ${SUPPLIER_LABEL[route]} now reports ${status}. Check the supplier dashboard and refund manually only if the customer did not receive the data.`);
        await logAudit(null, 'NOTIFY_WEBHOOK_CONFLICT', 'Order', order.id, { status, delivered: true }, null);
        return res.status(200).json({ status: 'acknowledged', matched: true, ignored: 'order already delivered' });
      }
      if (order.deliveryStatus === 'Failed') return res.status(200).json({ status: 'acknowledged', matched: true, ignored: 'already failed' });
      let walletRefundIssued = false;
      let failureApplied = false;
      await prisma.$transaction(async tx => {
        const isWalletOrder = order.method === 'Wallet' && Boolean(order.userId) && order.paymentStatus === 'Paid';
        const moved = await tx.order.updateMany({
          where: { id: order.id, deliveredAt: null, deliveryStatus: { in: ['Queued', 'Processing', 'Retrying'] }, paymentStatus: 'Paid' },
          data: { deliveryStatus: 'Failed', status: 'Failed', deliveryLockedUntil: null, lastDeliveryError: `${SUPPLIER_LABEL[route]} provider status: ${status}. ${failureReason}`, ...(isWalletOrder ? { paymentStatus: 'Refunded' } : {}) }
        });
        if (moved.count !== 1) return;
        failureApplied = true;
        if (isWalletOrder) {
          const reference = `REFUND-${order.id}`;
          const existingWalletRefund = await tx.walletTransaction.findUnique({ where: { reference } });
          if (!existingWalletRefund) {
            await tx.user.update({ where: { id: order.userId }, data: { walletBalance: { increment: Number(order.price) } } });
            await tx.walletTransaction.create({ data: { userId: order.userId, type: 'Refund', amount: order.price, reference, note: `Automatic wallet refund for failed provider order ${order.id}` } });
          }
          walletRefundIssued = true;
        } else {
          const existing = await tx.refundCase.findUnique({ where: { orderId: order.id } });
          if (!existing) await tx.refundCase.create({ data: { orderId: order.id, userId: order.userId, requestedAmount: order.price, reason: `${SUPPLIER_LABEL[route]} reported ${status}: ${failureReason}. Review payment and delivery before issuing a refund.`, status: 'Requested', refundMethod: order.paymentProvider === 'Paystack' ? 'Paystack' : order.method } });
        }
      });
      if (!failureApplied) return res.status(200).json({ status: 'acknowledged', matched: true, ignored: 'order state already changed' });
      await notifyAdmins('Delivery', 'Data order failed at provider', `Order ${order.id} received ${SUPPLIER_LABEL[route]} status ${status}. Reason: ${failureReason}. ${walletRefundIssued ? 'The customer wallet was refunded.' : 'A refund case was created for review where eligible.'}`);
      if (order.userId) await notifyUser(order.userId, walletRefundIssued ? 'Payment' : 'Delivery', walletRefundIssued ? 'Wallet refund issued' : 'Data order needs review', walletRefundIssued ? `GH₵${Number(order.price).toFixed(2)} has been returned to your Nebula wallet for failed order ${order.id}.` : `Your order ${order.id} was reported as ${status} by ${SUPPLIER_LABEL[route]}. Reason: ${failureReason}. We have opened a refund review where eligible.`);
    } else if (['pending', 'placed', 'processing'].includes(status)) {
      // Only an order still in flight may be (re)marked Processing; a late 'processing' never undoes Delivered/Failed.
      await prisma.order.updateMany({ where: { id: order.id, paymentStatus: 'Paid', deliveredAt: null, deliveryStatus: { in: ['Queued', 'Processing', 'Retrying'] } }, data: { deliveryStatus: 'Processing', status: 'Processing', deliveryLockedUntil: null } });
    }
    await logAudit(null, route === 'backup' ? 'GIGPILOT_WEBHOOK_RECEIVED' : 'NOTIFY_WEBHOOK_RECEIVED', 'Order', order.id, { event: String(event.event || ''), status, providerReference: ref }, null);
    return res.status(200).json({ status: 'acknowledged', matched: true });
  } catch (error) { next(error); }
};
app.post('/api/notify/order-callback', handleSupplierCallback('primary'));
app.post('/api/backup/order-callback', handleSupplierCallback('backup'));

app.get('/api/admin/secrets/status', auth, requireAdmin, async (_req, res, next) => {
  try {
    await loadRuntimeSecrets();
    res.json({
      encryptionReady: Boolean(RUNTIME_SECRETS_KEY), mode: NOTIFY_MODE, activeSlot: activeNotifySlot(), modeSource, environmentMode: ENV_MODE_DEFAULT,
      slots: Object.entries(SECRET_SLOTS).map(([name, s]) => ({ name, label: s.label, hint: s.hint, set: Boolean(s.get()), last4: last4(s.get()), source: secretSource[name] === 'admin' ? 'admin page' : (ENV_SECRET_DEFAULTS[name] ? 'hosting settings' : 'not set') })),
      inFlightOrders: await inFlightSupplierOrders()
    });
  } catch (e) { next(e); }
});
app.post('/api/admin/secrets/mode', secretsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const body = z.object({ mode: z.enum(['sandbox', 'live']), password: z.string().min(1).max(200) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose sandbox or live and enter your password.' });
    if (!(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    await loadRuntimeSecrets();
    const { mode } = body.data;
    if (mode === NOTIFY_MODE) return res.json({ mode, changed: false });
    const keyOk = mode === 'live' ? NOTIFY_LIVE_API_KEY.startsWith('nd_live_') : NOTIFY_SANDBOX_API_KEY.startsWith('nd_test_');
    if (!keyOk) return res.status(409).json({ error: `Add the ${mode} key first. Nothing was changed.` });
    const result = await withSupplierConfigLock(async tx => {
      await loadRuntimeSecrets(tx);
      const keyAvailable = mode === 'live' ? NOTIFY_LIVE_API_KEY.startsWith('nd_live_') : NOTIFY_SANDBOX_API_KEY.startsWith('nd_test_');
      if (!keyAvailable) return { error: `Add the ${mode} key first. Nothing was changed.` };
      const busy = await inFlightNotifyOrders(tx);
      if (busy) return { busy };
      await tx.runtimeSecret.upsert({ where: { name: 'notify_mode' }, update: { value: mode }, create: { name: 'notify_mode', value: mode } });
      return { busy: 0 };
    });
    if (result.error) return res.status(409).json({ error: result.error });
    if (result.busy) return res.status(409).json({ error: `${result.busy} unresolved Notify order(s) remain. Switching mode is blocked until their delivery confirmations are received or they are reconciled. No force override is allowed because it could strand a paid order.`, inFlight: result.busy, canForce: false });
    NOTIFY_MODE = mode; modeSource = 'admin'; recomputeRuntimeSecrets();
    await logAudit(req.user.id, 'NOTIFY_MODE_CHANGED', 'Integration', 'notify', { mode }, req);
    await notifyAdmins('System', `Supplier mode is now ${mode}`, `${req.user.name || 'An administrator'} switched Notify to ${mode} mode.`);
    res.json({ mode, changed: true });
  } catch (e) { next(e); }
});
app.put('/api/admin/secrets/:slot', secretsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    await loadRuntimeSecrets();
    const slot = SECRET_SLOTS[req.params.slot];
    if (!slot) return res.status(404).json({ error: 'Unknown key.' });
    if (!RUNTIME_SECRETS_KEY) return res.status(503).json({ error: 'Saving keys here needs SECRETS_ENCRYPTION_KEY in your hosting settings. Nothing was saved.' });
    const body = z.object({ value: z.string().trim().min(1).max(220), password: z.string().min(1).max(200), force: z.boolean().optional() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter the key and your password.' });
    if (!(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    if (!slot.valid(body.data.value)) return res.status(400).json({ error: `That does not look like a valid ${slot.label.toLowerCase()}. ${slot.hint}.` });
    const before = last4(slot.get());
    const result = await withSupplierConfigLock(async tx => {
      await loadRuntimeSecrets(tx);
      const waiting = await inFlightForSlot(req.params.slot, tx);
      if (waiting) return { waiting };
      await tx.runtimeSecret.upsert({ where: { name: req.params.slot }, update: { value: encryptText(body.data.value, RUNTIME_SECRETS_KEY) }, create: { name: req.params.slot, value: encryptText(body.data.value, RUNTIME_SECRETS_KEY) } });
      return { waiting: 0 };
    });
    if (result.waiting) return res.status(409).json({ error: `${result.waiting} unresolved order(s) still depend on the current ${slot.label.toLowerCase()}. Resolve or reconcile those orders before changing the key. The force override has been disabled to protect customer payments and delivery callbacks.`, inFlight: result.waiting, canForce: false });
    slot.set(body.data.value); secretSource[req.params.slot] = 'admin'; recomputeRuntimeSecrets();
    await logAudit(req.user.id, 'SUPPLIER_KEY_CHANGED', 'Integration', req.params.slot, { slot: req.params.slot, from: before, to: last4(body.data.value) }, req);
    await notifyAdmins('System', `${slot.label} was changed`, `${req.user.name || 'An administrator'} changed the ${slot.label.toLowerCase()} (now ${last4(body.data.value)}). If this was not you, change your password and the key immediately.`);
    res.json({ ok: true, last4: last4(body.data.value) });
  } catch (e) { next(e); }
});
app.delete('/api/admin/secrets/:slot', secretsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    await loadRuntimeSecrets();
    const slot = SECRET_SLOTS[req.params.slot];
    if (!slot) return res.status(404).json({ error: 'Unknown key.' });
    const body = z.object({ password: z.string().min(1).max(200), force: z.boolean().optional() }).safeParse(req.body);
    if (!body.success || !(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    const result = await withSupplierConfigLock(async tx => {
      await loadRuntimeSecrets(tx);
      const waiting = await inFlightForSlot(req.params.slot, tx);
      if (waiting) return { waiting };
      await tx.runtimeSecret.deleteMany({ where: { name: req.params.slot } });
      return { waiting: 0 };
    });
    if (result.waiting) return res.status(409).json({ error: `${result.waiting} unresolved order(s) still depend on this key. Resolve or reconcile them before reverting it. The force override has been disabled.`, inFlight: result.waiting, canForce: false });
    slot.set(ENV_SECRET_DEFAULTS[req.params.slot]); delete secretSource[req.params.slot]; recomputeRuntimeSecrets();
    await logAudit(req.user.id, 'SUPPLIER_KEY_REVERTED', 'Integration', req.params.slot, { slot: req.params.slot }, req);
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.post('/api/admin/suppliers/active', auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    await loadRuntimeSecrets();
    const body = z.object({ supplier: z.enum(['primary','backup']), password: z.string().min(1).max(200) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose Notify or GigPilot and enter your admin password.' });
    if (!(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    const result = await withSupplierConfigLock(async tx => {
      await loadRuntimeSecrets(tx);
      const busy = await inFlightSupplierOrders(tx);
      if (busy) return { busy };
      if (body.data.supplier === 'backup' && !BACKUP_READY) return { error: 'GigPilot is not configured. Save its API key first.' };
      if (body.data.supplier === 'backup') {
        const incomplete = await tx.bundle.count({ where: { active: true, OR: [{ backupPackageId: null }, { backupCostPrice: null }] } });
        if (incomplete) return { error: `${incomplete} active bundle(s) still need a GigPilot package ID and actual supplier cost. Complete both under Products before switching.` };
      }
      const previous = await tx.runtimeSecret.findUnique({ where: { name: 'active_data_supplier' } });
      const from = previous?.value === 'backup' ? 'backup' : 'primary';
      await tx.runtimeSecret.upsert({ where: { name: 'active_data_supplier' }, update: { value: body.data.supplier }, create: { name: 'active_data_supplier', value: body.data.supplier } });
      return { busy: 0, from };
    });
    if (result.busy) return res.status(409).json({ error: `${result.busy} paid or unresolved order(s) are still in progress. Resolve them before switching suppliers. No force override is allowed.`, inFlight: result.busy, canForce: false });
    if (result.error) return res.status(409).json({ error: result.error });
    const previous = result.from;
    ACTIVE_DATA_SUPPLIER = body.data.supplier;
    await logAudit(req.user.id, 'ACTIVE_DATA_SUPPLIER_CHANGED', 'Integration', 'data_supplier', { from: previous, to: ACTIVE_DATA_SUPPLIER }, req);
    await notifyAdmins('System', 'Data supplier changed', `New data orders will now use ${ACTIVE_DATA_SUPPLIER === 'primary' ? 'Notify' : 'GigPilot'}. No automatic failover is enabled.`);
    res.json({ ok: true, activeSupplier: ACTIVE_DATA_SUPPLIER });
  } catch (e) { next(e); }
});
app.post('/api/admin/suppliers/gigpilot/import', auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    await loadRuntimeSecrets();
    if (!BACKUP_READY) return res.status(409).json({ error: 'Save the GigPilot API key first.' });
    const body = z.object({ mappings: z.array(z.object({ bundleId: z.string().min(1), packageId: z.string().min(1).max(100), costPrice: z.number().nonnegative() })).min(1).max(500), acceptCostDifferences: z.boolean().optional() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose at least one valid package mapping and supplier cost.' });
    const response = await httpFetch(`${BACKUP_API_BASE}/packages`, { headers: { Authorization: `Bearer ${BACKUP_API_KEY}`, Accept: 'application/json' } });
    const json = await response.json().catch(() => null);
    if (!response.ok || !json?.data) return res.status(502).json({ error: json?.error?.message || 'Could not refresh GigPilot packages. No mappings were changed.' });
    const livePackages = normalizeGigPilotPackageRows(json.data);
    const packageIds = new Set(livePackages.map(p => p.id));
    const packageById = new Map(livePackages.map(p => [p.id, p]));
    const seen = new Set();
    for (const m of body.data.mappings) {
      if (seen.has(m.bundleId)) return res.status(400).json({ error: 'A bundle can only be mapped once per import.' });
      seen.add(m.bundleId);
      if (!packageIds.has(m.packageId)) return res.status(409).json({ error: `GigPilot package ${m.packageId} is no longer in the live catalogue. Refresh and try again. No mappings were changed.` });
    }
    const bundles = await prisma.bundle.findMany({ where: { id: { in: body.data.mappings.map(m => m.bundleId) } } });
    if (bundles.length !== body.data.mappings.length) return res.status(404).json({ error: 'One or more selected bundles no longer exist. No mappings were changed.' });
    for (const m of body.data.mappings) {
      const bundle = bundles.find(b => b.id === m.bundleId);
      const pkg = packageById.get(m.packageId);
      if (pkg.network && pkg.network !== bundle.network) return res.status(409).json({ error: `GigPilot package ${m.packageId} is for ${pkg.network}, not ${bundle.network}. No mappings were changed.` });
      if (pkg.gb != null && Math.abs(pkg.gb - Number(bundle.gb)) > 0.0001) return res.status(409).json({ error: `GigPilot package ${m.packageId} is ${pkg.gb}GB but the bundle is ${Number(bundle.gb)}GB. No mappings were changed.` });
    }
    const costDifferences = body.data.mappings.flatMap(m => {
      const pkg = packageById.get(m.packageId);
      return pkg.cost != null && Math.abs(pkg.cost - m.costPrice) > 0.005 ? [{ bundleId: m.bundleId, packageId: m.packageId, entered: m.costPrice, gigpilot: pkg.cost }] : [];
    });
    if (costDifferences.length && !body.data.acceptCostDifferences) return res.status(409).json({ error: `${costDifferences.length} entered cost(s) differ from the price GigPilot reports. Review them and confirm to continue. No mappings were changed.`, needsCostConfirmation: true, costDifferences });
    const results = await prisma.$transaction(async tx => {
      const updated = [];
      for (const m of body.data.mappings) {
        const bundle = await tx.bundle.update({ where: { id: m.bundleId }, data: { backupPackageId: m.packageId, backupCostPrice: m.costPrice } });
        updated.push({ id: bundle.id, network: bundle.network, gb: bundle.gb, backupPackageId: bundle.backupPackageId, backupCostPrice: bundle.backupCostPrice });
      }
      return updated;
    });
    for (const b of results) await logAudit(req.user.id, 'GIGPILOT_PACKAGE_IMPORTED', 'Bundle', b.id, { backupPackageId: b.backupPackageId, backupCostPrice: b.backupCostPrice }, req);
    res.json({ ok: true, imported: results.length, mappings: results, note: 'Customer selling prices and Notify package IDs were not changed.' });
  } catch (e) { next(e); }
});

app.get('/api/admin/suppliers/gigpilot/catalog', auth, requireAdmin, async (_req, res, next) => {
  try {
    await loadRuntimeSecrets();
    if (!BACKUP_READY) return res.status(409).json({ error: 'Save the GigPilot API key first.' });
    const headers = { Authorization: `Bearer ${BACKUP_API_KEY}`, Accept: 'application/json' };
    const [balanceResponse, packageResponse, ordersResponse] = await Promise.all([
      httpFetch(`${BACKUP_API_BASE}/balance`, { headers }),
      httpFetch(`${BACKUP_API_BASE}/packages`, { headers }),
      httpFetch(`${BACKUP_API_BASE}/orders?page=1&per_page=20`, { headers })
    ]);
    const balanceJson = await balanceResponse.json().catch(() => null), packageJson = await packageResponse.json().catch(() => null), ordersJson = await ordersResponse.json().catch(() => null);
    if (!balanceResponse.ok || !balanceJson?.data) return res.status(502).json({ error: balanceJson?.error?.message || 'Could not retrieve GigPilot balance.' });
    if (!packageResponse.ok || !packageJson?.data) return res.status(502).json({ error: packageJson?.error?.message || 'Could not retrieve GigPilot packages.' });
    const normalizedPackages = normalizeGigPilotPackageRows(packageJson.data);
    res.json({ balance: balanceJson.data, packages: packageJson.data, normalizedPackages, parseWarnings: describeGigPilotParse(packageJson.data, normalizedPackages), orders: ordersResponse.ok ? (ordersJson?.data || []) : [], ordersAvailable: ordersResponse.ok });
  } catch (e) { next(e); }
});

// ---- Supplier explorer: connect any supplier website with its API key, fetch packages, map them to bundles ----
const explorerLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many supplier checks. Please wait a few minutes.' } });
const supplierNameSchema = z.string().trim().min(2).max(40).regex(/^[A-Za-z0-9][A-Za-z0-9 ._-]*$/, 'Use letters, numbers, spaces, dots, dashes or underscores.');

app.post('/api/admin/suppliers/explorer/fetch', explorerLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const body = z.object({
      supplierName: supplierNameSchema,
      baseUrl: z.string().trim().min(8).max(300),
      packagesPath: z.string().trim().max(120).default('/packages'),
      authScheme: z.enum(['bearer', 'x-api-key', 'custom']).default('bearer'),
      authHeader: z.string().trim().max(40).optional(),
      apiKey: z.string().min(8).max(500),
      password: z.string().min(1).max(200)
    }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: body.error.issues[0]?.message || 'Check the supplier details and try again.' });
    if (!(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    const name = body.data.supplierName;
    if (/^(notify|gigpilot)$/i.test(name)) return res.status(400).json({ error: `Use the ${name} section above for ${name}. Choose another name here.` });
    let result;
    try {
      result = await safeGetJson({ baseUrl: body.data.baseUrl, path: body.data.packagesPath || '/packages', headers: buildAuthHeaders(body.data.authScheme, body.data.authHeader, body.data.apiKey) });
    } catch (error) {
      if (error instanceof SafeFetchError) return res.status(400).json({ error: error.message });
      throw error;
    }
    if (result.status >= 400) return res.status(502).json({ error: `${name} answered with an error (HTTP ${result.status}). Check the API key and the packages path.` });
    const normalizedPackages = normalizeGigPilotPackageRows(result.json).slice(0, 2000).map(({ raw, ...rest }) => rest);
    let host = ''; try { host = new URL(body.data.baseUrl).hostname; } catch { /* validated above */ }
    await logAudit(req.user.id, 'SUPPLIER_EXPLORER_FETCH', 'Supplier', null, { supplier: name, host, packages: normalizedPackages.length }, req);
    res.json({ supplier: name, host, count: normalizedPackages.length, normalizedPackages, parseWarnings: describeGigPilotParse(result.json, normalizedPackages, name) });
  } catch (error) { next(error); }
});

app.post('/api/admin/suppliers/explorer/import', explorerLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const body = z.object({
      supplier: supplierNameSchema,
      mappings: z.array(z.object({
        bundleId: z.string().uuid(),
        packageId: z.string().trim().min(1).max(120),
        packageNetwork: z.string().trim().max(30).nullable().optional(),
        packageGb: z.number().positive().max(100000).nullable().optional(),
        costPrice: z.number().nonnegative().max(100000)
      })).min(1).max(500)
    }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose at least one bundle and enter a package ID and cost for each.' });
    if (/^(notify|gigpilot)$/i.test(body.data.supplier)) return res.status(400).json({ error: 'Use the Notify or GigPilot section for those suppliers.' });
    const ids = [...new Set(body.data.mappings.map(m => m.bundleId))];
    if (ids.length !== body.data.mappings.length) return res.status(400).json({ error: 'A bundle was selected more than once.' });
    const bundles = await prisma.bundle.findMany({ where: { id: { in: ids } }, select: { id: true, network: true, gb: true } });
    const byId = new Map(bundles.map(b => [b.id, b]));
    for (const m of body.data.mappings) {
      const bundle = byId.get(m.bundleId);
      if (!bundle) return res.status(404).json({ error: 'One of the selected bundles no longer exists. Reload and try again.' });
      if (m.packageNetwork && m.packageNetwork !== bundle.network) return res.status(409).json({ error: `Package ${m.packageId} is for ${m.packageNetwork}, not ${bundle.network}. No mappings were changed.` });
      if (m.packageGb != null && Math.abs(m.packageGb - Number(bundle.gb)) > 0.0001) return res.status(409).json({ error: `Package ${m.packageId} is ${m.packageGb}GB but the bundle is ${Number(bundle.gb)}GB. No mappings were changed.` });
    }
    await prisma.$transaction(body.data.mappings.map(m => prisma.supplierPackageMap.upsert({
      where: { supplier_bundleId: { supplier: body.data.supplier, bundleId: m.bundleId } },
      create: { supplier: body.data.supplier, bundleId: m.bundleId, packageId: m.packageId, costPrice: m.costPrice },
      update: { packageId: m.packageId, costPrice: m.costPrice }
    })));
    await logAudit(req.user.id, 'SUPPLIER_EXPLORER_IMPORT', 'Supplier', null, { supplier: body.data.supplier, mappings: body.data.mappings.length }, req);
    res.json({ imported: body.data.mappings.length, supplier: body.data.supplier });
  } catch (error) { next(error); }
});

app.get('/api/admin/suppliers/explorer/comparison', auth, requireAdmin, async (_req, res, next) => {
  try {
    const [bundles, maps] = await Promise.all([
      prisma.bundle.findMany({ where: { active: true }, orderBy: [{ network: 'asc' }, { gb: 'asc' }], select: { id: true, network: true, gb: true, price: true, costPrice: true, backupCostPrice: true } }),
      prisma.supplierPackageMap.findMany({ select: { bundleId: true, supplier: true, costPrice: true, packageId: true } })
    ]);
    res.json(buildCostComparison(bundles, maps));
  } catch (error) { next(error); }
});

app.get('/api/admin/suppliers/status', auth, requireAdmin, async (_req, res, next) => {
  try {
    const since = new Date(Date.now() - 7 * 86400000);
    const [held, withBackup, withoutBackup, missingBackupBundles, gigpilotOrders] = await Promise.all([
      prisma.order.findMany({ where: HELD_ORDER_WHERE(), orderBy: { updatedAt: 'asc' }, take: 50, select: { id: true, network: true, gb: true, phone: true, deliveryRoute: true, lastDeliveryError: true, updatedAt: true } }),
      prisma.bundle.count({ where: { active: true, backupPackageId: { not: null }, backupCostPrice: { not: null } } }),
      prisma.bundle.count({ where: { active: true, OR: [{ backupPackageId: null }, { backupCostPrice: null }] } }),
      prisma.bundle.findMany({ where: { active: true, OR: [{ backupPackageId: null }, { backupCostPrice: null }] }, orderBy: [{ network: 'asc' }, { gb: 'asc' }], select: { id: true, network: true, gb: true, price: true, notifyPackageId: true, backupPackageId: true, backupCostPrice: true, outOfStock: true, updatedAt: true } }),
      prisma.auditLog.count({ where: { action: 'SUPPLIER_MANUAL_BACKUP_ORDER', createdAt: { gte: since } } })
    ]);
    const view = (route, configured) => ({ configured, health: configured ? supplierBreakers[route].state() : 'not configured', consecutiveFailures: supplierBreakers[route].failures, lastError: supplierBreakers[route].lastError || null, statusLookup: Boolean(route === 'primary' ? NOTIFY_STATUS_PATH : BACKUP_STATUS_PATH) });
    const sellable = await prisma.bundle.findMany({ where: { active: true }, select: { network: true, gb: true, price: true, costPrice: true, backupCostPrice: true } });
    const belowCost = findBelowCostBundles(sellable, ACTIVE_DATA_SUPPLIER);
    const origin = String(process.env.APP_ORIGIN || '');
    const checklist = [
      { label: 'Notify primary credentials', ok: Boolean(NOTIFY_API_KEY), detail: NOTIFY_API_KEY ? `Notify mode: ${NOTIFY_MODE}` : `Add a valid ${NOTIFY_MODE} key if you want to use Notify.` },
      { label: 'Selected supplier credentials', ok: ACTIVE_DATA_SUPPLIER === 'primary' ? Boolean(NOTIFY_API_KEY) : BACKUP_READY, detail: ACTIVE_DATA_SUPPLIER === 'primary' ? 'Notify is selected.' : (BACKUP_READY ? 'GigPilot is selected and configured.' : 'GigPilot is selected but its API key is missing.') },
      { label: 'Running in live mode', ok: NOTIFY_MODE === 'live', detail: NOTIFY_MODE === 'live' ? 'Live orders are real.' : 'Still in sandbox. Switch NOTIFY_MODE to live only after a successful sandbox purchase.' },
      { label: 'Public https address (APP_ORIGIN)', ok: origin.startsWith('https://'), detail: origin.startsWith('https://') ? origin : 'Set APP_ORIGIN so suppliers can send callbacks.' },
      { label: 'GigPilot API configured', ok: Boolean(BACKUP_API_BASE && BACKUP_API_KEY), detail: BACKUP_READY ? `GigPilot endpoint configured (${BACKUP_API_BASE}); credentials are set.` : 'Add the GigPilot API key in the secure key manager.' },
      { label: 'Manual supplier selection', ok: true, detail: `New data orders are currently assigned to ${ACTIVE_DATA_SUPPLIER === 'primary' ? 'Notify' : 'GigPilot'}. Automatic switching is disabled.` },
      { label: 'GigPilot webhook verification', ok: !BACKUP_READY || Boolean(BACKUP_WEBHOOK_SECRET), detail: !BACKUP_READY ? 'Set the GigPilot API key first.' : BACKUP_WEBHOOK_SECRET ? 'Timestamped HMAC-SHA256 verification is enabled.' : 'Add the webhook signing secret if GigPilot callbacks are enabled; order lookup remains available.' },
      { label: 'Every active bundle has a GigPilot package ID and cost', ok: withoutBackup === 0, detail: withoutBackup === 0 ? 'All active bundles have a GigPilot mapping and cost snapshot value.' : `${withoutBackup} active bundle(s) need a package ID and/or actual supplier cost before GigPilot can be selected.` },
      { label: 'Selling prices cover supplier cost', ok: belowCost.length === 0, detail: belowCost.length === 0 ? 'No active bundle sells below the selected supplier\'s cost.' : `${belowCost.length} bundle(s) sell below cost and lose money on every order: ${belowCost.slice(0, 6).map(b => `${b.network} ${b.gb}GB (sell ${b.price.toFixed(2)}, cost ${b.cost.toFixed(2)})`).join('; ')}${belowCost.length > 6 ? '…' : ''}. Raise these prices in Products.` },
      { label: 'Supplier status lookup', ok: Boolean(NOTIFY_STATUS_PATH) && (!BACKUP_READY || Boolean(BACKUP_STATUS_PATH)), detail: NOTIFY_STATUS_PATH ? (BACKUP_READY && !BACKUP_STATUS_PATH ? 'Set for Notify only.' : 'Held orders can resolve themselves.') : 'Not set. Held orders will need a manual decision.' },
      { label: 'No orders waiting for a decision', ok: held.length === 0, detail: held.length ? `${held.length} order(s) on hold, see below.` : 'Nothing on hold.' }
    ];
    res.json({
      checklist,
      primary: view('primary', Boolean(NOTIFY_API_KEY)),
      backup: { ...view('backup', BACKUP_READY), name: 'GigPilot', baseUrl: BACKUP_API_BASE, callbackConfigured: Boolean(BACKUP_WEBHOOK_SECRET), callbackUrl: `${String(process.env.APP_ORIGIN || '').replace(/\/$/, '')}/api/backup/order-callback` },
      failoverEnabled: false, belowCostBundles: belowCost, activeSupplier: ACTIVE_DATA_SUPPLIER, bundlesWithBackup: withBackup, bundlesWithoutBackup: withoutBackup, missingBackupBundles: missingBackupBundles.map(b => ({ ...b, gb: Number(b.gb), price: Number(b.price) })), gigpilotOrdersLast7Days: gigpilotOrders,
      heldOrders: held.map(o => ({ id: o.id, network: o.network, gb: Number(o.gb), phone: maskPhone(o.phone), route: o.deliveryRoute, reason: o.lastDeliveryError, since: o.updatedAt }))
    });
  } catch (e) { next(e); }
});
app.post('/api/admin/orders/:id/reconcile', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = z.object({ action: z.enum(['retry', 'delivered', 'link']), reference: z.string().trim().min(3).max(150).optional(), route: z.enum(['primary', 'backup']).optional() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose a valid action.' });
    const order = await prisma.order.findFirst({ where: { id: req.params.id, ...HELD_ORDER_WHERE() } });
    if (!order) return res.status(409).json({ error: 'This order is not waiting for reconciliation any more.' });
    const { action, reference, route } = body.data;
    if (action === 'retry') {
      // Staff confirmed in the supplier dashboard that NO order exists. The same idempotency key is reused.
      await prisma.order.updateMany({ where: { id: order.id, providerOrderReference: null, deliveredAt: null, deliveryStatus: 'Queued' }, data: { deliveryStatus: 'Retrying', deliveryLockedUntil: null, lastDeliveryError: 'Released by an administrator after checking the supplier.' } });
    } else if (action === 'link') {
      if (!reference) return res.status(400).json({ error: 'Enter the supplier reference.' });
      const r = route || order.deliveryRoute || 'primary';
      await prisma.order.updateMany({ where: { id: order.id, providerOrderReference: null, deliveredAt: null }, data: { providerOrderReference: reference, deliveryProvider: SUPPLIER_LABEL[r], deliveryRoute: r, status: 'Processing', deliveryStatus: 'Processing', deliveryLockedUntil: null, lastDeliveryError: null } });
    } else {
      await prisma.order.updateMany({ where: { id: order.id, deliveredAt: null }, data: { deliveryStatus: 'Processing', status: 'Processing', deliveryLockedUntil: null } });
      await finalizeDelivery({ ...order, deliveryStatus: 'Processing' }, 'Manual reconciliation', Math.max(1, order.deliveryAttempts || 1));
    }
    await logAudit(req.user.id, 'ORDER_RECONCILED', 'Order', order.id, { action, reference: reference || null, route: route || null }, req);
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.get('/api/admin/notify/status', auth, requireAdmin, async (_req, res, next) => {
  try {
    const inFlight = { paymentStatus: 'Paid', deliveredAt: null, deliveryStatus: 'Processing', providerOrderReference: { not: null } };
    const [awaiting, oldest, last, mapped, unmapped] = await Promise.all([
      prisma.order.count({ where: inFlight }),
      prisma.order.aggregate({ where: inFlight, _min: { createdAt: true } }),
      prisma.auditLog.findFirst({ where: { action: 'NOTIFY_WEBHOOK_RECEIVED' }, orderBy: { createdAt: 'desc' }, select: { createdAt: true } }),
      prisma.bundle.count({ where: { active: true, notifyPackageId: { not: null } } }),
      prisma.bundle.count({ where: { active: true, notifyPackageId: null } })
    ]);
    const url = notifyWebhookUrl();
    res.json({
      configured: Boolean(NOTIFY_API_KEY), mode: NOTIFY_MODE, sandboxConfigured: NOTIFY_SANDBOX_API_KEY.startsWith('nd_test_'), liveConfigured: NOTIFY_LIVE_API_KEY.startsWith('nd_live_'), webhookUrl: url,
      // Evidence that the live link works: a recent callback, nothing stuck, every sellable bundle mapped to a Notify package.
      webhookUrlIsPublic: /^https:\/\//.test(url) && !/localhost|127\.0\.0\.1/.test(url),
      awaitingCallback: awaiting, oldestAwaitingMinutes: oldest._min.createdAt ? Math.round((Date.now() - oldest._min.createdAt.getTime()) / 60000) : 0,
      lastCallbackAt: last?.createdAt?.toISOString() || null, bundlesMapped: mapped, bundlesUnmapped: unmapped
    });
  } catch (error) { next(error); }
});
app.get('/api/admin/notify/plans', auth, requireAdmin, async (req, res) => {
  try {
    if (!NOTIFY_API_KEY) return res.status(503).json({ error: 'Set the correct NOTIFY_SANDBOX_API_KEY or NOTIFY_LIVE_API_KEY and NOTIFY_MODE in Render Environment first.' });
    const network = String(req.query.network || '').toLowerCase();
    if (network && !['mtn', 'telecel', 'at'].includes(network)) return res.status(400).json({ error: 'Network must be mtn, telecel or at.' });
    const url = new URL(`${NOTIFY_API_BASE}/plans`); if (network) url.searchParams.set('network', network);
    const r = await httpFetch(url, { headers: { 'x-api-key': NOTIFY_API_KEY, Accept: 'application/json' } });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) return res.status(502).json({ error: data.message || `Notify plans request failed (HTTP ${r.status}).` });
    const rawPlans = data.data || data.plans || data; const plans = Array.isArray(rawPlans) ? rawPlans : Array.isArray(rawPlans?.plans) ? rawPlans.plans : rawPlans?.package_id ? [rawPlans] : []; res.json({ plans, mode: data.mode || NOTIFY_MODE });
  } catch (error) { res.status(502).json({ error: `Could not reach Notify API: ${String(error.message || error).slice(0, 200)}` }); }
});
app.get('/api/admin/notify/coverage', auth, requireAdmin, async (_req, res, next) => {
  try {
    if (!NOTIFY_API_KEY) return res.status(503).json({ error: `No valid Notify key is set for ${NOTIFY_MODE} mode, so nothing can be checked.` });
    let body;
    try {
      const r = await httpFetch(`${NOTIFY_API_BASE}/plans`, { headers: { 'x-api-key': NOTIFY_API_KEY, Accept: 'application/json' } });
      body = await r.json().catch(() => ({}));
      if (!r.ok) return res.status(502).json({ error: String(body?.message || body?.error || `Notify answered HTTP ${r.status}.`).slice(0, 200) });
    } catch (error) { return res.status(502).json({ error: `Could not reach Notify: ${String(error?.message || error).slice(0, 160)}` }); }
    const plans = normalisePlans(body);
    if (!plans.length) return res.status(502).json({ error: 'Notify returned no recognisable data plans, so nothing was compared.' });
    const [bundles, wallet, svcRows, withoutBackup] = await Promise.all([
      prisma.bundle.findMany({ select: { network: true, gb: true, price: true, costPrice: true, active: true, notifyPackageId: true } }),
      fetchNotifyWallet(), serviceRowMap(), prisma.bundle.count({ where: { active: true, backupPackageId: null } })
    ]);
    const states = Object.fromEntries(SERVICE_KINDS.map(k => [k, serviceLevelState(k, svcRows)]));
    res.json({
      mode: NOTIFY_MODE, keyLast4: last4(NOTIFY_API_KEY), checkedAt: new Date().toISOString(),
      bundles: checkBundles(bundles, plans), services: serviceCoverage(states),
      wallet: { ...wallet, advice: walletAdvice(wallet.balance, bundles, plans) },
      backup: { ready: BACKUP_READY, activeBundlesWithoutBackupId: withoutBackup }
    });
  } catch (error) { next(error); }
});
app.post('/api/admin/notify/webhook/configure', auth, requireAdmin, requireSuperAdmin, async (_req, res) => {
  try {
    if (!NOTIFY_API_KEY) return res.status(503).json({ error: 'Set the correct NOTIFY_SANDBOX_API_KEY or NOTIFY_LIVE_API_KEY and NOTIFY_MODE in Render Environment first.' });
    const webhook_url = notifyWebhookUrl();
    if (!webhook_url.startsWith('https://')) return res.status(400).json({ error: 'APP_ORIGIN must be the final HTTPS website URL before configuring webhooks.' });
    const r = await httpFetch(`${NOTIFY_API_BASE}/webhook-url`, { method: 'POST', headers: { 'x-api-key': NOTIFY_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ webhook_url }) });
    const data = await r.json().catch(() => ({}));
    if (!r.ok || data.status !== 'success') return res.status(502).json({ error: data.message || `Notify rejected webhook configuration (HTTP ${r.status}).` });
    await logAudit(_req.user.id, 'NOTIFY_WEBHOOK_CONFIGURED', 'Integration', 'notify', { webhook_url }, _req);
    res.json({ ok: true, webhookUrl: webhook_url, message: data.message || 'Webhook URL configured.' });
  } catch (error) { res.status(502).json({ error: `Could not configure Notify webhook: ${String(error.message || error).slice(0, 200)}` }); }
});
app.post('/api/admin/notify/webhook/test', auth, requireAdmin, requireSuperAdmin, async (_req, res) => {
  try {
    if (!NOTIFY_API_KEY) return res.status(503).json({ error: 'Set the correct NOTIFY_SANDBOX_API_KEY or NOTIFY_LIVE_API_KEY and NOTIFY_MODE in Render Environment first.' });
    const webhook_url = notifyWebhookUrl();
    if (!webhook_url.startsWith('https://')) return res.status(400).json({ error: 'APP_ORIGIN must be the final HTTPS website URL before testing webhooks.' });
    const r = await httpFetch(`${NOTIFY_API_BASE}/test-webhook`, { method: 'POST', headers: { 'x-api-key': NOTIFY_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ webhook_url }) });
    const data = await r.json().catch(() => ({}));
    if (!r.ok || data.status !== 'success') return res.status(502).json({ error: data.message || `Notify webhook test failed (HTTP ${r.status}).`, details: data });
    await logAudit(_req.user.id, 'NOTIFY_WEBHOOK_TESTED', 'Integration', 'notify', { webhook_url, http_status: data.http_status, response_time: data.response_time }, _req);
    res.json({ ok: true, result: data });
  } catch (error) { res.status(502).json({ error: `Could not test Notify webhook: ${String(error.message || error).slice(0, 200)}` }); }
});

// Privacy-conscious first-party analytics: records page path, session identifier and optional signed-in account only. No IP address or device fingerprint is stored.
app.post('/api/analytics/visit', visitorAnalyticsLimiter, async (req, res, next) => {
  try {
    const parsed = z.object({ visitorId: z.string().trim().min(12).max(64).regex(/^[A-Za-z0-9_-]+$/), page: z.string().trim().min(1).max(150), referrer: z.string().trim().max(300).optional().nullable() }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid analytics event.' });
    const page = parsed.data.page.replace(/[?#].*$/, '').replace(/[^a-zA-Z0-9/_-]/g, '').slice(0, 150) || '/';
    let userId = null;
    const payload = await getActiveSessionPayload(req);
    if (payload?.sub) {
      const visitorUser = await prisma.user.findUnique({ where: { id: payload.sub }, select: { id: true, role: true, mfaEnabledAt: true } });
      if (visitorUser && (visitorUser.role !== 'admin' || (payload.mfa === true && adminMfaApplies()))) userId = visitorUser.id;
    }
    let referrer = null;
    if (parsed.data.referrer) { try { referrer = new URL(parsed.data.referrer).origin.slice(0, 300); } catch { /* not a valid URL, ignore */ } }
    await prisma.visitorEvent.create({ data: { visitorId: parsed.data.visitorId, userId, page, referrer } });
    if (Date.now() - lastVisitorCleanupAt > 24 * 60 * 60 * 1000) { lastVisitorCleanupAt = Date.now(); prisma.visitorEvent.deleteMany({ where: { createdAt: { lt: new Date(Date.now() - 90 * 24 * 60 * 60 * 1000) } } }).catch(() => {}); }
    res.status(202).json({ ok: true });
  } catch (error) { next(error); }
});

app.get('/api/settings', async (_req, res, next) => {
  try {
    // Shared for a few seconds: every visitor asks for this on the first page load, and it is cleared the moment settings are published.
    const view = await publicSettingsCache.get(async () => { const s = await getSettings(); return { name: s.name, phone: s.phone, announcement: s.announcement, content: s.content || {} }; });
    res.json({ settings: view });
  } catch (error) { next(error); }
});

app.get('/api/admin/settings', auth, requireAdmin, async (_req, res, next) => {
  try {
    const settings = await getSettings();
    res.json({ settings: { name: settings.name, phone: settings.phone, announcement: settings.announcement, content: settings.content || {} }, maintenanceEnv: maintenanceFromEnv(process.env.MAINTENANCE_MODE) });
  } catch (error) { next(error); }
});

const settingsView = settings => ({ name: settings.name, phone: settings.phone, announcement: settings.announcement, content: settings.content || {} });

/** Publish website settings. Used directly by the Super Admin and by the approval of an Admin's request. */
async function applyWebsiteSettings(data, actorId, req) {
  const before = await getSettings();
  const settings = await prisma.setting.upsert({ where: { id: 1 }, update: data, create: { id: 1, ...data } });
  const changed = {};
  for (const key of ['name','phone','announcement','content']) if (JSON.stringify(before?.[key] ?? null) !== JSON.stringify(settings?.[key] ?? null)) changed[key] = { before: before?.[key] ?? null, after: settings?.[key] ?? null };
  if (Object.keys(changed).length) await logAudit(actorId, 'WEBSITE_SETTINGS_PUBLISHED', 'Setting', '1', changed, req);
  invalidateMaintenance();
  return settings;
}

// An Admin's website change is saved as a request and waits for the Super Admin. Nothing goes live until it is approved.
async function notifySuperAdmins(type, title, message) {
  try {
    const supers = await prisma.user.findMany({ where: { role: 'admin', adminLevel: 'super_admin', isActive: true }, select: { id: true } });
    await Promise.all(supers.map(u => notifyUser(u.id, type, title, message)));
  } catch (error) { console.error('[admin-notify]', error?.message || error); }
}
async function queueChange(req, res, { kind, targetId = null, payload, changes, label = '' }) {
  const waiting = await prisma.changeRequest.count({ where: { requestedById: req.user.id, status: 'Pending' } });
  if (waiting >= MAX_PENDING_PER_ADMIN) return res.status(429).json({ error: `You already have ${MAX_PENDING_PER_ADMIN} changes waiting for approval. Wait for the Super Admin to review them, or withdraw some.` });
  const summary = summarize(kind, changes, label);
  const row = await prisma.changeRequest.create({ data: { kind, targetId, payload, changes, summary, requestedById: req.user.id } });
  await logAudit(req.user.id, 'CHANGE_REQUESTED', 'ChangeRequest', row.id, { kind, summary }, req);
  await notifySuperAdmins('System', 'Change waiting for your approval', `${req.user.name}: ${summary}`);
  return res.status(202).json({ pending: true, changeRequest: publicChangeRequest(row, { [req.user.id]: { id: req.user.id, name: req.user.name, email: req.user.email } }), message: 'Sent to the Super Admin for approval. It is not live yet.' });
}

app.patch('/api/admin/settings', auth, requireAdmin, async (req, res, next) => {
  try {
    const parsed = settingsSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid website settings.', details: parsed.error.flatten().fieldErrors });
    if (needsApproval(req.user)) {
      const before = await getSettings();
      const changes = diffSettings(before, parsed.data);
      if (!changes.length) return res.json({ settings: settingsView(before), unchanged: true });
      return await queueChange(req, res, { kind: 'website_settings', payload: parsed.data, changes });
    }
    const settings = await applyWebsiteSettings(parsed.data, req.user.id, req);
    res.json({ settings: settingsView(settings) });
  } catch (error) { next(error); }
});

// Full PostgreSQL backups include business records. Credentials remain in hosting environment variables.
// A backup holds every customer record and a restore replaces the whole database, so both ask for the administrator's
// password again (a stolen session alone is not enough) and share a strict rate limit.
const backupLimiter = rateLimit({ ...shared('backup'), windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many backup or restore attempts. Please wait a few minutes and try again.' } });
app.post('/api/admin/backup', backupLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  let dir;
  try {
    const body = z.object({ password: z.string().min(1).max(200) }).safeParse(req.body);
    if (!body.success || !(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    if (!process.env.DATABASE_URL) return res.status(503).json({ error: 'DATABASE_URL is not configured.' });
    dir = await mkdtemp(path.join(os.tmpdir(), 'nebula-backup-'));
    const file = path.join(dir, 'nebula-data-plus.dump');
    await execFileAsync('pg_dump', ['--format=custom', '--no-owner', '--file', file, process.env.DATABASE_URL], { maxBuffer: 10 * 1024 * 1024 });
    const dump = await readFile(file);
    await logAudit(req.user.id, 'DATABASE_BACKUP_CREATED', 'Database', 'full', { bytes: dump.length }, req);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="nebula-data-plus-backup-${new Date().toISOString().slice(0,10)}.dump"`);
    res.send(dump);
  } catch (error) {
    if (error.code === 'ENOENT') return res.status(503).json({ error: 'PostgreSQL pg_dump is not installed on this hosting environment. Use your host database backup service.' });
    next(error);
  } finally { if (dir) await rm(dir, { recursive: true, force: true }).catch(() => {}); }
});
app.post('/api/admin/backup/restore', backupLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  let dir;
  try {
    const parsed = z.object({ backupBase64: z.string().min(100).max(180_000_000), confirm: z.literal('RESTORE NEBULA DATABASE'), password: z.string().min(1).max(200) }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Select a valid backup, enter the required confirmation and your password.' });
    if (!(await confirmAdminPassword(req, parsed.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    if (!process.env.DATABASE_URL) return res.status(503).json({ error: 'DATABASE_URL is not configured.' });
    const dump = Buffer.from(parsed.data.backupBase64, 'base64');
    if (dump.length < 100 || dump.subarray(0,5).toString() !== 'PGDMP') return res.status(400).json({ error: 'This is not a valid Nebula PostgreSQL custom-format backup.' });
    dir = await mkdtemp(path.join(os.tmpdir(), 'nebula-restore-'));
    const file = path.join(dir, 'restore.dump'); await writeFile(file, dump, { mode: 0o600 });
    await execFileAsync('pg_restore', ['--clean', '--if-exists', '--no-owner', '--single-transaction', '--dbname', process.env.DATABASE_URL, file], { maxBuffer: 10 * 1024 * 1024 });
    await logAudit(req.user.id, 'DATABASE_BACKUP_RESTORED', 'Database', 'full', { bytes: dump.length }, req);
    res.json({ ok: true, message: 'Database restore completed. Sign out and sign in again if your session was affected.' });
  } catch (error) {
    if (error.code === 'ENOENT') return res.status(503).json({ error: 'PostgreSQL pg_restore is not installed on this hosting environment. Restore the dump through your database provider.' });
    next(error);
  } finally { if (dir) await rm(dir, { recursive: true, force: true }).catch(() => {}); }
});

// Refund requests are tied to a specific paid order. Guest orders require the recipient phone number.
const refundRequestSchema = z.object({ orderId: z.string().trim().min(4).max(40), phone: z.string().trim().optional().default(''), reason: z.string().trim().min(5).max(500) });
app.post('/api/refunds/request', trackLimiter, async (req, res, next) => {
  try {
    const parsed = refundRequestSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter the order ID and explain the refund reason (at least 5 characters).' });
    const orderId = parsed.data.orderId.toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 40);
    const order = await prisma.order.findUnique({ where: { id: orderId } });
    // One answer for "unknown order" and "not yours", so order references cannot be probed.
    const notFound = { error: 'We could not find that order for this account or phone number. Check the details, and log in if you paid from an account.' };
    if (!order) return res.status(404).json(notFound);
    const sessionPayload = await getActiveSessionPayload(req);
    const signedInUserId = sessionPayload?.sub || null;
    if (order.userId) {
      if (signedInUserId !== order.userId) return res.status(404).json(notFound);
    } else {
      const phone = String(parsed.data.phone || '').replace(/\D/g, '');
      if (phone.length !== 10 || phone !== order.phone) return res.status(404).json(notFound);
    }
    if (order.paymentStatus !== 'Paid') return res.status(409).json({ error: order.paymentStatus === 'Refunded' ? 'This order has already been refunded.' : 'Only confirmed paid orders can be considered for a refund.' });
    if (order.deliveredAt || order.deliveryStatus === 'Delivered' || order.status === 'Completed') return res.status(409).json({ error: 'This order is marked delivered and is not eligible for a refund under the current policy.' });
    const definitelyFailed = order.deliveryStatus === 'Failed';
    // Policy: an order that definitely failed can be reviewed at once; one that is merely unresolved must be at least 24 hours old.
    const waitedLongEnough = Date.now() - new Date(order.createdAt).getTime() >= REFUND_WAIT_HOURS * 3600 * 1000;
    if (!definitelyFailed && !waitedLongEnough) return res.status(409).json({ error: `Please allow at least ${REFUND_WAIT_HOURS} hours for processing before requesting a review, unless the order shows as failed.` });
    if (order.method === 'Wallet') return res.status(409).json({ error: 'Wallet-paid failed orders are handled through the automatic wallet refund process. Contact support if the credit is missing.' });
    const existing = await prisma.refundCase.findUnique({ where: { orderId: order.id } });
    if (existing) return res.status(409).json({ error: `A refund case already exists for this order. Current status: ${existing.status}.`, refund: { id: existing.id, status: existing.status } });
    const refund = await prisma.refundCase.create({ data: { orderId: order.id, userId: order.userId, requestedAmount: order.price, reason: parsed.data.reason, status: 'Requested', refundMethod: 'Paystack' } });
    if (order.userId) await notifyUser(order.userId, 'Payment', 'Refund request received', `Your refund request for order ${order.id} has been sent for review.`);
    await notifyAdmins('Payment', 'Refund request received', `Order ${order.id}: GH₵${Number(order.price).toFixed(2)} refund request requires review.`);
    await logAudit(order.userId, 'REFUND_REQUESTED', 'RefundCase', refund.id, { orderId: order.id, amount: Number(order.price), reason: parsed.data.reason }, req);
    res.status(201).json({ message: 'Refund request submitted for review. This does not mean the refund has been approved yet.', refund: { id: refund.id, status: refund.status, amount: Number(refund.requestedAmount), orderId: refund.orderId } });
  } catch (error) { if (isPrismaCode(error, 'P2002')) return res.status(409).json({ error: 'A refund request already exists for this order.' }); next(error); }
});

app.post('/api/refunds/status', trackLimiter, async (req, res, next) => {
  try {
    const parsed = z.object({ orderId: z.string().trim().min(4).max(40), phone: z.string().trim().optional().default('') }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter the order ID.' });
    const orderId = parsed.data.orderId.toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 40);
    const order = await prisma.order.findUnique({ where: { id: orderId } });
    const notFound = { error: 'We could not find that order for this account or phone number. Check the details, and log in if you paid from an account.' };
    if (!order) return res.status(404).json(notFound);
    const payload = await getActiveSessionPayload(req);
    if (order.userId) {
      if (payload?.sub !== order.userId) return res.status(404).json(notFound);
    } else if (String(parsed.data.phone || '').replace(/\D/g, '') !== order.phone) {
      return res.status(404).json(notFound);
    }
    const refund = await prisma.refundCase.findUnique({ where: { orderId } });
    if (!refund) return res.status(404).json({ error: 'No refund request has been recorded for this order.' });
    res.json({ refund: { id: refund.id, orderId, amount: Number(refund.requestedAmount), status: refund.status, reason: refund.reason, requestedAt: refund.requestedAt, processedAt: refund.processedAt } });
  } catch (error) { next(error); }
});

app.get('/api/admin/refunds', auth, requireAdmin, async (_req, res, next) => {
  try {
    const cases = await prisma.refundCase.findMany({ include: { order: true, user: { select: { id: true, name: true, phone: true, email: true } } }, orderBy: { requestedAt: 'desc' }, take: 500 });
    res.json({ refunds: cases.map(r => ({ id: r.id, orderId: r.orderId, customer: r.user, recipientPhone: r.order.phone, network: r.order.network, gb: Number(r.order.gb), amount: Number(r.requestedAmount), reason: r.reason, status: r.status, method: r.refundMethod, paymentReference: r.order.paymentReference, paymentStatus: r.order.paymentStatus, deliveryStatus: r.order.deliveryStatus, orderStatus: r.order.status, deliveredAt: r.order.deliveredAt, adminNote: r.adminNote, paystackRefundId: r.paystackRefundId, refundReference: r.refundReference, requestedAt: r.requestedAt, reviewedAt: r.reviewedAt, processedAt: r.processedAt })) });
  } catch (error) { next(error); }
});

const refundReviewSchema = z.object({ action: z.enum(['approve', 'reject']), note: z.string().trim().max(500).optional().default('') });
app.patch('/api/admin/refunds/:id', auth, requireAdmin, async (req, res, next) => {
  try {
    const parsed = refundReviewSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Choose approve or reject and provide a valid note.' });
    const refund = await prisma.refundCase.findUnique({ where: { id: req.params.id }, include: { order: true, user: true } });
    if (!refund) return res.status(404).json({ error: 'Refund request not found.' });
    if (parsed.data.action === 'reject') {
      if (refund.status !== 'Requested') return res.status(409).json({ error: `This refund cannot be rejected from status ${refund.status}.` });
      const updated = await prisma.refundCase.updateMany({ where: { id: refund.id, status: 'Requested' }, data: { status: 'Rejected', adminNote: parsed.data.note || 'Rejected by administrator', reviewedAt: new Date() } });
      if (updated.count !== 1) return res.status(409).json({ error: 'This refund was already reviewed.' });
      await logAudit(req.user.id, 'REFUND_REJECTED', 'RefundCase', refund.id, { orderId: refund.orderId, note: parsed.data.note }, req);
      if (refund.userId) await notifyUser(refund.userId, 'Payment', 'Refund request reviewed', `Your refund request for order ${refund.orderId} was not approved. ${parsed.data.note || 'Please contact support if you need clarification.'}`);
      return res.json({ ok: true, status: 'Rejected' });
    }
    if (refund.status !== 'Requested') return res.status(409).json({ error: `This refund is already in status ${refund.status}; it will not be submitted again.` });
    if (refund.order.paymentStatus !== 'Paid' || refund.order.deliveredAt || refund.order.deliveryStatus === 'Delivered' || refund.order.status === 'Completed') return res.status(409).json({ error: 'The order is not eligible: verify payment and confirm it has not been delivered.' });
    if (refund.order.deliveryStatus !== 'Failed') return res.status(409).json({ error: 'The order must have a final failed delivery status before a refund can be approved. Pending orders must be investigated first.' });
    if (refund.order.method === 'Wallet') return res.status(409).json({ error: 'Wallet refunds must use the wallet refund ledger, not Paystack.' });
    if (refund.order.method !== 'Paystack' || refund.order.paymentProvider !== 'Paystack') return res.status(409).json({ error: 'This order was not paid through Paystack. No refund was submitted. Process it through the original payment channel and record the action in your payment provider records.' });
    if (!PAYSTACK_SECRET_KEY || !refund.order.paymentReference) return res.status(503).json({ error: 'Paystack is not configured or the original payment reference is missing. No refund was submitted.' });
    if (await moneyOutGuard(req, res, { kind: 'refund', amount: Number(refund.requestedAmount), subjectId: refund.userId, targetId: refund.id })) return;
    const claimed = await prisma.refundCase.updateMany({ where: { id: refund.id, status: 'Requested' }, data: { status: 'Submitting', reviewedAt: new Date(), adminNote: parsed.data.note || 'Approved for Paystack refund' } });
    if (claimed.count !== 1) return res.status(409).json({ error: 'This refund is already being reviewed.' });
    let response;
    try {
      response = await httpFetch('https://api.paystack.co/refund', { method: 'POST', headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ transaction: refund.order.paymentReference, customer_note: `Refund for Nebula Data Plus order ${refund.orderId}`, merchant_note: `Approved by admin ${req.user.id}. ${parsed.data.note || ''}`.slice(0, 500) }) });
    } catch (error) {
      await prisma.refundCase.update({ where: { id: refund.id }, data: { status: 'SubmissionUnknown', adminNote: `Paystack response was not received. Check Paystack dashboard before retrying. ${String(error.message || error).slice(0, 300)}` } });
      await logAudit(req.user.id, 'REFUND_SUBMISSION_UNKNOWN', 'RefundCase', refund.id, { orderId: refund.orderId }, req);
      return res.status(502).json({ error: 'Paystack did not return a clear response. The request is marked for manual reconciliation. Do not submit it again until you check Paystack.' });
    }
    const body = await response.json().catch(() => ({}));
    if (!response.ok || !body?.status || !body?.data) {
      await prisma.refundCase.update({ where: { id: refund.id }, data: { status: 'Failed', adminNote: `Paystack rejected the refund request: ${String(body?.message || `HTTP ${response.status}`).slice(0, 350)}` } });
      await logAudit(req.user.id, 'REFUND_SUBMISSION_FAILED', 'RefundCase', refund.id, { orderId: refund.orderId, httpStatus: response.status, message: body?.message }, req);
      return res.status(502).json({ error: `Paystack did not accept the refund: ${body?.message || `HTTP ${response.status}`}` });
    }
    const providerStatus = String(body.data.status || 'pending').toLowerCase();
    const mapped = providerStatus === 'processed' ? 'Completed' : providerStatus === 'failed' ? 'Failed' : providerStatus === 'needs-attention' ? 'NeedsAttention' : 'Processing';
    await prisma.$transaction(async tx => {
      await tx.refundCase.update({ where: { id: refund.id }, data: { status: mapped, paystackRefundId: Number(body.data.id) || null, refundReference: refund.order.paymentReference, adminNote: parsed.data.note || null, ...(mapped === 'Completed' ? { processedAt: new Date() } : {}) } });
      if (mapped === 'Completed') await tx.order.update({ where: { id: refund.orderId }, data: { paymentStatus: 'Refunded' } });
    });
    await logAudit(req.user.id, 'REFUND_APPROVED', 'RefundCase', refund.id, { orderId: refund.orderId, amount: Number(refund.requestedAmount), paystackRefundId: body.data.id, providerStatus }, req);
    if (mapped === 'Completed' && refund.userId) await notifyUser(refund.userId, 'Payment', 'Refund processed', `The refund for order ${refund.orderId} has been processed by Paystack.`);
    res.json({ ok: true, status: mapped, paystackStatus: providerStatus, message: mapped === 'Completed' ? 'Paystack reports the refund as processed.' : 'Refund submitted to Paystack. The final status will update through the Paystack webhook.' });
  } catch (error) { next(error); }
});

// Capped so the admin panel keeps working as the orders table grows. `total` is always the true count.
app.get('/api/admin/mfa', auth, requireAdmin, async (req, res, next) => {
  try {
    const remaining = req.user.mfaEnabledAt ? await prisma.mfaRecoveryCode.count({ where: { userId: req.user.id, usedAt: null } }) : 0;
    res.json({ enabled: Boolean(req.user.mfaEnabledAt), enabledAt: req.user.mfaEnabledAt, recoveryCodesRemaining: remaining, required: ADMIN_MFA_REQUIRED });
  } catch (error) { next(error); }
});

// Replace all recovery codes. Needs a fresh authenticator code (a recovery code is not accepted here).
app.post('/api/admin/mfa/recovery-codes', mfaLimiter, auth, requireAdmin, async (req, res, next) => {
  try {
    if (!req.user.mfaEnabledAt || !req.user.mfaSecretEnc) return res.status(409).json({ error: 'Two-factor authentication is not enabled on this account.' });
    const parsed = mfaCodeSchema.safeParse(req.body);
    if (!parsed.success || looksLikeRecoveryCode(parsed.data.code)) return res.status(400).json({ error: 'Enter the 6-digit code from your authenticator app.' });
    if (req.user.mfaLockedUntil && req.user.mfaLockedUntil > new Date()) return res.status(423).json({ error: lockMessage(req.user), code: 'MFA_LOCKED' });
    if (!(await consumeTotp(req.user, parsed.data.code))) {
      const locked = await registerMfaFailure(req.user, req, 'regenerate');
      return res.status(locked ? 423 : 401).json({ error: locked ? `Too many incorrect codes. This account is locked for ${MFA_LOCK_MINUTES} minutes.` : 'That code is not valid.', code: locked ? 'MFA_LOCKED' : 'MFA_INVALID' });
    }
    const recoveryCodes = generateRecoveryCodes();
    await prisma.$transaction(async tx => {
      await tx.mfaRecoveryCode.deleteMany({ where: { userId: req.user.id } });
      await tx.mfaRecoveryCode.createMany({ data: recoveryCodes.map(code => ({ userId: req.user.id, codeHash: hashRecoveryCode(code, MFA_RECOVERY_PEPPER) })) });
    });
    await logAudit(req.user.id, 'ADMIN_MFA_RECOVERY_REGENERATED', 'User', req.user.id, null, req);
    res.json({ recoveryCodes });
  } catch (error) { next(error); }
});

function listAdminOrders(defaultLimit, maxLimit) {
  return async (req, res, next) => {
    try {
      const requested = Number(req.query.limit);
      const take = Math.min(Number.isFinite(requested) && requested > 0 ? Math.floor(requested) : defaultLimit, maxLimit);
      const [total, orders] = await Promise.all([
        prisma.order.count(),
        prisma.order.findMany({ orderBy: { createdAt: 'desc' }, take })
      ]);
      res.json({ orders: orders.map(adminOrder), total, truncated: total > orders.length });
    } catch (error) { next(error); }
  };
}
app.get('/api/admin/orders/export', auth, requireAdmin, listAdminOrders(5000, 20000));
app.get('/api/admin/orders', auth, requireAdmin, listAdminOrders(2000, 5000));

// Public catalogue and business APIs.
// Public catalogue: publicBundle() is an explicit allow-list. Never return the raw row: it contains costPrice (your margin).
app.get('/api/bundles', generalLimiter, async (req, res, next) => {
  try {
    // The list is shared for a few seconds (cleared on every bundle change here). Prices at checkout are always read from the database.
    const bundles = await publicBundlesCache.get(() => prisma.bundle.findMany({ where: { active: true }, orderBy: [{ network: 'asc' }, { sortOrder: 'asc' }, { gb: 'asc' }] }));
    let isAgent = false;
    const payload = await getActiveSessionPayload(req);
    if (payload?.sub) { const u = await prisma.user.findUnique({ where: { id: payload.sub }, select: { role: true, isAgent: true } }); isAgent = u?.role === 'customer' && Boolean(u.isAgent); }
    res.json({ bundles: bundles.map(b => publicBundle(b, isAgent)), agentPricing: isAgent });
  } catch (e) { next(e); }
});

app.get('/api/wallet', auth, requireCustomer, async (req, res, next) => {
  try { const user = await prisma.user.findUnique({ where: { id: req.user.id }, select: { walletBalance: true, loyaltyPoints: true, referralCode: true } }); const txns = await prisma.walletTransaction.findMany({ where: { userId: req.user.id }, orderBy: { createdAt: 'desc' }, take: 30 }); res.json({ balance: Number(user.walletBalance), loyaltyPoints: user.loyaltyPoints, referralCode: user.referralCode, transactions: txns.map(t => ({ ...t, amount: Number(t.amount) })) }); } catch (e) { next(e); }
});

app.post('/api/wallet/initialize', walletLimiter, auth, requireCustomer, async (req, res, next) => {
  try {
    if (!PAYSTACK_SECRET_KEY) return res.status(503).json({ error: 'Paystack is not configured.' });
    const rawAmount = Number(req.body?.amount);
    if (!Number.isFinite(rawAmount) || rawAmount < 1 || rawAmount > 5000) return res.status(400).json({ error: 'Wallet amount must be between GH₵1 and GH₵5,000.' });
    const amount = Number(rawAmount.toFixed(2));
    const suppliedKey = scopedIdempotencyKey(req.user.id, req.get('Idempotency-Key'));
    const fallbackBucket = Math.floor(Date.now() / 30000);
    const fallbackKey = `wallet:${req.user.id}:${crypto.createHash('sha256').update(`${amount}:${fallbackBucket}`).digest('hex').slice(0, 40)}`;
    const clientIdempotencyKey = suppliedKey || fallbackKey;

    // Reuse any unresolved top-up of the same amount. This also protects customers
    // whose browser timed out and retried after the short client idempotency window.
    let funding;
    try {
      funding = await prisma.$transaction(async tx => {
        // Serialize same-account, same-amount top-ups across tabs and Render instances,
        // even when the browser generated different idempotency keys.
        await tx.$queryRaw`SELECT 1 AS locked FROM (SELECT pg_advisory_xact_lock(hashtext('nebula-wallet-funding'), hashtext(${`${req.user.id}:${amount.toFixed(2)}`}))) AS wallet_funding_lock`;
        const pending = await tx.walletFundingIntent.findFirst({
          where: { userId: req.user.id, amount, status: 'Pending' },
          orderBy: { createdAt: 'desc' }
        });
        if (pending) return { intent: pending, createdNow: false };
        const byKey = await tx.walletFundingIntent.findUnique({ where: { clientIdempotencyKey } });
        if (byKey) return { intent: byKey, createdNow: false };
        const created = await tx.walletFundingIntent.create({
          data: { userId: req.user.id, amount, reference: `WALLET-${crypto.randomUUID()}`, clientIdempotencyKey }
        });
        return { intent: created, createdNow: true };
      });
    } catch (error) {
      if (!isPrismaCode(error, 'P2002')) throw error;
      const existing = await prisma.walletFundingIntent.findUnique({ where: { clientIdempotencyKey } });
      if (!existing) throw error;
      funding = { intent: existing, createdNow: false };
    }
    const intent = funding.intent;
    const createdNow = funding.createdNow;
    if (intent.userId !== req.user.id || Math.round(Number(intent.amount) * 100) !== Math.round(amount * 100)) {
      return res.status(409).json({ error: 'This idempotency key has already been used for a different wallet top-up. Start a new attempt.' });
    }

    if (intent.status === 'Completed') {
      const user = await prisma.user.findUnique({ where: { id: req.user.id }, select: { walletBalance: true } });
      return res.json({ verified: true, alreadyFunded: true, reference: intent.reference, balance: Number(user.walletBalance) });
    }
    if (intent.status !== 'Pending') return res.status(409).json({ error: 'The previous wallet top-up attempt was not completed. Start a new top-up attempt.', reference: intent.reference });

    // If the previous request reached Paystack but the browser lost the response,
    // verify the SAME reference before attempting to initialize it again.
    const previous = createdNow
      ? { httpOk: false, body: { status: false, message: 'Transaction reference not found' } }
      : await paystackVerifyTransaction(intent.reference).catch(() => ({ httpOk: false, body: null }));
    const previousData = previous.body?.data;
    if (previous.httpOk && previous.body?.status && previousData?.status === 'success') {
      const previousAmount = Number(previousData.amount || 0) / 100;
      const metadataOk = previousData.metadata?.userId === req.user.id && previousData.metadata?.type === 'wallet_funding';
      if (previousData.reference === intent.reference && previousData.currency === 'GHS' && metadataOk && Math.round(previousAmount * 100) === paystackCharge(amount)) {
        const completed = await completeWalletFundingIntent({ reference: intent.reference, userId: req.user.id, amount: previousAmount });
        if (completed.credited) await notifyUser(req.user.id, 'Payment', 'Wallet funded', `GH₵${Number(intent.amount).toFixed(2)} has been added to your wallet.`);
        const user = await prisma.user.findUnique({ where: { id: req.user.id }, select: { walletBalance: true } });
        return res.json({ verified: true, alreadyFunded: true, reference: intent.reference, balance: Number(user.walletBalance) });
      }
      await notifyAdmins('Payment', 'Wallet top-up needs review', `Wallet top-up ${intent.reference} returned a successful Paystack transaction that did not match the saved amount or account.`);
      return res.status(409).json({ error: 'A payment was found but could not be matched safely. Do not pay again. Contact support.', reference: intent.reference });
    }
    if (previous.httpOk && ['pending', 'ongoing', 'processing'].includes(String(previousData?.status || '').toLowerCase())) {
      return res.status(202).json({ pending: true, reference: intent.reference, message: 'Your wallet payment is already being processed. Please wait and check your wallet balance before trying again.' });
    }
    if (previous.httpOk && ['failed', 'abandoned'].includes(String(previousData?.status || '').toLowerCase())) {
      await prisma.walletFundingIntent.updateMany({ where: { id: intent.id, status: 'Pending' }, data: { status: 'Failed' } });
      return res.status(409).json({ error: 'The previous wallet payment failed. Please start a new top-up attempt.', reference: intent.reference });
    }
    if (intent.accessCode && (!previous.httpOk || !previous.body?.status)) {
      return res.json({ reference: intent.reference, accessCode: intent.accessCode, authorizationUrl: intent.authorizationUrl, reused: true });
    }
    if (!previous.httpOk && previous.body?.status === false && previous.body?.message && !/not found|does not exist/i.test(previous.body.message)) {
      return res.status(202).json({ pending: true, reference: intent.reference, message: 'We could not safely confirm the previous payment attempt. Please wait or contact support before trying again.' });
    }

    const response = await httpFetch('https://api.paystack.co/transaction/initialize', {
      method: 'POST',
      headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: req.user.email, amount: paystackCharge(amount), currency: 'GHS', reference: intent.reference, metadata: { type: 'wallet_funding', userId: req.user.id, amount: amount.toFixed(2) }, channels: ['mobile_money'] })
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.status || !data.data?.access_code) {
      if (response.status >= 400 && response.status < 500) {
        await prisma.walletFundingIntent.updateMany({ where: { id: intent.id, status: 'Pending' }, data: { status: 'Failed' } });
        return res.status(400).json({ error: data.message || 'Paystack rejected the wallet top-up initialization. No new payment reference was created.' });
      }
      return res.status(202).json({ pending: true, reference: intent.reference, message: 'Payment setup is taking longer than expected. We kept the same reference to prevent a duplicate charge. Please retry or check your wallet shortly.' });
    }
    await prisma.walletFundingIntent.update({
      where: { id: intent.id },
      data: { accessCode: data.data.access_code, authorizationUrl: data.data.authorization_url || null }
    });
    res.json({ reference: intent.reference, accessCode: data.data.access_code, authorizationUrl: data.data.authorization_url });
  } catch (error) { next(error); }
});
app.post('/api/wallet/verify', walletLimiter, auth, requireCustomer, async (req, res, next) => {
  try {
    if (!PAYSTACK_SECRET_KEY) return res.status(503).json({ error: 'Paystack is not configured.' });
    const reference = String(req.body?.reference || '').trim();
    if (!reference.startsWith('WALLET-') || reference.length > 150) return res.status(400).json({ error: 'Invalid wallet reference.' });
    const { httpOk, body } = await paystackVerifyTransaction(reference);
    const tx = body?.data;
    if (!httpOk || !body?.status || tx?.status !== 'success') return res.status(400).json({ error: 'Wallet payment not verified.' });
    if (tx.reference !== reference || tx.currency !== 'GHS' || tx.metadata?.type !== 'wallet_funding') return res.status(400).json({ error: 'Wallet payment details do not match.' });
    if (tx.metadata?.userId !== req.user.id) return res.status(403).json({ error: 'Wallet payment ownership could not be verified.' });
    const amount = Number(tx.amount || 0) / 100;
    if (!(amount > 0)) return res.status(400).json({ error: 'Wallet payment amount is invalid.' });
    const intent = await prisma.walletFundingIntent.findUnique({ where: { reference } });
    if (intent) {
      if (intent.userId !== req.user.id || paystackCharge(intent.amount) !== Math.round(amount * 100)) {
        await notifyAdmins('Payment', 'Wallet funding amount mismatch', `Paystack reference ${reference} does not match its saved wallet funding intent. No wallet credit was issued.`);
        return res.status(409).json({ error: 'The payment amount does not match the saved top-up. No wallet credit was issued. Contact support.' });
      }
      const result = await completeWalletFundingIntent({ reference, userId: req.user.id, amount });
      if (!result.matched || result.invalid) return res.status(409).json({ error: 'This wallet top-up could not be matched safely. Contact support.' });
      if (result.credited) await notifyUser(req.user.id, 'Payment', 'Wallet funded', `GH₵${amount.toFixed(2)} has been added to your Nebula Data Plus 🪐 wallet.`);
    } else {
      // A real payment that Nebula never started. Nothing is credited automatically; the Super Admin is told so it can be matched or refunded.
      await reportUnmatchedPayment({ reference, amount, userId: req.user.id });
      return res.status(409).json({ error: 'This payment was not started from a Nebula top-up, so it was not added to your wallet. Our team has been told and will sort it out with you.' });
    }
    const user = await prisma.user.findUnique({ where: { id: req.user.id }, select: { walletBalance: true } });
    res.json({ verified: true, balance: Number(user.walletBalance) });
  } catch (error) { next(error); }
});

// Transaction Recovery Portal ("Top-up not reflecting"). A signed-in customer pastes the Paystack reference of a wallet top-up
// that did not show up. We ask Paystack, and credit only a successful wallet top-up this customer started, exactly once, through the
// same saved-intent path as /api/wallet/verify. Anything else is explained, and money that cannot be matched is reported to the Super Admin.
app.post('/api/wallet/recover', recoveryLimiter, auth, requireCustomer, async (req, res, next) => {
  try {
    const reference = cleanReference(req.body?.reference);
    const reply = (outcome, ctx = {}, extra = {}) => ({ outcome, reference, ...describeOutcome(outcome, ctx), ...extra });
    if (!reference) return res.status(400).json({ error: describeOutcome('invalid_reference').message, ...reply('invalid_reference', {}, { reference: null }) });
    if (!PAYSTACK_SECRET_KEY) return res.status(503).json({ error: 'Top-up checks are not available right now.', ...reply('unavailable') });
    const lookup = await paystackVerifyTransaction(reference).catch(() => null);
    const found = classifyPaystackLookup(lookup, { reference, userId: req.user.id });
    const record = (outcome, details = {}) => logAudit(req.user.id, 'WALLET_RECOVERY_CHECK', 'WalletFundingIntent', reference.slice(0, 80), { outcome, ...details }, req);
    if (found.stage !== 'paid') {
      const outcome = found.stage;
      await record(outcome);
      return res.json(reply(outcome, found));
    }
    const amount = found.amount;
    const intent = await prisma.walletFundingIntent.findUnique({ where: { reference } });
    let outcome;
    if (!intent) {
      await reportUnmatchedPayment({ reference, amount, userId: req.user.id, note: 'The customer asked for it from the top-up recovery page.' });
      outcome = 'needs_review';
    } else if (intent.userId !== req.user.id || paystackCharge(intent.amount) !== Math.round(amount * 100)) {
      await reportUnmatchedPayment({ reference, amount, userId: req.user.id, note: 'A saved top-up exists but its account or amount does not match.' });
      outcome = 'needs_review';
    } else {
      const result = await completeWalletFundingIntent({ reference, userId: req.user.id, amount });
      if (result.credited) {
        outcome = 'credited';
        await notifyUser(req.user.id, 'Payment', 'Wallet funded', `GH₵${Number(intent.amount).toFixed(2)} has been added to your Nebula Data Plus 🪐 wallet.`);
      } else if (result.alreadyCompleted) {
        outcome = 'already_credited';
      } else {
        await reportUnmatchedPayment({ reference, amount, userId: req.user.id, note: `The saved top-up is marked ${intent.status}, so it was not credited.` });
        outcome = 'needs_review';
      }
    }
    await record(outcome, { amount });
    const user = await prisma.user.findUnique({ where: { id: req.user.id }, select: { walletBalance: true } });
    const credit = intent ? Number(intent.amount) : amount;
    res.json(reply(outcome, { amount: credit }, ['credited', 'already_credited'].includes(outcome) ? { amount: credit, balance: Number(user.walletBalance) } : {}));
  } catch (error) { next(error); }
});

// Cash value a customer has asked to redeem (pending or approved) in the rolling window, for the per-customer limit.
async function redeemedInWindow(userId, db = prisma) {
  const since = new Date(Date.now() - REDEMPTION_WINDOW_DAYS * 24 * 60 * 60 * 1000);
  const sum = await db.rewardRedemption.aggregate({ where: { userId, status: { in: ['Pending', 'Approved'] }, createdAt: { gte: since } }, _sum: { credit: true } });
  return Number(sum._sum.credit || 0);
}

app.get('/api/loyalty/rewards', auth, requireCustomer, async (req, res, next) => {
  try {
    const settings = await loadRewardSettings();
    const user = await prisma.user.findUnique({ where: { id: req.user.id }, select: { loyaltyPoints: true } });
    const points = user?.loyaltyPoints || 0;
    const allowance = redemptionAllowance(settings, await redeemedInWindow(req.user.id));
    res.json({
      points, enabled: settings.enabled, pointsPerGhs: settings.pointsPerGhs, minPoints: settings.minPoints,
      // Only present when the Super Admin has set a per-customer limit, so the page is unchanged otherwise.
      ...(allowance.limited ? { cap: allowance.cap, used: allowance.used, remaining: allowance.remaining, windowDays: REDEMPTION_WINDOW_DAYS } : {}),
      rewards: availableTiers(settings).map(r => ({ ...r, eligible: settings.enabled && points >= r.points && r.credit <= allowance.remaining, ...(allowance.limited && r.credit > allowance.remaining ? { limited: true } : {}) }))
    });
  } catch (e) { next(e); }
});

app.post('/api/loyalty/redeem', auth, requireCustomer, async (req, res, next) => {
  try {
    const settings = await loadRewardSettings(true);
    if (!settings.enabled) return res.status(403).json({ error: 'Rewards are paused right now. Your points are safe and you can redeem them when rewards resume.' });
    const points = Number(req.body.points);
    if (!Number.isInteger(points)) return res.status(400).json({ error: 'Select a valid loyalty reward.' });
    const reward = availableTiers(settings).find(r => r.points === points);
    if (!reward) return res.status(400).json({ error: 'That loyalty reward is not available.' });
    const result = await prisma.$transaction(async tx => {
      // One request at a time per customer. Without this, two clicks at the same instant both pass the "nothing pending" and the
      // monthly-limit checks below (neither can see the other yet) and both create a request.
      await tx.$queryRaw`SELECT id FROM users WHERE id = ${req.user.id}::uuid FOR UPDATE`;
      const user = await tx.user.findUnique({ where: { id: req.user.id }, select: { loyaltyPoints: true } });
      if (!user || user.loyaltyPoints < reward.points) throw Object.assign(new Error('You do not have enough loyalty points for this reward.'), { statusCode: 400 });
      const pending = await tx.rewardRedemption.findFirst({ where: { userId: req.user.id, status: 'Pending' } });
      if (pending) throw Object.assign(new Error('You already have a reward redemption request awaiting review.'), { statusCode: 409 });
      const allowance = redemptionAllowance(settings, await redeemedInWindow(req.user.id, tx));
      if (allowance.limited && reward.credit > allowance.remaining) throw Object.assign(new Error(allowance.remaining > 0 ? `This would take you over the limit of GH₵${allowance.cap.toFixed(2)} every ${REDEMPTION_WINDOW_DAYS} days. You can redeem up to GH₵${allowance.remaining.toFixed(2)} more for now.` : `You have reached the limit of GH₵${allowance.cap.toFixed(2)} every ${REDEMPTION_WINDOW_DAYS} days. Your points are safe, and you can redeem again when earlier redemptions are more than ${REDEMPTION_WINDOW_DAYS} days old.`), { statusCode: 409 });
      return tx.rewardRedemption.create({ data: { userId: req.user.id, points: reward.points, credit: reward.credit, status: 'Pending' } });
    });
    await notifyUser(req.user.id, 'Promotion', 'Reward redemption submitted', `Your request to redeem ${reward.points} points for GH₵${reward.credit.toFixed(2)} is awaiting administrator review.`);
    res.status(201).json({ ok: true, requestId: result.id, status: result.status, points: result.points, credit: Number(result.credit), message: 'Your redemption request has been sent to the administrator for review.' });
  } catch (e) { if (e?.statusCode) return res.status(e.statusCode).json({ error: e.message }); next(e); }
});

app.get('/api/loyalty/redemption-requests', auth, requireCustomer, async (req, res, next) => {
  try {
    const requests = await prisma.rewardRedemption.findMany({ where: { userId: req.user.id }, orderBy: { createdAt: 'desc' }, take: 30, select: { id: true, points: true, credit: true, status: true, customerNote: true, adminNote: true, createdAt: true, reviewedAt: true } });
    res.json({ requests: requests.map(r => ({ ...r, credit: Number(r.credit) })) });
  } catch (e) { next(e); }
});

// Record that `userId` joined through `code`. Used by signup (link or typed code) and by applying a code later.
// Never throws: a referral problem must not stop someone creating an account.
async function registerReferral({ userId, code, via }) {
  try {
    if (!validReferralCode(code)) return { ok: false, error: 'Referral code is not valid.' };
    const settings = await loadRewardSettings();
    if (!settings.referralEnabled) return { ok: false, error: 'Refer and earn is paused right now.' };
    const ref = await prisma.user.findUnique({ where: { referralCode: code }, select: { id: true, role: true, isActive: true } });
    if (!ref || ref.id === userId || ref.role !== 'customer') return { ok: false, error: 'Referral code is not valid.' };
    const { amount, campaign } = referralRewardNow(settings, await loadLiveCampaigns(), new Date());
    try {
      await prisma.$transaction([
        prisma.referral.create({ data: { referrerId: ref.id, referredId: userId, reward: 0, qualified: false, status: 'Pending', promisedReward: amount, campaignId: campaign?.id || null, via } }),
        prisma.user.update({ where: { id: userId, referredById: null }, data: { referredById: ref.id } })
      ]);
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') return { ok: false, error: 'Referral already applied.', duplicate: true };
      throw error;
    }
    // Many sign-ups under one code in an hour is how reward farming looks. Tell the Super Admin (once per hour per referrer).
    const recent = await prisma.referral.count({ where: { referrerId: ref.id, createdAt: { gte: new Date(Date.now() - 60 * 60 * 1000) } } });
    if (recent >= 5) await alertOnce(`referral-burst|${ref.id}`, 60 * 60 * 1000, { kind: 'referral-burst', severity: 'medium', status: 'Open', subjectId: ref.id, summary: `${recent} accounts signed up with one referral code in the last hour. Check for reward farming before any rewards are paid.` });
    return { ok: true, reward: amount, campaign: campaign ? { name: campaign.name } : null };
  } catch (error) { console.error('[referral] could not register:', error?.message || error); return { ok: false, error: 'Could not apply the referral code. Please try again.' }; }
}

app.get('/api/referrals', auth, requireCustomer, async (req, res, next) => {
  try {
    const [settings, campaigns, me, refs] = await Promise.all([
      loadRewardSettings(), loadLiveCampaigns(),
      prisma.user.findUnique({ where: { id: req.user.id }, select: { referralCode: true } }),
      prisma.referral.findMany({ where: { referrerId: req.user.id }, include: { referred: { select: { name: true } } }, orderBy: { createdAt: 'desc' }, take: 200 })
    ]);
    const { amount, campaign } = referralRewardNow(settings, campaigns, new Date());
    const sum = { registered: refs.length, pending: 0, qualified: 0, rewarded: 0, earned: 0, owed: 0 };
    for (const r of refs) { if (r.status === 'Pending') sum.pending++; else if (r.status === 'Qualified') { sum.qualified++; sum.owed += Number(r.reward); } else { sum.rewarded++; sum.earned += Number(r.reward); } }
    res.json({
      enabled: settings.referralEnabled, code: me.referralCode, link: referralLink(ORIGIN, me.referralCode),
      reward: amount, campaign: campaign ? { name: campaign.name, reward: Number(campaign.reward), endsAt: campaign.endsAt } : null,
      stats: { ...sum, earned: Math.round(sum.earned * 100) / 100, owed: Math.round(sum.owed * 100) / 100 },
      referrals: refs.map(r => ({ name: String(r.referred.name || '').trim().split(/\s+/)[0] || 'Customer', status: r.status, reward: Number(r.reward), promised: r.promisedReward === null ? null : Number(r.promisedReward), qualified: r.status !== 'Pending', qualifiedAt: r.qualifiedAt?.toISOString() || null, rewardedAt: r.rewardedAt?.toISOString() || null, createdAt: r.createdAt.toISOString() }))
    });
  } catch (e) { next(e); }
});

app.post('/api/referrals/apply', auth, requireCustomer, async (req, res, next) => {
  try {
    const parsed = referralSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid referral code.' });
    const existing = await prisma.referral.findUnique({ where: { referredId: req.user.id } });
    if (existing) return res.status(409).json({ error: 'Referral already applied.' });
    // A referral is for new customers. Someone who has already received data cannot attach a code afterwards to farm the reward.
    if (await prisma.order.count({ where: { userId: req.user.id, deliveredAt: { not: null } } }) > 0) return res.status(409).json({ error: 'Referral codes can only be added before your first delivered order.' });
    const result = await registerReferral({ userId: req.user.id, code: parsed.data.code, via: 'code' });
    if (!result.ok) return res.status(result.duplicate ? 409 : 400).json({ error: result.error });
    res.json({ ok: true, reward: result.reward, qualification: 'Reward is released after your first successful paid data delivery.' });
  } catch (e) { next(e); }
});

// Short, shareable link: /r/CODE sends the visitor to the sign-up page with the code already filled in.
app.get('/r/:code', (req, res) => {
  const code = String(req.params.code || '');
  res.redirect(302, validReferralCode(code) ? `/?ref=${encodeURIComponent(code)}#signup` : '/');
});

app.get('/api/notifications', auth, async (req, res, next) => { try { const ns = await prisma.notification.findMany({ where: { userId: req.user.id }, orderBy: { createdAt: 'desc' }, take: 50 }); res.json({ notifications: ns }); } catch (e) { next(e); } });
app.patch('/api/notifications/read', auth, async (req, res, next) => { try { await prisma.notification.updateMany({ where: { userId: req.user.id, read: false }, data: { read: true } }); res.json({ ok: true }); } catch (e) { next(e); } });

app.get('/api/admin/bundles', auth, requireAdmin, async (_req, res, next) => { try { const bundles = await prisma.bundle.findMany({ orderBy: [{ network: 'asc' }, { sortOrder: 'asc' }] }); res.json({ bundles }); } catch (e) { next(e); } });
const bundleCreateSchema = z.object({ network: z.enum(['MTN','Telecel','AirtelTigo']), gb: z.number().positive().max(1000), price: z.number().positive().max(100000), validityDays: z.number().int().min(1).max(365), active: z.boolean().optional(), popular: z.boolean().optional(), featured: z.boolean().optional(), outOfStock: z.boolean().optional(), notifyPackageId: z.number().int().positive().nullable().optional(), backupPackageId: z.string().trim().max(100).transform(v => v || null).nullable().optional(), backupCostPrice: z.number().nonnegative().nullable().optional(), costPrice: z.number().nonnegative().nullable().optional() });
async function applyBundleCreate(data, actorId, req) {
  const b = await prisma.bundle.create({ data: { ...data, active: data.active ?? true, popular: data.popular ?? false, featured: data.featured ?? false, outOfStock: data.outOfStock ?? false, sortOrder: Math.max(1, Math.round(data.gb)) } });
  invalidatePublicBundles();
  await logAudit(actorId, 'BUNDLE_CREATED', 'Bundle', b.id, { network: b.network, gb: Number(b.gb), price: Number(b.price) }, req);
  return b;
}
const BUNDLE_EXISTS = 'A bundle for this network and size already exists. Edit the existing bundle instead.';
app.post('/api/admin/bundles', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = bundleCreateSchema.safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter a valid network, bundle size, price and validity.' });
    if (needsApproval(req.user)) {
      if (await prisma.bundle.findUnique({ where: { network_gb: { network: body.data.network, gb: body.data.gb } }, select: { id: true } })) return res.status(409).json({ error: BUNDLE_EXISTS });
      return await queueChange(req, res, { kind: 'bundle_create', payload: body.data, changes: diffFields({}, body.data, Object.keys(body.data)), label: `${body.data.network} ${body.data.gb}GB` });
    }
    const b = await applyBundleCreate(body.data, req.user.id, req);
    res.status(201).json({ bundle: b });
  } catch (e) { if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') return res.status(409).json({ error: BUNDLE_EXISTS }); next(e); }
});
app.post('/api/admin/bundles/bulk-stock', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = z.object({
      outOfStock: z.boolean(),
      network: z.enum(['MTN','Telecel','AirtelTigo']).optional(),
      ids: z.array(z.string().uuid()).max(500).optional()
    }).refine(v => v.network || (v.ids && v.ids.length), { message: 'Choose a network or at least one bundle.' }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose a network or at least one bundle.' });
    const where = body.data.ids?.length ? { id: { in: body.data.ids } } : { network: body.data.network };
    const result = await prisma.bundle.updateMany({ where, data: { outOfStock: body.data.outOfStock } });
    invalidatePublicBundles();
    await logAudit(req.user.id, body.data.outOfStock ? 'BUNDLES_MARKED_OUT_OF_STOCK' : 'BUNDLES_RESTOCKED', 'Bundle', body.data.network || 'selection', { network: body.data.network || null, count: result.count, ids: body.data.ids || null }, req);
    res.json({ updated: result.count });
  } catch (e) { next(e); }
});

const bundleUpdateSchema = z.object({ price: z.number().positive(), validityDays: z.number().int().min(1).max(365), active: z.boolean(), popular: z.boolean(), featured: z.boolean(), outOfStock: z.boolean().optional(), notifyPackageId: z.number().int().positive().nullable().optional(), backupPackageId: z.string().trim().max(100).transform(v => v || null).nullable().optional(), backupCostPrice: z.number().nonnegative().nullable().optional(), costPrice: z.number().nonnegative().nullable().optional(), agentPrice: z.number().positive().nullable().optional() });
async function applyBundleUpdate(id, data, actorId, req) {
  const before = await prisma.bundle.findUnique({ where: { id } });
  if (!before) return null;
  const b = await prisma.bundle.update({ where: { id }, data });
  invalidatePublicBundles();
  const changes = {};
  for (const key of Object.keys(data)) if (String(before[key] ?? '') !== String(b[key] ?? '')) changes[key] = { before: before[key] ?? null, after: b[key] ?? null };
  await logAudit(actorId, 'BUNDLE_UPDATED', 'Bundle', b.id, changes, req);
  return b;
}
app.patch('/api/admin/bundles/:id', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = bundleUpdateSchema.safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid bundle settings.' });
    if (body.data.agentPrice != null && body.data.agentPrice > body.data.price) return res.status(400).json({ error: 'Agent price cannot be higher than the retail price.' });
    const before = await prisma.bundle.findUnique({ where: { id: req.params.id } });
    if (!before) return res.status(404).json({ error: 'Bundle not found.' });
    if (needsApproval(req.user)) {
      const changes = diffFields(before, body.data, Object.keys(body.data));
      // Switching a bundle unavailable (or back) is applied at once; every other edit waits for approval.
      if (changes.length && !isStockOnly(changes)) {
        return await queueChange(req, res, { kind: 'bundle_update', targetId: before.id, payload: body.data, changes, label: `${before.network} ${Number(before.gb)}GB` });
      }
    }
    const b = await applyBundleUpdate(req.params.id, body.data, req.user.id, req);
    res.json({ bundle: b });
  } catch (e) { next(e); }
});

// Financial management: expenses are separate from customer wallet movements.
const expenseInput = z.object({
  description: z.string().trim().min(3).max(180),
  category: z.enum(['Supplier', 'Marketing', 'Internet', 'Transport', 'Utilities', 'Salaries', 'Office', 'Bank charges', 'Other']),
  amount: z.number().positive().max(100000000),
  expenseDate: z.string().refine(value => parseDateOnly(value) !== null, 'Enter a valid calendar date.'),
  reference: z.string().trim().max(120).optional().nullable(),
  note: z.string().trim().max(500).optional().nullable()
});

app.get('/api/admin/expenses', auth, requireAdmin, async (req, res, next) => {
  try {
    const from = req.query.from ? parseDateOnly(req.query.from) : new Date(Date.now() - 90 * 86400000);
    const to = req.query.to ? parseDateOnly(req.query.to, true) : new Date();
    if (!from || !to || from > to) return res.status(400).json({ error: 'Choose a valid expense date range.' });
    const expenses = await prisma.businessExpense.findMany({ where: { expenseDate: { gte: from, lte: to } }, orderBy: [{ expenseDate: 'desc' }, { createdAt: 'desc' }], take: 1000 });
    res.json({ expenses: expenses.map(x => ({ ...x, amount: Number(x.amount) })) });
  } catch (e) { next(e); }
});

app.post('/api/admin/expenses', auth, requireAdmin, async (req, res, next) => {
  try {
    const parsed = expenseInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Check the expense details and try again.' });
    const data = parsed.data;
    const expense = await prisma.businessExpense.create({ data: { ...data, expenseDate: parseDateOnly(data.expenseDate), reference: data.reference || null, note: data.note || null, createdById: req.user.id } });
    await logAudit(req.user.id, 'EXPENSE_CREATED', 'BusinessExpense', expense.id, { description: expense.description, category: expense.category, amount: Number(expense.amount), expenseDate: expense.expenseDate }, req);
    res.status(201).json({ expense: { ...expense, amount: Number(expense.amount) } });
  } catch (e) { next(e); }
});

app.patch('/api/admin/expenses/:id', auth, requireAdmin, async (req, res, next) => {
  try {
    const parsed = expenseInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Check the expense details and try again.' });
    const before = await prisma.businessExpense.findUnique({ where: { id: req.params.id } });
    if (!before) return res.status(404).json({ error: 'Expense not found.' });
    const d = parsed.data;
    const expense = await prisma.businessExpense.update({ where: { id: before.id }, data: { ...d, expenseDate: parseDateOnly(d.expenseDate), reference: d.reference || null, note: d.note || null } });
    await logAudit(req.user.id, 'EXPENSE_UPDATED', 'BusinessExpense', expense.id, { before: { description: before.description, category: before.category, amount: Number(before.amount), expenseDate: before.expenseDate }, after: { description: expense.description, category: expense.category, amount: Number(expense.amount), expenseDate: expense.expenseDate } }, req);
    res.json({ expense: { ...expense, amount: Number(expense.amount) } });
  } catch (e) { next(e); }
});

app.delete('/api/admin/expenses/:id', auth, requireAdmin, async (req, res, next) => {
  try {
    const before = await prisma.businessExpense.findUnique({ where: { id: req.params.id } });
    if (!before) return res.status(404).json({ error: 'Expense not found.' });
    await prisma.businessExpense.delete({ where: { id: before.id } });
    await logAudit(req.user.id, 'EXPENSE_DELETED', 'BusinessExpense', before.id, { description: before.description, category: before.category, amount: Number(before.amount) }, req);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

function reportDateRange(query) {
  const end = query.to ? parseDateOnly(query.to, true) : new Date();
  const start = query.from ? parseDateOnly(query.from) : new Date(Date.now() - 29 * 86400000);
  if (!start || !end || start > end || end - start > 366 * 86400000) return null;
  return { start, end };
}

async function buildFinancialReport(range, grouping = 'daily') {
  const [orders, expenses, bundleCount] = await Promise.all([
    prisma.order.findMany({ where: { paymentStatus: 'Paid', paidAt: { gte: range.start, lte: range.end } }, select: { id: true, price: true, method: true, paymentProvider: true, paidAt: true, network: true, gb: true, costPriceSnapshot: true }, orderBy: { paidAt: 'asc' }, take: 50000 }),
    prisma.businessExpense.findMany({ where: { expenseDate: { gte: range.start, lte: range.end } }, orderBy: { expenseDate: 'asc' }, take: 10000 }),
    prisma.bundle.count()
  ]);
  let revenue = 0, costOfGoods = 0, costedRevenue = 0, costedOrders = 0;
  const methods = {};
  const daily = new Map();
  for (const o of orders) {
    const amount = Number(o.price); revenue += amount;
    methods[o.method] = (methods[o.method] || 0) + amount;
    if (o.costPriceSnapshot != null) { costOfGoods += Number(o.costPriceSnapshot); costedRevenue += amount; costedOrders++; }
    const paidDate = new Date(o.paidAt || range.start);
    let bucket = paidDate.toISOString().slice(0, 10);
    if (grouping === 'weekly') { const monday = new Date(Date.UTC(paidDate.getUTCFullYear(), paidDate.getUTCMonth(), paidDate.getUTCDate())); monday.setUTCDate(monday.getUTCDate() - ((monday.getUTCDay() + 6) % 7)); bucket = monday.toISOString().slice(0, 10); }
    if (grouping === 'monthly') bucket = paidDate.toISOString().slice(0, 7);
    const row = daily.get(bucket) || { date: bucket, revenue: 0, orders: 0 };
    row.revenue += amount; row.orders++; daily.set(bucket, row);
  }
  const expenseTotal = expenses.reduce((n, x) => n + Number(x.amount), 0);
  const grossProfit = costedRevenue - costOfGoods;
  const costCoverage = orders.length ? costedOrders / orders.length : 1;
  const orderRowsComplete = orders.length < 50000;
  const expenseRowsComplete = expenses.length < 10000;
  const dataComplete = orderRowsComplete && expenseRowsComplete;
  return {
    period: { from: range.start.toISOString().slice(0, 10), to: range.end.toISOString().slice(0, 10), grouping },
    revenue: Number(revenue.toFixed(2)), paidOrders: orders.length,
    costOfGoods: Number(costOfGoods.toFixed(2)), costedRevenue: Number(costedRevenue.toFixed(2)), costCoverage,
    grossProfit: dataComplete ? Number(grossProfit.toFixed(2)) : null, expenses: Number(expenseTotal.toFixed(2)),
    netProfit: dataComplete && costCoverage === 1 ? Number((grossProfit - expenseTotal).toFixed(2)) : null,
    dataComplete,
    averageOrderValue: orders.length ? Number((revenue / orders.length).toFixed(2)) : 0,
    paymentMethods: Object.entries(methods).map(([method, amount]) => ({ method, amount: Number(amount.toFixed(2)) })),
    daily: [...daily.values()].map(x => ({ ...x, revenue: Number(x.revenue.toFixed(2)) })),
    expenseBreakdown: Object.entries(expenses.reduce((a, x) => { a[x.category] = (a[x.category] || 0) + Number(x.amount); return a; }, {})).map(([category, amount]) => ({ category, amount: Number(amount.toFixed(2)) })),
    expenseRows: expenses.map(x => ({ ...x, amount: Number(x.amount) })),
    notes: {
      costBasis: 'Order cost snapshots are captured when an order is created. Older orders without a snapshot are excluded from cost of goods and reduce cost coverage.',
      completeness: dataComplete ? 'All report rows were included.' : 'The report reached a safety row limit. Profit totals are withheld because the result may be incomplete.',
      orderRowsComplete, expenseRowsComplete
    }, bundleCount
  };
}

// What the browser reports when something breaks the Content-Security-Policy. Only the blocked address and the rule are kept, never a page URL.
const cspSeen = new Map();
const cspLimiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false });
app.post('/api/csp-report', cspLimiter, (req, res) => {
  try {
    const r = req.body?.['csp-report'] || req.body?.[0]?.body || req.body || {};
    const directive = String(r['violated-directive'] || r.effectiveDirective || '').slice(0, 60);
    let blocked = String(r['blocked-uri'] || r.blockedURL || '').slice(0, 120);
    try { blocked = new URL(blocked).host || blocked; } catch { /* inline, eval or data: */ }
    if (directive) { const key = `${directive} <- ${blocked || 'inline'}`; if (cspSeen.size < 200 || cspSeen.has(key)) cspSeen.set(key, (cspSeen.get(key) || 0) + 1); }
  } catch { /* a malformed report is ignored */ }
  res.status(204).end();
});

// A plain-English view of which protections are switched on, so nobody has to guess. Read-only.
app.get('/api/admin/security-status', auth, requireAdmin, async (_req, res) => {
  res.json({
    headers: { cspMode: CSP_MODE, cspEnforced: CSP_MODE === 'enforce', hsts: isProd, permissionsPolicy: true },
    rateLimiting: { store: SHARED_LIMITS ? 'database' : 'memory', shared: SHARED_LIMITS },
    secrets: { encryptedAtRest: Boolean(RUNTIME_SECRETS_KEY), logsRedacted: true },
    payments: { webhookSignatureRequired: true },
    approvals: { threshold: ANOMALY.approvalAmount, reviewAmount: ANOMALY.reviewAmount },
    cspViolations: [...cspSeen].sort((a, b) => b[1] - a[1]).slice(0, 20).map(([what, count]) => ({ what, count }))
  });
});

// Tidy expired rate-limit counters (they are only ever read while fresh, so this just keeps the table small).
let lastRateSweep = 0;
async function sweepRateLimits() {
  if (!SHARED_LIMITS || Date.now() - lastRateSweep < 30 * 60 * 1000) return;
  lastRateSweep = Date.now();
  await sweepRateLimitHits((sql, ...params) => prisma.$executeRawUnsafe(sql, ...params));
}

// ---- Money trail: every cedi in and out, traced to a record (lib/money-trail.js) --------------------------------------
// Read-only. It never moves money; it adds up the financial records and checks that nothing is missing or unexplained.
async function runIntegrityChecks() {
  const results = [];
  for (const def of INTEGRITY_CHECKS) { // one at a time, so a check can never crowd out customers
    try { const rows = await prisma.$queryRawUnsafe(def.sql); results.push({ id: def.id, n: Number(rows[0]?.n) || 0, amount: Number(rows[0]?.amount) || 0 }); }
    catch (error) { results.push({ id: def.id, error: String(error?.message || error).slice(0, 200) }); }
  }
  return results;
}

async function buildMoneyTrailReport(range) {
  const q = sql => prisma.$queryRawUnsafe(sql, range.start, range.end);
  const [cashIn, ledger, paystackRefunds, suppliersBundles, services, expenses, results] = await Promise.all([
    q(SUMMARY_QUERIES.cashIn), q(SUMMARY_QUERIES.ledger), q(SUMMARY_QUERIES.paystackRefunds), q(SUMMARY_QUERIES.suppliersBundles), q(SUMMARY_QUERIES.services), q(SUMMARY_QUERIES.expenses), runIntegrityChecks()
  ]);
  return buildMoneyTrail({
    period: { from: range.start.toISOString().slice(0, 10), to: range.end.toISOString().slice(0, 10) },
    rows: { cashIn, ledger, paystackRefunds: paystackRefunds[0] || {}, suppliersBundles, services: services[0] || {}, expenses: expenses[0] || {} },
    checks: evaluateChecks(results)
  });
}

app.get('/api/admin/money-trail', auth, requireAdmin, async (req, res, next) => {
  try {
    const range = reportDateRange(req.query); if (!range) return res.status(400).json({ error: 'Choose a valid date range of no more than 366 days.' });
    res.json({ generatedAt: new Date().toISOString(), ...(await buildMoneyTrailReport(range)) });
  } catch (e) { next(e); }
});

app.get('/api/admin/money-trail.csv', auth, requireAdmin, async (req, res, next) => {
  try {
    const range = reportDateRange(req.query); if (!range) return res.status(400).json({ error: 'Choose a valid date range of no more than 366 days.' });
    const report = await buildMoneyTrailReport(range);
    await logAudit(req.user.id, 'MONEY_TRAIL_EXPORTED', 'Report', null, { from: report.period.from, to: report.period.to }, req);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8'); res.setHeader('Content-Disposition', `attachment; filename="nebula-money-trail-${report.period.from}-to-${report.period.to}.csv"`);
    res.send('\uFEFF' + trailToRows(report).map(row => row.map(csvCell).join(',')).join('\r\n'));
  } catch (e) { next(e); }
});

// Once an hour, look for missing or unexplained money and tell the Super Admin. One alert per problem per day, remembered in the
// database (not memory), so a restart never repeats it and an acknowledged alert is not raised again until the next day.
let lastMoneyWatch = 0;
async function moneyTrailWatch() {
  if (Date.now() - lastMoneyWatch < 55 * 60 * 1000) return;
  lastMoneyWatch = Date.now();
  const checks = evaluateChecks(await runIntegrityChecks());
  for (const c of checks) {
    if (c.status === 'unverified') { console.error('[money-trail] check could not run:', c.id, c.error); continue; }
    if (c.status !== 'failed' || c.id === 'unmatched_payment_open') continue; // unmatched payments are alerted the moment they arrive
    const fingerprint = `ledger|${c.id}`;
    const recent = await prisma.securityAlert.findFirst({ where: { kind: 'ledger-mismatch', fingerprint, createdAt: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) } }, select: { id: true } });
    if (recent) continue;
    const summary = `Money check failed: ${c.title}. ${c.n} record(s), GH₵${c.amount.toFixed(2)}. Open Money trail to see what to do.`;
    await raiseAlert({ kind: 'ledger-mismatch', severity: 'critical', status: 'Open', score: 100, fingerprint, amount: c.amount, reasons: [{ code: c.id, points: 100, text: c.explain }], summary });
    await notifySuperAdmin('Money check failed', summary);
  }
}

// A signed Paystack payment that matches no saved top-up is never credited automatically. It is reported with its reference so it can be
// matched in Paystack, and it shows in the money trail until the Super Admin has dealt with it.
async function reportUnmatchedPayment({ reference, amount, userId, note = '' }) {
  try {
    const fingerprint = `unmatched|${reference}`.slice(0, 200);
    if (await prisma.securityAlert.findFirst({ where: { kind: 'unmatched-payment', fingerprint }, select: { id: true } })) return;
    const summary = `Paystack reported a payment of GH₵${Number(amount).toFixed(2)} (reference ${reference}) with no matching wallet top-up. Nothing was credited. Find it in Paystack and match or refund it.${note ? ` ${note}` : ''}`;
    await raiseAlert({ kind: 'unmatched-payment', severity: 'high', status: 'Open', score: 90, fingerprint, subjectId: userId && /^[0-9a-f-]{36}$/i.test(String(userId)) ? String(userId) : null, amount: Number(amount), targetId: reference, reasons: [{ code: 'UNMATCHED_PAYMENT', points: 90, text: 'The payment was signed by Paystack but there is no saved top-up for its reference.' }], summary });
    await logAudit(null, 'PAYMENT_UNMATCHED', 'WalletFundingIntent', String(reference).slice(0, 80), { amount: Number(amount) }, null);
    await notifySuperAdmin('Payment needs matching', summary);
  } catch (error) { console.error('[webhook] could not record an unmatched payment:', error?.message || error); }
}

app.get('/api/admin/financial-report', auth, requireAdmin, async (req, res, next) => {
  try { const range = reportDateRange(req.query); if (!range) return res.status(400).json({ error: 'Choose a valid date range of no more than 366 days.' }); const grouping = ['daily','weekly','monthly'].includes(req.query.grouping) ? req.query.grouping : 'daily'; res.json(await buildFinancialReport(range, grouping)); }
  catch (e) { next(e); }
});

app.get('/api/admin/financial-report.csv', auth, requireAdmin, async (req, res, next) => {
  try {
    const range = reportDateRange(req.query); if (!range) return res.status(400).json({ error: 'Choose a valid date range of no more than 366 days.' });
    const grouping = ['daily','weekly','monthly'].includes(req.query.grouping) ? req.query.grouping : 'daily';
    const report = await buildFinancialReport(range, grouping);
    const quote = csvCell;
    const rows = [
      ['Nebula Data Plus financial report', report.period.from, report.period.to],
      ['Revenue', report.revenue], ['Paid orders', report.paidOrders], ['Cost of goods sold', report.costOfGoods], ['Cost coverage', `${(report.costCoverage * 100).toFixed(1)}%`], ['Gross profit on costed orders', report.grossProfit ?? 'Incomplete report data'], ['Operating expenses', report.expenses], ['Net profit (only when fully costed)', report.netProfit ?? 'Incomplete cost or report data'], ['Report complete', report.dataComplete ? 'Yes' : 'No'], [],
      ['Payment method', 'Amount'], ...report.paymentMethods.map(x => [x.method, x.amount]), [],
      ['Expense category', 'Amount'], ...report.expenseBreakdown.map(x => [x.category, x.amount]), [],
      ['Expense date', 'Description', 'Category', 'Amount', 'Reference', 'Note'], ...report.expenseRows.map(x => [x.expenseDate.toISOString().slice(0, 10), x.description, x.category, x.amount, x.reference, x.note])
    ];
    res.setHeader('Content-Type', 'text/csv; charset=utf-8'); res.setHeader('Content-Disposition', `attachment; filename="nebula-financial-report-${report.period.from}-to-${report.period.to}.csv"`);
    res.send('\uFEFF' + rows.map(row => row.map(quote).join(',')).join('\r\n'));
  } catch (e) { next(e); }
});

async function refreshBusinessAlerts() {
  const now = new Date();
  const sinceHour = new Date(now.getTime() - 60 * 60 * 1000);
  const pendingSince = new Date(now.getTime() - 45 * 60 * 1000);
  const [stalePending, recentFailed, recentOrders] = await Promise.all([
    prisma.order.count({ where: { paymentStatus: 'Paid', status: { in: ['Pending', 'Processing'] }, createdAt: { lt: pendingSince }, OR: [{ lastDeliveryError: null }, { lastDeliveryError: { not: { startsWith: MTN_VERIFICATION_PENDING_PREFIX } } }] } }),
    prisma.order.count({ where: { status: 'Failed', updatedAt: { gte: sinceHour } } }),
    prisma.order.count({ where: { createdAt: { gte: sinceHour } } })
  ]);
  const candidates = [];
  const completedChecks = new Set(['paid-orders-waiting-delivery', 'elevated-order-failures']);
  if (stalePending > 0) candidates.push({ key: 'paid-orders-waiting-delivery', category: 'Delivery', severity: 'critical', title: 'Paid orders waiting for delivery', message: `${stalePending} paid order(s) have remained pending or processing for more than 45 minutes. Review the order queue and supplier status.` });
  if (recentFailed >= 3 || (recentOrders >= 5 && recentFailed / recentOrders >= 0.25)) candidates.push({ key: 'elevated-order-failures', category: 'Orders', severity: 'warning', title: 'Order failures are elevated', message: `${recentFailed} order(s) failed in the last hour out of ${recentOrders} new orders. Check supplier health and recent delivery responses.` });

  // Notify exposes a wallet endpoint. Only raise a balance alert when its response contains a recognised numeric balance.
  if (NOTIFY_API_KEY) {
    try {
      const response = await httpFetch(`${NOTIFY_API_BASE}/wallet`, { headers: { 'x-api-key': NOTIFY_API_KEY, Accept: 'application/json' }, timeout: 10000 });
      const body = await response.json().catch(() => ({}));
      const payload = body?.data || body;
      const balance = [payload?.balance, payload?.wallet_balance, payload?.available_balance, payload?.wallet?.balance]
        .find(v => (typeof v === 'number' && Number.isFinite(v)) || (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))));
      const configuredThreshold = Number(process.env.NOTIFY_LOW_BALANCE_GHS || 50);
      const threshold = Number.isFinite(configuredThreshold) && configuredThreshold >= 0 ? configuredThreshold : 50;
      if (response.ok && balance !== undefined) {
        completedChecks.add('notify-low-wallet-balance');
        if (Number(balance) < threshold) candidates.push({ key: 'notify-low-wallet-balance', category: 'Supplier', severity: 'critical', title: 'Notify supplier balance is low', message: `Notify reports a balance of GH₵${Number(balance).toFixed(2)}, below your GH₵${threshold.toFixed(2)} alert threshold. Top up the supplier wallet before orders are affected.` });
      }
    } catch (error) { console.warn('[business-alerts] Notify wallet check unavailable:', error.message); }
  }

  if (BACKUP_READY && BACKUP_API_KEY) {
    try {
      const response = await httpFetch(`${BACKUP_API_BASE}/balance`, { headers: { Authorization: `Bearer ${BACKUP_API_KEY}`, Accept: 'application/json' }, timeout: 10000 });
      const body = await response.json().catch(() => ({}));
      const balance = extractWalletBalance(body);
      const configuredThreshold = Number(process.env.GIGPILOT_LOW_BALANCE_GHS || 50);
      const threshold = Number.isFinite(configuredThreshold) && configuredThreshold >= 0 ? configuredThreshold : 50;
      if (response.ok && balance !== undefined && balance !== null) {
        completedChecks.add('gigpilot-low-wallet-balance');
        if (Number(balance) < threshold) candidates.push({ key: 'gigpilot-low-wallet-balance', category: 'Supplier', severity: ACTIVE_DATA_SUPPLIER === 'primary' ? 'warning' : 'critical', title: 'GigPilot supplier balance is low', message: `GigPilot reports a balance of GH₵${Number(balance).toFixed(2)}, below your GH₵${threshold.toFixed(2)} alert threshold. Top up the GigPilot wallet before orders fail.` });
      }
    } catch (error) { console.warn('[business-alerts] GigPilot wallet check unavailable:', error.message); }
  }

  const activeKeys = new Set(candidates.map(x => x.key));
  for (const candidate of candidates) {
    const existing = await prisma.businessAlert.findUnique({ where: { alertKey: candidate.key } });
    const alertData = { alertKey: candidate.key, category: candidate.category, severity: candidate.severity, title: candidate.title, message: candidate.message };
    await prisma.businessAlert.upsert({ where: { alertKey: candidate.key }, update: { ...alertData, status: 'Open', lastSeenAt: now, resolvedAt: null, resolvedById: null }, create: { ...alertData, status: 'Open', firstSeenAt: now, lastSeenAt: now } });
    if (!existing || existing.status !== 'Open') await notifyAdmins('System', candidate.title, candidate.message);
  }
  // Resolved conditions close automatically. Their historical record remains visible.
  const open = await prisma.businessAlert.findMany({ where: { status: 'Open' }, select: { id: true, alertKey: true } });
  for (const item of open) {
    // A supplier alert is resolved only after a successful balance check; outages must not hide it.
    if (completedChecks.has(item.alertKey) && !activeKeys.has(item.alertKey)) {
      await prisma.businessAlert.update({ where: { id: item.id }, data: { status: 'Resolved', resolvedAt: now } });
    }
  }
}

app.get('/api/admin/business-alerts', auth, requireAdmin, async (_req, res, next) => {
  try { const alerts = await prisma.businessAlert.findMany({ orderBy: [{ status: 'asc' }, { severity: 'desc' }, { lastSeenAt: 'desc' }], take: 100 }); res.json({ alerts }); }
  catch (e) { next(e); }
});

app.post('/api/admin/business-alerts/refresh', auth, requireAdmin, async (req, res, next) => {
  try { await logAudit(req.user.id, 'BUSINESS_ALERTS_REFRESHED', 'BusinessAlert', null, null, req); await refreshBusinessAlerts(); const alerts = await prisma.businessAlert.findMany({ orderBy: [{ status: 'asc' }, { lastSeenAt: 'desc' }], take: 100 }); res.json({ alerts }); }
  catch (e) { next(e); }
});

app.patch('/api/admin/business-alerts/:id/resolve', auth, requireAdmin, async (req, res, next) => {
  try { const alert = await prisma.businessAlert.update({ where: { id: req.params.id }, data: { status: 'Resolved', resolvedAt: new Date(), resolvedById: req.user.id } }); await logAudit(req.user.id, 'BUSINESS_ALERT_RESOLVED', 'BusinessAlert', alert.id, { alertKey: alert.alertKey, title: alert.title }, req); res.json({ alert }); }
  catch (e) { if (isPrismaCode(e, 'P2025')) return res.status(404).json({ error: 'Alert not found.' }); next(e); }
});

app.get('/api/admin/analytics', auth, requireAdmin, async (_req, res, next) => {
  try {
    const [orders, completed, processing, failed, revenue, grouped, bundles] = await Promise.all([
      prisma.order.count(),
      prisma.order.count({ where: { status: 'Completed' } }),
      prisma.order.count({ where: { status: 'Processing' } }),
      prisma.order.count({ where: { status: 'Failed' } }),
      prisma.order.aggregate({ where: { paymentStatus: 'Paid' }, _sum: { price: true } }),
      prisma.order.groupBy({ by: ['network', 'gb'], where: { paymentStatus: 'Paid' }, _count: { _all: true } }),
      prisma.bundle.findMany({ select: { network: true, gb: true, costPrice: true } })
    ]);
    const costMap = new Map(bundles.map(b => [`${b.network}:${Number(b.gb)}`, Number(b.costPrice || 0)]));
    const cost = grouped.reduce((sum, g) => sum + (costMap.get(`${g.network}:${Number(g.gb)}`) || 0) * g._count._all, 0);
    const revenueTotal = Number(revenue._sum.price || 0);
    // Profit only counts bundles that have a cost price; say how much of the revenue that covers instead of overstating profit.
    const costedOrders = grouped.filter(g => costMap.get(`${g.network}:${Number(g.gb)}`) > 0).reduce((n, g) => n + g._count._all, 0);
    const paidOrders = grouped.reduce((n, g) => n + g._count._all, 0);
    res.json({ orders, completed, processing, failed, revenue: revenueTotal, profit: revenueTotal - cost, profitCoverage: paidOrders ? costedOrders / paidOrders : 1 });
  } catch (error) { next(error); }
});

app.get('/api/admin/sales-report', auth, requireAdmin, async (req, res, next) => {
  try {
    const requested = Number(req.query.days || 30);
    const days = [7, 30, 90].includes(requested) ? requested : 30;
    // UTC throughout (Ghana is GMT all year) so the day buckets can never disagree with the server's local clock.
    const start = new Date(); start.setUTCHours(0, 0, 0, 0); start.setUTCDate(start.getUTCDate() - (days - 1));
    const paid = await prisma.order.findMany({ where: { paymentStatus: 'Paid', paidAt: { gte: start } }, select: { price: true, paidAt: true }, orderBy: { paidAt: 'asc' }, take: 50000 });
    const byDate = new Map();
    for (let i = 0; i < days; i++) { const date = new Date(start); date.setUTCDate(start.getUTCDate() + i); byDate.set(date.toISOString().slice(0, 10), { date: date.toISOString().slice(0, 10), revenue: 0, orders: 0 }); }
    for (const order of paid) { const key = (order.paidAt || start).toISOString().slice(0, 10); const item = byDate.get(key); if (item) { item.revenue += Number(order.price); item.orders += 1; } }
    const totalRevenue = paid.reduce((sum, order) => sum + Number(order.price), 0);
    res.json({ periodDays: days, totalRevenue: Number(totalRevenue.toFixed(2)), paidOrders: paid.length, averageOrderValue: paid.length ? Number((totalRevenue / paid.length).toFixed(2)) : 0, days: [...byDate.values()].map(x => ({ ...x, revenue: Number(x.revenue.toFixed(2)) })) });
  } catch (e) { next(e); }
});

app.get('/api/admin/overview', auth, requireAdmin, async (_req, res, next) => {
  try {
    const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const [orders, completed, processing, failed, paidRevenue, products, customers, pendingRedemptions, visitors, signedInVisits, recentOrders, newCustomers] = await Promise.all([
      prisma.order.count(), prisma.order.count({ where: { status: 'Completed' } }), prisma.order.count({ where: { status: 'Processing' } }), prisma.order.count({ where: { status: 'Failed' } }),
      prisma.order.aggregate({ where: { paymentStatus: 'Paid' }, _sum: { price: true } }), prisma.bundle.count(), prisma.user.count({ where: { role: 'customer' } }),
      prisma.rewardRedemption.count({ where: { status: 'Pending' } }), prisma.visitorEvent.groupBy({ by: ['visitorId'], where: { createdAt: { gte: since } } }),
      prisma.visitorEvent.count({ where: { userId: { not: null }, createdAt: { gte: since } } }), prisma.order.findMany({ take: 8, orderBy: { createdAt: 'desc' } }), prisma.user.count({ where: { role: 'customer', createdAt: { gte: since } } })
    ]);
    res.json({ orders, completed, processing, failed, revenue: Number(paidRevenue._sum.price || 0), products, customers, pendingRedemptions, uniqueVisitors30Days: visitors.length, signedInVisits30Days: signedInVisits, newCustomers30Days: newCustomers, recentOrders: recentOrders.map(adminOrder), asOf: new Date().toISOString() });
  } catch (e) { next(e); }
});

// Customers can ask to become agents; an administrator approves. Approval is what unlocks agent prices.
app.post('/api/agent/apply', auth, async (req, res, next) => {
  try {
    if (req.user.role !== 'customer') return res.status(403).json({ error: 'Only customer accounts can apply.' });
    if (req.user.isAgent) return res.json({ ok: true, status: 'approved' });
    if (!req.user.agentRequestedAt) {
      await prisma.user.update({ where: { id: req.user.id }, data: { agentRequestedAt: new Date() } });
      await notifyAdmins('System', 'New agent application', `${req.user.name} (${req.user.phone}) applied for agent pricing. Review it under Customers.`);
    }
    res.status(202).json({ ok: true, status: 'pending' });
  } catch (e) { next(e); }
});

app.post('/api/admin/customers/:id/agent', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = z.object({ isAgent: z.boolean() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid request.' });
    const target = await prisma.user.findUnique({ where: { id: req.params.id } });
    if (!target || target.role !== 'customer') return res.status(404).json({ error: 'Customer not found.' });
    const updated = await prisma.user.update({ where: { id: target.id }, data: { isAgent: body.data.isAgent, ...(body.data.isAgent ? {} : { agentRequestedAt: null }) } });
    await logAudit(req.user.id, body.data.isAgent ? 'AGENT_APPROVED' : 'AGENT_REMOVED', 'User', target.id, { isAgent: { before: target.isAgent, after: updated.isAgent } }, req);
    await notifyUser(target.id, 'System', body.data.isAgent ? 'Agent pricing approved' : 'Agent pricing removed', body.data.isAgent ? 'Your account now sees agent prices on the Buy Data page.' : 'Your account is back on standard prices.');
    res.json({ ok: true, isAgent: updated.isAgent });
  } catch (e) { next(e); }
});

app.post('/api/admin/customers/:id/reset-link', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = z.object({ password: z.string().min(1).max(200) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter your admin password to continue.' });
    if (!(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    const id = z.string().uuid().safeParse(req.params.id);
    if (!id.success) return res.status(404).json({ error: 'Customer not found.' });
    const user = await prisma.user.findUnique({ where: { id: id.data } });
    if (!user) return res.status(404).json({ error: 'Customer not found.' });
    if (user.role === 'admin') return res.status(403).json({ error: 'Administrator passwords are changed in the server settings, not here.' });
    const token = signResetToken(user, { secret: JWT_SECRET, issuer: JWT_ISSUER, audience: RESET_AUDIENCE });
    await logAudit(req.user.id, 'PASSWORD_RESET_LINK_CREATED', 'User', user.id, { expiresMinutes: RESET_MINUTES }, req);
    res.json({ url: `${ORIGIN}/#reset=${token}`, expiresMinutes: RESET_MINUTES, customer: { name: user.name, phone: user.phone } });
  } catch (error) { next(error); }
});

app.get('/api/admin/customers', auth, requireAdmin, async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim().slice(0, 100);
    const where = { role: 'customer', ...(q ? { OR: [{ name: { contains: q, mode: 'insensitive' } }, { email: { contains: q, mode: 'insensitive' } }, { phone: { contains: q } }] } : {}) };
    const users = await prisma.user.findMany({ where, orderBy: { createdAt: 'desc' }, take: 500, select: { id: true, name: true, phone: true, email: true, walletBalance: true, loyaltyPoints: true, referralCode: true, referredById: true, isAgent: true, agentRequestedAt: true, createdAt: true, _count: { select: { orders: true, referrals: true } } } });
    res.json({ customers: users.map(u => ({ ...u, walletBalance: Number(u.walletBalance), orderCount: u._count.orders, referralCount: u._count.referrals })) });
  } catch (e) { next(e); }
});

app.post('/api/admin/customers/:id/adjustments', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = z.object({ type: z.enum(['wallet-credit','wallet-debit','points-credit','points-debit']), amount: z.number().positive().max(100000).optional(), points: z.number().int().positive().max(1000000).optional(), note: z.string().trim().min(5).max(250) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter a valid adjustment and a reason of at least 5 characters.' });
    const user = await prisma.user.findUnique({ where: { id: req.params.id }, select: { id: true, role: true } });
    if (!user || user.role !== 'customer') return res.status(404).json({ error: 'Customer not found.' });
    const b = body.data;
    if (b.type.startsWith('wallet-') && (!Number.isFinite(b.amount) || b.amount <= 0)) return res.status(400).json({ error: 'Enter a valid wallet amount.' });
    if (b.type.startsWith('points-') && (!Number.isInteger(b.points) || b.points <= 0)) return res.status(400).json({ error: 'Enter a valid points amount.' });
    if (b.type.startsWith('wallet-') && await moneyOutGuard(req, res, { kind: b.type, amount: b.amount, subjectId: user.id })) return;
    // Reward points are money in all but name (they redeem to wallet credit), so large or fast point changes get the same check.
    // They are scored at their real cash value (the best redemption rate), not one cedi per point; the approval is tied to the exact points.
    if (b.type.startsWith('points-') && await moneyOutGuard(req, res, { kind: b.type, amount: pointsToCedis(b.points), units: b.points, subjectId: user.id })) return;


    await prisma.$transaction(async tx => {
      if (b.type === 'wallet-credit') { await tx.user.update({ where: { id: user.id }, data: { walletBalance: { increment: b.amount } } }); await tx.walletTransaction.create({ data: { userId: user.id, type: 'Credit', amount: b.amount, reference: `ADMIN-CREDIT-${crypto.randomUUID()}`, note: `Admin adjustment: ${b.note}` } }); }
      if (b.type === 'wallet-debit') { const changed = await tx.user.updateMany({ where: { id: user.id, walletBalance: { gte: b.amount } }, data: { walletBalance: { decrement: b.amount } } }); if (changed.count !== 1) throw Object.assign(new Error('Customer wallet balance is too low for this debit.'), { statusCode: 400 }); await tx.walletTransaction.create({ data: { userId: user.id, type: 'Debit', amount: b.amount, reference: `ADMIN-DEBIT-${crypto.randomUUID()}`, note: `Admin adjustment: ${b.note}` } }); }
      if (b.type === 'points-credit') await tx.user.update({ where: { id: user.id }, data: { loyaltyPoints: { increment: b.points } } });
      if (b.type === 'points-debit') { const changed = await tx.user.updateMany({ where: { id: user.id, loyaltyPoints: { gte: b.points } }, data: { loyaltyPoints: { decrement: b.points } } }); if (changed.count !== 1) throw Object.assign(new Error('Customer does not have enough reward points.'), { statusCode: 400 }); }
    });
    await logAudit(req.user.id, 'CUSTOMER_ADJUSTMENT', 'User', user.id, { type: b.type, amount: b.amount ?? null, points: b.points ?? null, note: b.note, approvalRequired: false }, req);
    await notifyUser(user.id, 'Promotion', 'Wallet or reward update', `An administrator updated your ${b.type.startsWith('wallet-') ? 'wallet' : 'reward points'}. Reason: ${b.note}`);
    res.json({ ok: true, pendingApproval: false });
  } catch (e) { if (e?.statusCode) return res.status(e.statusCode).json({ error: e.message }); next(e); }
});

app.get('/api/admin/wallet-adjustments', auth, requireAdmin, async (req, res, next) => {
  try {
    const status = ['Pending','Approved','Rejected'].includes(String(req.query.status || '')) ? String(req.query.status) : undefined;
    const requests = await prisma.walletAdjustmentRequest.findMany({ where: status ? { status } : {}, include: { user: { select: { id: true, name: true, phone: true, email: true, walletBalance: true } } }, orderBy: { createdAt: 'desc' }, take: 300 });
    res.json({ requests: requests.map(r => ({ ...r, amount: Number(r.amount), user: { ...r.user, walletBalance: Number(r.user.walletBalance) } })) });
  } catch (e) { next(e); }
});

app.patch('/api/admin/wallet-adjustments/:id', auth, requireAdmin, requireFreshAdminMfa, async (req, res, next) => {
  try {
    const body = z.object({ action: z.enum(['approve','reject']), note: z.string().trim().max(250).optional() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid wallet adjustment decision.' });
    const request = await prisma.walletAdjustmentRequest.findUnique({ where: { id: req.params.id }, include: { user: { select: { id: true, walletBalance: true, role: true } } } });
    if (!request) return res.status(404).json({ error: 'Wallet adjustment request not found.' });
    if (request.status !== 'Pending') return res.status(409).json({ error: 'This request has already been reviewed.' });
    let transactionRef = null;
    await prisma.$transaction(async tx => {
      const claimed = await tx.walletAdjustmentRequest.updateMany({ where: { id: request.id, status: 'Pending' }, data: { status: body.data.action === 'approve' ? 'Approved' : 'Rejected', reviewedById: req.user.id, reviewNote: body.data.note || null, reviewedAt: new Date() } });
      if (claimed.count !== 1) throw Object.assign(new Error('This request has already been processed.'), { statusCode: 409 });
      if (body.data.action === 'approve') {
        transactionRef = `ADMIN-APPROVED-${request.id}`;
        if (request.type === 'wallet-credit') await tx.user.update({ where: { id: request.userId }, data: { walletBalance: { increment: request.amount } } });
        else { const changed = await tx.user.updateMany({ where: { id: request.userId, walletBalance: { gte: request.amount } }, data: { walletBalance: { decrement: request.amount } } }); if (changed.count !== 1) throw Object.assign(new Error('Customer wallet balance is too low. The adjustment was not processed.'), { statusCode: 409 }); }
        await tx.walletTransaction.create({ data: { userId: request.userId, type: request.type === 'wallet-credit' ? 'Credit' : 'Debit', amount: request.amount, reference: transactionRef, note: `Single-administrator approved adjustment: ${request.note}` } });
        await tx.walletAdjustmentRequest.update({ where: { id: request.id }, data: { transactionRef } });
      }
    }, { isolationLevel: 'Serializable' });
    await logAudit(req.user.id, `WALLET_ADJUSTMENT_${body.data.action.toUpperCase()}`, 'WalletAdjustmentRequest', request.id, { customerId: request.userId, amount: Number(request.amount), type: request.type, requestedById: request.requestedById, reviewNote: body.data.note || null, transactionRef }, req);
    await logAudit(request.requestedById, `WALLET_ADJUSTMENT_REVIEWED_BY_${req.user.id}`, 'WalletAdjustmentRequest', request.id, { action: body.data.action, transactionRef }, req);
    await notifyUser(request.userId, 'Promotion', body.data.action === 'approve' ? 'Wallet adjustment approved' : 'Wallet adjustment declined', body.data.action === 'approve' ? `Your wallet adjustment of GH₵${Number(request.amount).toFixed(2)} was approved.` : 'A requested wallet adjustment was not approved. Contact support if you need clarification.');
    res.json({ ok: true, status: body.data.action === 'approve' ? 'Approved' : 'Rejected', transactionRef });
  } catch (e) { if (e?.statusCode) return res.status(e.statusCode).json({ error: e.message }); next(e); }
});

// Customer withdrawals are deliberately disabled by business policy. Keep explicit endpoints
// so a future UI or stale client cannot accidentally enable a withdrawal flow.
for (const path of ['/api/wallet/withdraw','/api/customer/wallet/withdraw','/api/wallet/withdrawals']) {
  app.post(path, auth, requireCustomer, async (req, res) => {
    // Still refused. Now it is also reported: nobody should be calling this, so each attempt is a signal.
    const amount = Number(req.body?.amount);
    await alertOnce(`withdraw|${req.user.id}`, 60 * 60 * 1000, { kind: 'withdrawal-attempt', severity: 'critical', status: 'Open', score: 100, subjectId: req.user.id, amount: Number.isFinite(amount) && amount > 0 ? amount : undefined, ip: req.ip,
      reasons: [{ code: 'WITHDRAWAL_DISABLED', points: 100, text: 'A withdrawal was attempted. Customer withdrawals are disabled by policy.' }], summary: `${req.user.name} tried to withdraw from their wallet (blocked).` });
    await logAudit(req.user.id, 'WITHDRAWAL_ATTEMPT_BLOCKED', 'User', req.user.id, { path: req.path }, req);
    res.status(403).json({ error: 'Customer wallet withdrawals are disabled by Nebula Data Plus policy.' });
  });
}

app.get('/api/admin/reward-redemptions', auth, requireAdmin, async (req, res, next) => {
  try {
    const status = ['Pending','Approved','Rejected'].includes(String(req.query.status || '')) ? String(req.query.status) : undefined;
    const requests = await prisma.rewardRedemption.findMany({ where: status ? { status } : {}, include: { user: { select: { id: true, name: true, phone: true, email: true, loyaltyPoints: true, walletBalance: true } }, reviewedBy: { select: { name: true, email: true } } }, orderBy: { createdAt: 'desc' }, take: 500 });
    res.json({ requests: requests.map(r => ({ ...r, credit: Number(r.credit), user: { ...r.user, walletBalance: Number(r.user.walletBalance) } })) });
  } catch (e) { next(e); }
});

app.patch('/api/admin/reward-redemptions/:id', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = z.object({ action: z.enum(['approve','reject']), note: z.string().trim().max(250).optional() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid redemption decision.' });
    const request = await prisma.rewardRedemption.findUnique({ where: { id: req.params.id }, include: { user: { select: { id: true, loyaltyPoints: true } } } });
    if (!request) return res.status(404).json({ error: 'Redemption request not found.' });
    if (request.status !== 'Pending') return res.status(409).json({ error: 'This request has already been reviewed.' });
    if (body.data.action === 'approve' && await moneyOutGuard(req, res, { kind: 'reward-credit', amount: Number(request.credit), subjectId: request.userId, targetId: request.id })) return;
    await prisma.$transaction(async tx => {
      const moved = await tx.rewardRedemption.updateMany({ where: { id: request.id, status: 'Pending' }, data: { status: body.data.action === 'approve' ? 'Approved' : 'Rejected', adminNote: body.data.note || null, reviewedById: req.user.id, reviewedAt: new Date() } });
      if (moved.count !== 1) throw Object.assign(new Error('This request was already processed.'), { statusCode: 409 });
      if (body.data.action === 'approve') {
        const changed = await tx.user.updateMany({ where: { id: request.userId, loyaltyPoints: { gte: request.points } }, data: { loyaltyPoints: { decrement: request.points }, walletBalance: { increment: request.credit } } });
        if (changed.count !== 1) throw Object.assign(new Error('Customer no longer has enough points. Reject the request or contact the customer.'), { statusCode: 409 });
        await tx.walletTransaction.create({ data: { userId: request.userId, type: 'Credit', amount: request.credit, reference: `REDEEM-${request.id}`, note: `Admin-approved redemption of ${request.points} points` } });
      }
    });
    await notifyUser(request.userId, 'Promotion', body.data.action === 'approve' ? 'Reward redemption approved' : 'Reward redemption not approved', body.data.action === 'approve' ? `Your request was approved. GH₵${Number(request.credit).toFixed(2)} has been credited to your wallet.` : `Your reward redemption request was not approved.${body.data.note ? ` Reason: ${body.data.note}` : ''}`);
    await logAudit(req.user.id, `REWARD_REDEMPTION_${body.data.action.toUpperCase()}`, 'RewardRedemption', request.id, { note: body.data.note || null }, req);
    res.json({ ok: true, status: body.data.action === 'approve' ? 'Approved' : 'Rejected' });
  } catch (e) { if (e?.statusCode) return res.status(e.statusCode).json({ error: e.message }); next(e); }
});

app.get('/api/admin/referrals', auth, requireAdmin, async (_req, res, next) => {
  try {
    const referrals = await prisma.referral.findMany({ take: 500, orderBy: { createdAt: 'desc' }, include: { referrer: { select: { id: true, name: true, phone: true, email: true, loyaltyPoints: true, walletBalance: true } }, referred: { select: { id: true, name: true, phone: true, email: true, createdAt: true } } } });
    const campaigns = new Map((await prisma.referralCampaign.findMany({ select: { id: true, name: true } })).map(c => [c.id, c.name]));
    res.json({ referrals: referrals.map(r => ({ id: r.id, status: r.status, reward: Number(r.reward), promised: r.promisedReward === null ? null : Number(r.promisedReward), via: r.via, campaign: r.campaignId ? campaigns.get(r.campaignId) || 'Campaign' : null, qualified: r.status !== 'Pending', qualifiedAt: r.qualifiedAt, rewardedAt: r.rewardedAt, createdAt: r.createdAt, referrer: { ...r.referrer, walletBalance: Number(r.referrer.walletBalance) }, referred: r.referred })) });
  } catch (e) { next(e); }
});

// ---- Rewards & referral settings (everyone in the console can read; only the Super Admin can change) ----
const settingsOut = st => ({ enabled: st.enabled, pointsPerGhs: st.pointsPerGhs, minPoints: st.minPoints, tiers: st.tiers.map(t => ({ ...t })), referralEnabled: st.referralEnabled, referralReward: st.referralReward, referralMaxPerReferrer: st.referralMaxPerReferrer, redemptionCapPerCustomer: st.redemptionCapPerCustomer });
const campaignOut = (c, now, counts) => ({ id: c.id, name: c.name, reward: Number(c.reward), startsAt: c.startsAt, endsAt: c.endsAt, active: c.active, live: campaignIsLive(c, now), createdAt: c.createdAt, registered: counts?.registered || 0, converted: counts?.converted || 0, paid: counts?.paid || 0 });

app.get('/api/admin/coupons', auth, requireAdmin, async (_req, res, next) => {
  try {
    const coupons = await prisma.promoCode.findMany({ include: { _count: { select: { redemptions: true } } }, orderBy: { createdAt: 'desc' }, take: 500 });
    res.json({ coupons: coupons.map(({ _count, ...coupon }) => ({ ...coupon, value: Number(coupon.value), maxDiscount: coupon.maxDiscount == null ? null : Number(coupon.maxDiscount), redemptionCount: _count.redemptions })) });
  } catch (error) { next(error); }
});

app.post('/api/admin/coupons', adminAccountsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const body = z.object({
      code: z.string().trim().min(3).max(32),
      kind: z.enum(['FIXED', 'PERCENT']),
      value: z.number().positive().max(100000),
      maxDiscount: z.number().positive().optional(),
      maxUses: z.number().int().positive().max(1_000_000).optional(),
      perUserLimit: z.number().int().positive().max(100).optional(),
      startsAt: z.string().datetime().optional(),
      endsAt: z.string().datetime().optional()
    }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter valid coupon details.' });
    const code = normalizeCouponCode(body.data.code);
    if (!code || (body.data.kind === 'PERCENT' && body.data.value > 100)) return res.status(400).json({ error: 'Use a valid code and a percentage from 1 to 100.' });
    const startsAt = body.data.startsAt ? new Date(body.data.startsAt) : new Date();
    const endsAt = body.data.endsAt ? new Date(body.data.endsAt) : null;
    if (endsAt && endsAt <= startsAt) return res.status(400).json({ error: 'The expiry must be after the start date.' });
    const coupon = await prisma.promoCode.create({ data: {
      code, kind: body.data.kind, value: body.data.value,
      maxDiscount: body.data.maxDiscount,
      maxUses: body.data.maxUses,
      perUserLimit: body.data.perUserLimit,
      startsAt, endsAt, createdById: req.user.id
    } });
    await logAudit(req.user.id, 'COUPON_CREATED', 'PromoCode', coupon.id, { code, kind: coupon.kind }, req);
    res.status(201).json({ coupon: { ...coupon, value: Number(coupon.value), maxDiscount: coupon.maxDiscount == null ? null : Number(coupon.maxDiscount) } });
  } catch (error) {
    if (isPrismaCode(error, 'P2002')) return res.status(409).json({ error: 'That coupon code already exists.' });
    next(error);
  }
});

app.patch('/api/admin/coupons/:id', adminAccountsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const body = z.object({ active: z.boolean() }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose whether to activate this coupon.' });
    const coupon = await prisma.promoCode.update({ where: { id: req.params.id }, data: { active: body.data.active } });
    await logAudit(req.user.id, body.data.active ? 'COUPON_ACTIVATED' : 'COUPON_DEACTIVATED', 'PromoCode', coupon.id, { code: coupon.code }, req);
    res.json({ coupon: { ...coupon, value: Number(coupon.value), maxDiscount: coupon.maxDiscount == null ? null : Number(coupon.maxDiscount) } });
  } catch (error) { if (isPrismaCode(error, 'P2025')) return res.status(404).json({ error: 'Coupon not found.' }); next(error); }
});

app.get('/api/admin/rewards/settings', auth, requireAdmin, async (req, res, next) => {
  try {
    const settings = await loadRewardSettings(true);
    const [campaigns, rows] = await Promise.all([
      prisma.referralCampaign.findMany({ orderBy: { createdAt: 'desc' }, take: 50 }),
      prisma.referral.findMany({ select: { status: true, qualified: true, reward: true, promisedReward: true, campaignId: true, referrerId: true }, take: 20000 })
    ]);
    const sum = summarizeReferrals(rows);
    const names = new Map((sum.top.length ? await prisma.user.findMany({ where: { id: { in: sum.top.map(t => t.referrerId) } }, select: { id: true, name: true, phone: true } }) : []).map(u => [u.id, u]));
    const now = new Date();
    const perCampaign = new Map(sum.byCampaign.map(c => [c.campaignId, c]));
    res.json({
      canEdit: isSuperAdmin(req.user), settings: settingsOut(settings), defaults: settingsOut(DEFAULT_REWARD_SETTINGS),
      campaigns: campaigns.map(c => campaignOut(c, now, perCampaign.get(c.id))),
      standard: perCampaign.get(null) || { registered: 0, converted: 0, paid: 0 },
      stats: sum.total,
      top: sum.top.map(t => ({ name: names.get(t.referrerId)?.name || 'Customer', phone: names.get(t.referrerId)?.phone || '', registered: t.registered, converted: t.converted, paid: t.paid }))
    });
  } catch (e) { next(e); }
});

app.put('/api/admin/rewards/settings', adminAccountsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const checked = validateRewardSettings(req.body?.settings);
    if (!checked.ok) return res.status(400).json({ error: checked.errors[0], errors: checked.errors });
    if (!(await confirmAdminPassword(req, String(req.body?.password || '')))) return res.status(403).json({ error: 'Your password was not correct.' });
    const before = await loadRewardSettings(true);
    const v = checked.value;
    const data = { enabled: v.enabled, pointsPerGhs: v.pointsPerGhs, minPoints: v.minPoints, tiers: v.tiers, referralEnabled: v.referralEnabled, referralReward: v.referralReward, referralMaxPerReferrer: v.referralMaxPerReferrer, updatedById: req.user.id , redemptionCapPerCustomer: v.redemptionCapPerCustomer };
    await prisma.rewardSetting.upsert({ where: { id: 1 }, update: data, create: { id: 1, ...data } });
    const after = await loadRewardSettings(true);
    const changes = describeSettingsChange(before, after);
    await logAudit(req.user.id, 'REWARD_SETTINGS_CHANGED', 'RewardSetting', '1', { changes }, req);
    res.json({ ok: true, settings: settingsOut(after), changed: changes.length });
  } catch (e) { next(e); }
});

app.post('/api/admin/referral-campaigns', adminAccountsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const checked = validateCampaign(req.body, new Date());
    if (!checked.ok) return res.status(400).json({ error: checked.errors[0], errors: checked.errors });
    const c = await prisma.referralCampaign.create({ data: { ...checked.value, createdById: req.user.id } });
    await logAudit(req.user.id, 'REFERRAL_CAMPAIGN_CREATED', 'ReferralCampaign', c.id, { name: c.name, reward: Number(c.reward), startsAt: c.startsAt, endsAt: c.endsAt }, req);
    res.status(201).json({ campaign: campaignOut(c, new Date()) });
  } catch (e) { next(e); }
});

app.patch('/api/admin/referral-campaigns/:id', adminAccountsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const id = z.string().uuid().safeParse(req.params.id);
    const body = z.object({ active: z.boolean() }).safeParse(req.body);
    if (!id.success) return res.status(404).json({ error: 'Campaign not found.' });
    if (!body.success) return res.status(400).json({ error: 'Choose end or resume.' });
    const c = await prisma.referralCampaign.findUnique({ where: { id: id.data } });
    if (!c) return res.status(404).json({ error: 'Campaign not found.' });
    if (body.data.active && c.endsAt && c.endsAt <= new Date()) return res.status(409).json({ error: 'This campaign has already finished. Create a new one instead.' });
    const updated = await prisma.referralCampaign.update({ where: { id: c.id }, data: { active: body.data.active } });
    await logAudit(req.user.id, body.data.active ? 'REFERRAL_CAMPAIGN_RESUMED' : 'REFERRAL_CAMPAIGN_ENDED', 'ReferralCampaign', c.id, { name: c.name }, req);
    res.json({ campaign: campaignOut(updated, new Date()) });
  } catch (e) { next(e); }
});

// Pay a reward that is earned but was not paid automatically (programme was paused, or the referrer reached their limit).
app.post('/api/admin/referrals/:id/pay', adminAccountsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const id = z.string().uuid().safeParse(req.params.id);
    if (!id.success) return res.status(404).json({ error: 'Referral not found.' });
    if (!(await confirmAdminPassword(req, String(req.body?.password || '')))) return res.status(403).json({ error: 'Your password was not correct.' });
    const referral = await prisma.referral.findUnique({ where: { id: id.data } });
    if (!referral) return res.status(404).json({ error: 'Referral not found.' });
    if (referral.status !== 'Qualified') return res.status(409).json({ error: 'Only an earned, unpaid reward can be paid.' });
    const amount = Number(referral.reward);
    await prisma.$transaction(async tx => {
      const claimed = await tx.referral.updateMany({ where: { id: referral.id, status: 'Qualified' }, data: { status: 'Rewarded', rewardedAt: new Date() } });
      if (claimed.count !== 1) throw Object.assign(new Error('This reward was already paid.'), { statusCode: 409 });
      await tx.walletTransaction.create({ data: { userId: referral.referrerId, type: 'Credit', amount, reference: `REF-${referral.id}`, note: 'Referral reward paid by the administrator' } });
      await tx.user.update({ where: { id: referral.referrerId }, data: { walletBalance: { increment: amount } } });
    });
    await logAudit(req.user.id, 'REFERRAL_REWARD_PAID', 'Referral', referral.id, { amount, referrerId: referral.referrerId }, req);
    await notifyUser(referral.referrerId, 'Promotion', 'Referral reward paid', `Your referral reward of GH₵${amount.toFixed(2)} has been added to your wallet.`);
    res.json({ ok: true, amount });
  } catch (e) { if (e?.statusCode) return res.status(e.statusCode).json({ error: e.message }); next(e); }
});

app.get('/api/admin/visitors', auth, requireAdmin, async (_req, res, next) => {
  try {
    const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const [unique, events] = await Promise.all([prisma.visitorEvent.groupBy({ by: ['visitorId'], where: { createdAt: { gte: since } } }), prisma.visitorEvent.findMany({ where: { createdAt: { gte: since } }, orderBy: { createdAt: 'desc' }, take: 300, include: { user: { select: { name: true, phone: true, email: true } } } })]);
    res.json({ uniqueVisitors30Days: unique.length, events: events.map(v => ({ id: v.id, visitorId: v.visitorId, page: v.page, referrer: v.referrer, createdAt: v.createdAt, customer: v.user ? { name: v.user.name, phone: v.user.phone, email: v.user.email } : null })) });
  } catch (e) { next(e); }
});

app.get('/api/admin/orders/export.csv', auth, requireAdmin, async (_req, res, next) => {
  try {
    const orders = await prisma.order.findMany({ orderBy: { createdAt: 'desc' }, take: 20000 });
    const cell = v => { let t = String(v ?? ''); if (/^[=+\-@\t\r]/.test(t)) t = `'${t}`; return `"${t.replace(/"/g, '""')}"`; };
    const lines = [['Order ID','Phone','Network','GB','Price GHS','Payment Method','Payment Status','Order Status','Delivery Status','Created At','Delivered At'], ...orders.map(o => [o.id,maskPhone(o.phone),o.network,Number(o.gb),Number(o.price),o.method === 'Wallet' ? 'Wallet' : o.method === 'MTN_MoMo' ? 'MTN MoMo' : 'Paystack',o.paymentStatus,o.status,o.deliveryStatus,o.createdAt.toISOString(),o.deliveredAt?.toISOString() || ''])];
    res.setHeader('Content-Type', 'text/csv; charset=utf-8'); res.setHeader('Content-Disposition', 'attachment; filename="nebula-data-plus-orders.csv"');
    res.send('\uFEFF' + lines.map(row => row.map(cell).join(',')).join('\r\n'));
  } catch (e) { next(e); }
});

// ---- Abnormal-activity detection --------------------------------------------------------------------------------------
// Scores every money movement an administrator starts (wallet debit or credit, refund, reward payout). Normal ones go
// through exactly as before. Unusual ones are HELD: an Admin's request stops, the Super Admin is told, and it only works
// after the Super Admin approves that exact operation, once, within 30 minutes. See lib/anomaly.js for the rules.
const ANOMALY = loadAnomalyConfig(process.env);
const CLEARANCE_MINUTES = 30;
const adminActivity = createActivityTracker();
const superAdminActivity = createActivityTracker({ pauseAt: Infinity }); // the owner is watched but never paused, so they can always respond
setInterval(() => { adminActivity.sweep(); superAdminActivity.sweep(); }, 5 * 60 * 1000).unref();

async function notifySuperAdmin(title, message) {
  try {
    const owners = await prisma.user.findMany({ where: { role: 'admin', adminLevel: 'super_admin', isActive: true }, select: { id: true } });
    await Promise.all(owners.map(o => notifyUser(o.id, 'System', title, message)));
  } catch (error) { console.error('[alerts] could not notify the Super Admin:', error?.message || error); }
}

/** Save an alert. A held operation is unique per administrator and operation, so repeated clicking raises one alert. */
async function raiseAlert(data) {
  try {
    const created = await prisma.securityAlert.create({ data: {
      kind: data.kind, severity: data.severity || 'medium', status: data.status || 'Open', score: data.score || 0,
      fingerprint: data.fingerprint || null, actorId: data.actorId || null, subjectId: data.subjectId || null,
      amount: Number.isFinite(data.amount) ? data.amount : null, targetId: data.targetId ? String(data.targetId).slice(0, 80) : null,
      reasons: data.reasons || [], summary: String(data.summary || data.kind).slice(0, 300), ip: data.ip || null
    } });
    return { alert: created, duplicate: false };
  } catch (error) {
    if (error?.code === 'P2002' && data.fingerprint) {
      const existing = await prisma.securityAlert.findFirst({ where: { fingerprint: data.fingerprint, actorId: data.actorId, status: 'Held' } });
      if (existing) return { alert: existing, duplicate: true };
    }
    throw error;
  }
}

// One alert per cause per period (for example a login flood from one address), so a noisy attacker cannot flood the queue.
const alertedRecently = new Map();
async function alertOnce(key, ttlMs, data) {
  const now = Date.now();
  if ((alertedRecently.get(key) || 0) > now) return null;
  alertedRecently.set(key, now + ttlMs);
  if (alertedRecently.size > 5000) for (const [k, until] of alertedRecently) if (until <= now) alertedRecently.delete(k);
  try { const out = await raiseAlert(data); await notifySuperAdmin(data.severity === 'info' ? 'Security notice' : 'Security alert', data.summary); return out.alert; }
  catch (error) { console.error('[alerts] could not save alert:', error?.message || error); return null; }
}

async function flagUnusualAdminLogin(user, req) {
  try {
    const ip = req.ip;
    if (!ip) return;
    const prior = await prisma.auditLog.findMany({ where: { userId: user.id, action: 'ADMIN_LOGIN' }, orderBy: { createdAt: 'desc' }, take: 30, select: { ip: true } });
    if (prior.length === 0 || prior.some(p => p.ip === ip)) return;
    await alertOnce(`admin-new-ip|${user.id}|${ip}`, 6 * 60 * 60 * 1000, { kind: 'admin-new-ip', severity: 'medium', status: 'Open', actorId: user.id, ip, summary: `${user.name} signed in from a network address not used in their last ${prior.length} sign-ins (${ip}).` });
  } catch (error) { console.error('[alerts] new-address check failed:', error?.message || error); }
}

async function gatherMoneyOutContext({ actor, subjectId, kind, amount }) {
  const now = Date.now(), hour = new Date(now).getUTCHours();
  const since1 = new Date(now - 60 * 60 * 1000), since24 = new Date(now - 24 * 60 * 60 * 1000), since90d = new Date(now - 90 * 24 * 60 * 60 * 1000);
  const [subject, actorRows, subjectRows, debits, resets] = await Promise.all([
    subjectId ? prisma.user.findUnique({ where: { id: subjectId }, select: { createdAt: true, walletBalance: true, name: true } }) : null,
    prisma.auditLog.findMany({ where: { userId: actor.id, action: 'MONEY_OUT_EVALUATED', createdAt: { gte: since24 } }, select: { createdAt: true, details: true }, orderBy: { createdAt: 'desc' }, take: 300 }),
    subjectId ? prisma.auditLog.count({ where: { action: 'MONEY_OUT_EVALUATED', entity: 'User', entityId: subjectId, createdAt: { gte: since24 } } }) : 0,
    subjectId ? prisma.walletTransaction.findMany({ where: { userId: subjectId, type: 'Debit', createdAt: { gte: since90d } }, select: { amount: true }, orderBy: { createdAt: 'desc' }, take: 50 }) : [],
    subjectId ? prisma.auditLog.count({ where: { entity: 'User', entityId: subjectId, action: 'PASSWORD_RESET_COMPLETED', createdAt: { gte: since24 } } }) : 0
  ]);
  const parsed = actorRows.map(r => { try { return { at: r.createdAt, ...JSON.parse(r.details || '{}') }; } catch { return { at: r.createdAt }; } });
  const money2 = n => Math.round(Number(n) * 100) / 100;
  const debitAmounts = debits.map(d => Number(d.amount)).filter(Number.isFinite);
  return {
    kind, amount, hourUtc: hour,
    balance: subject && !kind.startsWith('points-') ? Number(subject.walletBalance) : undefined,
    accountAgeHours: subject ? (now - new Date(subject.createdAt).getTime()) / 3600000 : undefined,
    actorEventsLastHour: parsed.filter(r => r.at >= since1).length,
    actorTotalLast24h: parsed.reduce((sum, r) => sum + (Number(r.amount) || 0), 0),
    subjectEventsLast24h: subjectRows,
    subjectAverageDebit: debitAmounts.length ? debitAmounts.reduce((a, b) => a + b, 0) / debitAmounts.length : 0,
    subjectDebitSamples: kind.startsWith('points-') ? 0 : debitAmounts.length,
    unit: kind.startsWith('points-') ? 'points' : 'money',
    resetLast24h: resets > 0,
    sameAmountLast24h: parsed.filter(r => money2(r.amount) === money2(amount)).length,
    nearLimitLast24h: parsed.filter(r => Number(r.amount) >= ANOMALY.reviewAmount * 0.9 && Number(r.amount) < ANOMALY.reviewAmount).length,
    subjectName: subject?.name
  };
}

/**
 * Returns true when it has already answered the request (held), so the route must `return`.
 * Fails closed for Admins: if the safety check cannot run, nothing moves. The Super Admin is never held (they are the approver),
 * but unusual activity from that account still raises an alert.
 */
const pointsToCedis = points => Math.round(Number(points) * pointValueGhs() * 100) / 100; // valued at the live best redemption level

async function moneyOutGuard(req, res, { kind, amount, units, subjectId, targetId }) {
  const actor = req.user;
  try {
    const context = await gatherMoneyOutContext({ actor, subjectId, kind, amount });
    const verdict = assessMoneyOut(context, ANOMALY);
    await logAudit(actor.id, 'MONEY_OUT_EVALUATED', 'User', subjectId || null, { kind, amount, units: units ?? null, targetId: targetId || null, level: verdict.level, score: verdict.score }, req);
    if (verdict.level === ANOMALY_LEVELS.ALLOW) return false;
    const fp = moneyFingerprint({ kind, subjectId, targetId, amount: units ?? amount });
    const summary = summarizeAlert({ kind, amount, units, level: verdict.level, reasons: verdict.reasons, subjectName: context.subjectName });
    if (isSuperAdmin(actor)) {
      await alertOnce(`super-money|${fp}`, 10 * 60 * 1000, { kind, severity: 'info', status: 'Open', score: verdict.score, actorId: actor.id, subjectId, amount, targetId, reasons: verdict.reasons, summary: summary.replace(/ (held|blocked):/, ' allowed (Super Admin):'), ip: req.ip });
      return false;
    }
    // A Super Admin approval for this exact operation, given to this administrator, is good for one use.
    const used = await prisma.securityAlert.updateMany({ where: { fingerprint: fp, actorId: actor.id, status: 'Approved', consumedAt: null, expiresAt: { gt: new Date() } }, data: { status: 'Consumed', consumedAt: new Date() } });
    if (used.count === 1) { await logAudit(actor.id, 'MONEY_OUT_CLEARANCE_USED', 'User', subjectId || null, { kind, amount, targetId: targetId || null }, req); return false; }
    const { alert, duplicate } = await raiseAlert({ kind, severity: severityFor(verdict.level, verdict.score), status: 'Held', score: verdict.score, fingerprint: fp, actorId: actor.id, subjectId, amount, targetId, reasons: verdict.reasons, summary, ip: req.ip });
    if (!duplicate) {
      await logAudit(actor.id, 'MONEY_OUT_HELD', 'SecurityAlert', alert.id, { kind, amount, level: verdict.level, score: verdict.score }, req);
      await notifySuperAdmin('Held for your approval', summary);
    }
    res.status(423).json({
      error: `This ${kind.replace('-', ' ')} was held for Super Admin approval (${verdict.reasons.slice().sort((a, b) => b.points - a.points).slice(0, 2).map(r => r.text.replace(/\.$/, '')).join('; ')}). Nothing has been changed. Once the Super Admin approves it, submit it again within ${CLEARANCE_MINUTES} minutes.`,
      held: true, alertId: alert.id, level: verdict.level
    });
    return true;
  } catch (error) {
    console.error('[alerts] money-out check failed:', error?.message || error);
    if (isSuperAdmin(actor)) return false;
    res.status(503).json({ error: 'The safety check could not run, so nothing was changed. Please try again in a moment.' });
    return true;
  }
}

const ALERT_KIND_LABELS = { 'referral-burst': 'Many referral sign-ups', 'points-credit': 'Points credit', 'points-debit': 'Points debit', 'wallet-debit': 'Wallet debit', 'wallet-credit': 'Wallet credit', refund: 'Refund', 'reward-credit': 'Reward payout', 'withdrawal-attempt': 'Withdrawal attempt', 'admin-burst': 'Unusually fast admin activity', 'admin-new-ip': 'Admin sign-in from a new address', 'login-flood': 'Repeated failed sign-ins', 'ledger-mismatch': 'Money check failed', 'unmatched-payment': 'Payment needs matching' };

app.get('/api/admin/security-alerts', auth, requireAdmin, async (req, res, next) => {
  try {
    const sup = isSuperAdmin(req.user);
    const wanted = String(req.query.status || 'Held');
    const where = {};
    if (wanted !== 'all') where.status = ['Held', 'Open', 'Approved', 'Consumed', 'Rejected', 'Acknowledged'].includes(wanted) ? wanted : 'Held';
    if (!sup) { where.actorId = req.user.id; where.fingerprint = { not: null }; } // an Admin sees only their own held requests
    const rows = await prisma.securityAlert.findMany({ where, orderBy: { createdAt: 'desc' }, take: 200 });
    const ids = [...new Set(rows.flatMap(r => [r.actorId, r.subjectId, r.reviewedById]).filter(Boolean))];
    const people = new Map((ids.length ? await prisma.user.findMany({ where: { id: { in: ids } }, select: { id: true, name: true, email: true, phone: true } }) : []).map(u => [u.id, u]));
    const who = id => id && people.get(id) ? { name: people.get(id).name, email: people.get(id).email, phone: sup ? people.get(id).phone : undefined } : null;
    const [held, open] = await Promise.all([
      prisma.securityAlert.count({ where: { status: 'Held', ...(sup ? {} : { actorId: req.user.id }) } }),
      sup ? prisma.securityAlert.count({ where: { status: 'Open' } }) : 0
    ]);
    res.json({
      canDecide: sup, held, open,
      alerts: rows.map(r => ({ id: r.id, kind: r.kind, kindLabel: ALERT_KIND_LABELS[r.kind] || r.kind, severity: r.severity, status: r.status, score: r.score, amount: r.amount === null ? null : Number(r.amount), summary: r.summary, reasons: (Array.isArray(r.reasons) ? r.reasons : []).map(x => x.text), createdAt: r.createdAt, reviewedAt: r.reviewedAt, reviewNote: r.reviewNote, expiresAt: r.expiresAt, actor: who(r.actorId), subject: who(r.subjectId), reviewedBy: who(r.reviewedById), ip: sup ? r.ip : undefined }))
    });
  } catch (e) { next(e); }
});

app.post('/api/admin/security-alerts/:id/decision', adminAccountsLimiter, auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const id = z.string().uuid().safeParse(req.params.id);
    const body = z.object({ action: z.enum(['approve', 'reject', 'acknowledge']), note: z.string().trim().max(250).optional(), password: z.string().max(200).optional() }).safeParse(req.body);
    if (!id.success) return res.status(404).json({ error: 'Alert not found.' });
    if (!body.success) return res.status(400).json({ error: 'Choose approve, reject or acknowledge.' });
    const alert = await prisma.securityAlert.findUnique({ where: { id: id.data } });
    if (!alert) return res.status(404).json({ error: 'Alert not found.' });
    const now = new Date();
    const { action, note } = body.data;
    if (action === 'acknowledge') {
      if (alert.status !== 'Open') return res.status(409).json({ error: 'Only an information alert can be acknowledged.' });
      const done = await prisma.securityAlert.updateMany({ where: { id: alert.id, status: 'Open' }, data: { status: 'Acknowledged', reviewedById: req.user.id, reviewedAt: now, reviewNote: note || null } });
      if (done.count !== 1) return res.status(409).json({ error: 'This alert was already handled.' });
      await logAudit(req.user.id, 'SECURITY_ALERT_ACKNOWLEDGED', 'SecurityAlert', alert.id, { kind: alert.kind }, req);
      return res.json({ ok: true, status: 'Acknowledged' });
    }
    if (alert.status !== 'Held') return res.status(409).json({ error: 'Only a held request can be approved or rejected.' });
    if (action === 'approve') {
      // Releasing held money needs the Super Admin's password, fresh two-factor when it is on, and a written reason for serious cases.
      if (adminMfaApplies()) {
        const payload = verifySessionToken(req);
        if (!payload?.mfa || !Number.isFinite(payload?.mfaAt) || Date.now() - payload.mfaAt * 1000 > 10 * 60 * 1000) return res.status(403).json({ error: 'Sign in again with your two-factor code before approving held money.', code: 'FRESH_MFA_REQUIRED' });
      }
      if (!body.data.password || !(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Enter your own password to approve.' });
      if (['high', 'critical'].includes(alert.severity) && (!note || note.length < 5)) return res.status(400).json({ error: 'Write a reason (at least 5 characters) to release a high-risk request.' });
    }
    const status = action === 'approve' ? 'Approved' : 'Rejected';
    const done = await prisma.securityAlert.updateMany({ where: { id: alert.id, status: 'Held' }, data: { status, reviewedById: req.user.id, reviewedAt: now, reviewNote: note || null, expiresAt: action === 'approve' ? new Date(now.getTime() + CLEARANCE_MINUTES * 60 * 1000) : null } });
    if (done.count !== 1) return res.status(409).json({ error: 'This request was already handled.' });
    await logAudit(req.user.id, action === 'approve' ? 'MONEY_OUT_APPROVED' : 'MONEY_OUT_REJECTED', 'SecurityAlert', alert.id, { kind: alert.kind, amount: alert.amount === null ? null : Number(alert.amount), actorId: alert.actorId, note: note || null }, req);
    if (alert.actorId) await notifyUser(alert.actorId, 'System', action === 'approve' ? 'Held request approved' : 'Held request rejected', action === 'approve' ? `The Super Admin approved your held ${ALERT_KIND_LABELS[alert.kind] || 'request'}. Submit it again within ${CLEARANCE_MINUTES} minutes; the approval works once.` : `The Super Admin did not approve your held ${ALERT_KIND_LABELS[alert.kind] || 'request'}.${note ? ' Reason: ' + note : ''}`);
    res.json({ ok: true, status, validMinutes: action === 'approve' ? CLEARANCE_MINUTES : undefined });
  } catch (e) { next(e); }
});

// ---- Administrator management --------------------------------------------------------------------------------------
// One admin console, two levels, exactly ONE Super Admin (the owner). Every staff account keeps role = 'admin', so every existing admin, MFA, wallet, payment,
// supplier and customer check is untouched. Only the Super Admin may open this section. Each change needs the acting
// administrator's own password, is rate limited, and is written to the audit log with who did it.
const adminPasswordLimiter = rateLimit({ ...shared('adminPassword'), windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many password attempts. Please wait a few minutes and try again.' } });
const adminIdSchema = z.string().uuid();

/** Log a refused administrator-management action (who tried what) and answer with the rule that blocked it. */
async function refuseAdminAction(req, res, result, target) {
  await logAudit(req.user.id, result.attempt ? `ADMIN_${result.attempt}` : 'ADMIN_ACTION_BLOCKED', 'User', target?.id || null, { code: result.code, actorLevel: req.user.adminLevel || null }, req);
  return res.status(result.status).json({ error: result.error, code: result.code });
}

const withOwnerFlag = user => user && ({ ...user, isOwner: isOwnerEmail(user.email) });
const afterAdminChange = async (target, title, message) => { await notifyUser(target.id, 'System', title, message); };

app.get('/api/admin/administrators', auth, requireAdmin, async (req, res, next) => {
  try {
    const gate = canManageAdmins(req.user);
    if (!gate.ok) return refuseAdminAction(req, res, { ...gate, attempt: 'LIST_BLOCKED' }, null);
    const rows = await prisma.user.findMany({ where: { role: 'admin' }, orderBy: [{ isActive: 'desc' }, { createdAt: 'asc' }] });
    const byId = new Map(rows.map(r => [r.id, r]));
    const administrators = rows.map(r => publicAdmin(r, { isOwner: isOwnerEmail(r.email), createdBy: r.createdById && byId.get(r.createdById) ? { id: r.createdById, name: byId.get(r.createdById).name, email: byId.get(r.createdById).email } : null }));
    res.json({ administrators, you: req.user.id });
  } catch (e) { next(e); }
});

app.post('/api/admin/administrators', adminAccountsLimiter, auth, requireAdmin, async (req, res, next) => {
  try {
    const gate = checkCreate({ actor: req.user, level: req.body?.level ?? 'admin' });
    if (!gate.ok) return gate.status === 403 ? refuseAdminAction(req, res, gate, null) : res.status(gate.status).json({ error: gate.error, code: gate.code });
    const body = z.object({
      name: z.string().trim().min(2).max(100),
      email: z.string().trim().toLowerCase().email().max(254),
      level: z.literal('admin').optional(),
      newPassword: z.string().min(1).max(200),
      password: z.string().min(1).max(200)
    }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter a name, a valid email and a temporary password.' });
    if (!(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    const weak = checkAdminPassword(body.data.newPassword, body.data.email);
    if (weak) return res.status(400).json({ error: weak });
    const passwordHash = await argon2.hash(body.data.newPassword, PASSWORD_HASH_OPTIONS);
    let created = null;
    for (let attempt = 0; attempt < 5 && !created; attempt++) {
      try {
        created = await prisma.user.create({ data: {
          name: body.data.name, email: body.data.email, passwordHash, role: 'admin', adminLevel: 'admin',
          isActive: true, mustChangePassword: true, createdById: req.user.id,
          phone: `9${crypto.randomInt(100000000, 1000000000)}`.slice(0, 10) // staff accounts have no customer phone; the column is required and unique
        } });
      } catch (error) {
        if (error?.code !== 'P2002') throw error;
        if (String(error.meta?.target ?? '').includes('email')) return res.status(409).json({ error: 'That email address is already in use.', code: 'EMAIL_IN_USE' });
      }
    }
    if (!created) return res.status(503).json({ error: 'Could not create the account. Please try again.' });
    await logAudit(req.user.id, 'ADMIN_ACCOUNT_CREATED', 'User', created.id, { email: created.email, level: created.adminLevel }, req);
    res.status(201).json({ administrator: publicAdmin(created, { isOwner: false, createdBy: { id: req.user.id, name: req.user.name, email: req.user.email } }) });
  } catch (e) { next(e); }
});

app.patch('/api/admin/administrators/:id/status', adminAccountsLimiter, auth, requireAdmin, async (req, res, next) => {
  try {
    const gate = canManageAdmins(req.user);
    if (!gate.ok) return refuseAdminAction(req, res, { ...gate, attempt: 'STATUS_CHANGE_BLOCKED' }, { id: String(req.params.id).slice(0, 80) });
    const id = adminIdSchema.safeParse(req.params.id);
    const body = z.object({ active: z.boolean(), password: z.string().min(1).max(200) }).safeParse(req.body);
    if (!id.success) return res.status(404).json({ error: 'Administrator not found.' });
    if (!body.success) return res.status(400).json({ error: 'Choose activate or deactivate and enter your password.' });
    if (!(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    const target = withOwnerFlag(await prisma.user.findUnique({ where: { id: id.data } }));
    const verdict = checkStatusChange({ actor: req.user, target, active: body.data.active });
    if (!verdict.ok) return refuseAdminAction(req, res, verdict, target);
    const updated = await prisma.user.update({ where: { id: target.id }, data: body.data.active ? { isActive: true, deactivatedAt: null } : { isActive: false, deactivatedAt: new Date() } });
    if (body.data.active) deactivatedAdminIds.delete(updated.id); else deactivatedAdminIds.add(updated.id);
    await logAudit(req.user.id, body.data.active ? 'ADMIN_ACCOUNT_ACTIVATED' : 'ADMIN_ACCOUNT_DEACTIVATED', 'User', updated.id, { email: updated.email }, req);
    res.json({ administrator: publicAdmin(updated, { isOwner: isOwnerEmail(updated.email) }) });
  } catch (e) { next(e); }
});

// Administrator accounts are never hard-deleted, so the audit trail always points at a real person. Deactivate instead.
app.delete('/api/admin/administrators/:id', adminAccountsLimiter, auth, requireAdmin, async (req, res, next) => {
  try {
    const id = adminIdSchema.safeParse(req.params.id);
    const target = id.success ? withOwnerFlag(await prisma.user.findUnique({ where: { id: id.data } })) : null;
    const verdict = checkDelete({ actor: req.user, target });
    return refuseAdminAction(req, res, { ...verdict, attempt: verdict.attempt || 'DELETE_BLOCKED' }, target || { id: String(req.params.id).slice(0, 80) });
  } catch (e) { next(e); }
});

// A Super Admin gives another administrator a temporary password. It must be changed at the next sign-in, and the old sessions stop working.
app.post('/api/admin/administrators/:id/reset-password', adminAccountsLimiter, auth, requireAdmin, async (req, res, next) => {
  try {
    const gate = canManageAdmins(req.user);
    if (!gate.ok) return refuseAdminAction(req, res, { ...gate, attempt: 'PASSWORD_RESET_BLOCKED' }, { id: String(req.params.id).slice(0, 80) });
    const id = adminIdSchema.safeParse(req.params.id);
    const body = z.object({ newPassword: z.string().min(1).max(200), password: z.string().min(1).max(200) }).safeParse(req.body);
    if (!id.success) return res.status(404).json({ error: 'Administrator not found.' });
    if (!body.success) return res.status(400).json({ error: 'Enter a temporary password and your own password.' });
    if (!(await confirmAdminPassword(req, body.data.password))) return res.status(403).json({ error: 'Your password was not correct.' });
    const target = withOwnerFlag(await prisma.user.findUnique({ where: { id: id.data } }));
    const verdict = checkPasswordReset({ actor: req.user, target });
    if (!verdict.ok) return refuseAdminAction(req, res, verdict, target);
    const weak = checkAdminPassword(body.data.newPassword, target.email);
    if (weak) return res.status(400).json({ error: weak });
    const passwordHash = await argon2.hash(body.data.newPassword, PASSWORD_HASH_OPTIONS);
    await prisma.user.update({ where: { id: target.id }, data: { passwordHash, mustChangePassword: true } });
    passwordChangedAt.set(target.id, Date.now());
    await logAudit(req.user.id, 'ADMIN_PASSWORD_RESET', 'User', target.id, { email: target.email }, req);
    await afterAdminChange(target, 'Your password was reset', 'A Super Admin set a temporary password. Change it when you next sign in.');
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// Change your own password (required once after an account is created or reset by a Super Admin).
app.post('/api/admin/me/password', adminPasswordLimiter, auth, requireAdmin, async (req, res, next) => {
  try {
    const gate = checkSelfPasswordChange({ actor: withOwnerFlag(req.user) });
    if (!gate.ok) return res.status(gate.status).json({ error: gate.error, code: gate.code });
    const body = z.object({ currentPassword: z.string().min(1).max(200), newPassword: z.string().min(1).max(200) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter your current password and a new password.' });
    if (!(await confirmAdminPassword(req, body.data.currentPassword))) return res.status(403).json({ error: 'Your current password was not correct.' });
    if (body.data.newPassword === body.data.currentPassword) return res.status(400).json({ error: 'Choose a password you have not used before.' });
    const weak = checkAdminPassword(body.data.newPassword, req.user.email);
    if (weak) return res.status(400).json({ error: weak });
    const sessionPayload = verifySessionToken(req); // read before the change below, which makes this session's token fail verification
    const passwordHash = await argon2.hash(body.data.newPassword, PASSWORD_HASH_OPTIONS);
    // Succeeds only while the old password is still in place, so two simultaneous changes cannot overwrite each other.
    const changed = await prisma.user.updateMany({ where: { id: req.user.id, passwordHash: req.user.passwordHash }, data: { passwordHash, mustChangePassword: false } });
    if (changed.count !== 1) return res.status(409).json({ error: 'Your password was changed somewhere else. Please sign in again.' });
    passwordChangedAt.set(req.user.id, Date.now());
    await logAudit(req.user.id, 'ADMIN_PASSWORD_CHANGED', 'User', req.user.id, null, req);
    // End this session on purpose: the next sign-in goes through the full password and two-factor steps again.
    try { await revokeSession(sessionPayload); } catch (error) { console.error('[session] revocation after password change failed:', error.message); }
    res.clearCookie(COOKIE, { httpOnly: true, secure: isProd, sameSite: 'lax', path: '/' });
    res.json({ ok: true, signedOut: true });
  } catch (e) { next(e); }
});

// ---- Change approvals -----------------------------------------------------------------------------------------------
// Admins prepare website and catalogue changes; the Super Admin approves or rejects them. Every step is audited.
async function applyApprovedChange(row, reviewerId, req) {
  if (row.kind === 'website_settings') {
    const parsed = settingsSchema.safeParse(row.payload);
    if (!parsed.success) throw new Error('The saved website settings are no longer valid.');
    // Publish only the blocks the Admin changed, on top of what is live now, so nothing published since is undone.
    const merged = settingsSchema.safeParse(mergeSettings(await getSettings(), parsed.data, row.changes));
    if (!merged.success) throw new Error('The saved website settings are no longer valid.');
    await applyWebsiteSettings(merged.data, reviewerId, req);
  } else if (row.kind === 'bundle_create') {
    const parsed = bundleCreateSchema.safeParse(row.payload);
    if (!parsed.success) throw new Error('The saved bundle details are no longer valid.');
    try { await applyBundleCreate(parsed.data, reviewerId, req); }
    catch (e) { if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new Error(BUNDLE_EXISTS); throw e; }
  } else if (row.kind === 'bundle_update') {
    const parsed = bundleUpdateSchema.safeParse(row.payload);
    if (!parsed.success) throw new Error('The saved bundle details are no longer valid.');
    // Apply only the fields the Admin changed, checked against the bundle as it is now.
    const current = await prisma.bundle.findUnique({ where: { id: row.targetId } });
    if (!current) throw new Error('That bundle no longer exists.');
    const picked = pickChangedFields(parsed.data, row.changes);
    if (!Object.keys(picked).length) throw new Error('There is nothing left to apply.');
    const nextPrice = picked.price ?? Number(current.price);
    const nextAgent = 'agentPrice' in picked ? picked.agentPrice : (current.agentPrice == null ? null : Number(current.agentPrice));
    if (nextAgent != null && nextAgent > nextPrice) throw new Error('Agent price cannot be higher than the retail price.');
    if (!(await applyBundleUpdate(row.targetId, picked, reviewerId, req))) throw new Error('That bundle no longer exists.');
  } else throw new Error('Unknown change type.');
}

const adminNamesFor = async ids => {
  const users = await prisma.user.findMany({ where: { id: { in: [...new Set(ids.filter(Boolean))] } }, select: { id: true, name: true, email: true } });
  return Object.fromEntries(users.map(u => [u.id, u]));
};

app.get('/api/admin/change-requests', auth, requireAdmin, async (req, res, next) => {
  try {
    const canReview = isSuperAdmin(req.user);
    const where = canReview ? {} : { requestedById: req.user.id };
    const [rows, pendingCount] = await Promise.all([
      prisma.changeRequest.findMany({ where, orderBy: { createdAt: 'desc' }, take: 100 }),
      prisma.changeRequest.count({ where: { ...where, status: 'Pending' } })
    ]);
    const names = await adminNamesFor(rows.flatMap(r => [r.requestedById, r.reviewedById]));
    const ordered = [...rows.filter(r => r.status === 'Pending'), ...rows.filter(r => r.status !== 'Pending')];
    res.json({ requests: ordered.map(r => publicChangeRequest(r, names)), pendingCount, canReview });
  } catch (e) { next(e); }
});

app.post('/api/admin/change-requests/:id/review', adminAccountsLimiter, auth, requireAdmin, async (req, res, next) => {
  try {
    const id = adminIdSchema.safeParse(req.params.id);
    const body = z.object({ action: z.enum(['approve', 'reject']), note: z.string().trim().max(250).optional() }).safeParse(req.body);
    const request = id.success ? await prisma.changeRequest.findUnique({ where: { id: id.data } }) : null;
    const verdict = checkReview({ actor: req.user, request: id.success ? request : null, action: body.success ? body.data.action : null });
    if (!verdict.ok) {
      if (verdict.status === 403) await logAudit(req.user.id, 'CHANGE_REVIEW_BLOCKED', 'ChangeRequest', id.success ? id.data : null, { code: verdict.code }, req);
      return res.status(verdict.status).json({ error: verdict.error, code: verdict.code });
    }
    const approve = body.data.action === 'approve';
    // Claim the request first: only one review can win, even if two arrive together.
    const claimed = await prisma.changeRequest.updateMany({ where: { id: request.id, status: 'Pending' }, data: { status: approve ? 'Approved' : 'Rejected', reviewedById: req.user.id, reviewedAt: new Date(), reviewNote: body.data.note || null } });
    if (claimed.count !== 1) return res.status(409).json({ error: 'This change was already reviewed.', code: 'NOT_PENDING' });
    if (approve) {
      try { await applyApprovedChange(request, req.user.id, req); }
      catch (error) {
        const reason = String(error?.message || 'The change could not be applied.').slice(0, 300);
        await prisma.changeRequest.update({ where: { id: request.id }, data: { status: 'Failed', applyError: reason } });
        await logAudit(req.user.id, 'CHANGE_APPROVAL_FAILED', 'ChangeRequest', request.id, { kind: request.kind, reason }, req);
        await notifyUser(request.requestedById, 'System', 'Your change could not be applied', reason);
        return res.status(409).json({ error: reason, code: 'APPLY_FAILED' });
      }
    }
    await logAudit(req.user.id, approve ? 'CHANGE_APPROVED' : 'CHANGE_REJECTED', 'ChangeRequest', request.id, { kind: request.kind, summary: request.summary, requestedBy: request.requestedById, note: body.data.note || null }, req);
    await notifyUser(request.requestedById, 'System', approve ? 'Your change was approved' : 'Your change was rejected', `${request.summary}${body.data.note ? ` Note: ${body.data.note}` : ''}`);
    const fresh = await prisma.changeRequest.findUnique({ where: { id: request.id } });
    const names = await adminNamesFor([fresh.requestedById, fresh.reviewedById]);
    res.json({ changeRequest: publicChangeRequest(fresh, names) });
  } catch (e) { next(e); }
});

app.post('/api/admin/change-requests/:id/cancel', adminAccountsLimiter, auth, requireAdmin, async (req, res, next) => {
  try {
    const id = adminIdSchema.safeParse(req.params.id);
    const request = id.success ? await prisma.changeRequest.findUnique({ where: { id: id.data } }) : null;
    const verdict = checkCancel({ actor: req.user, request });
    if (!verdict.ok) return res.status(verdict.status).json({ error: verdict.error, code: verdict.code });
    const done = await prisma.changeRequest.updateMany({ where: { id: request.id, status: 'Pending', requestedById: req.user.id }, data: { status: 'Cancelled', reviewedAt: new Date() } });
    if (done.count !== 1) return res.status(409).json({ error: 'This change was already reviewed.', code: 'NOT_PENDING' });
    await logAudit(req.user.id, 'CHANGE_CANCELLED', 'ChangeRequest', request.id, { kind: request.kind, summary: request.summary }, req);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get('/api/admin/audit-logs', auth, requireAdmin, async (_req, res, next) => { try { const logs = await prisma.auditLog.findMany({ include: { user: { select: { email: true, name: true } } }, orderBy: { createdAt: 'desc' }, take: 500 }); res.json({ logs }); } catch (e) { next(e); } });

app.get('/api/admin/wallet-reconciliation', auth, requireAdmin, async (_req, res, next) => {
  try {
    const start = new Date(); start.setHours(0,0,0,0); const end = new Date(start); end.setDate(end.getDate()+1);
    const [intents, credits, pending] = await Promise.all([
      prisma.walletFundingIntent.findMany({ where: { createdAt: { gte: start, lt: end } }, include: { user: { select: { id: true, name: true, email: true } } }, orderBy: { createdAt: 'desc' }, take: 1000 }),
      prisma.walletTransaction.findMany({ where: { type: 'Credit', createdAt: { gte: start, lt: end }, note: 'Paystack wallet funding' }, select: { userId: true, amount: true, reference: true, createdAt: true }, take: 1000 }),
      prisma.walletFundingIntent.count({ where: { status: 'Pending', createdAt: { lt: new Date(Date.now() - 30 * 60 * 1000) } } })
    ]);
    const creditRefs = new Set(credits.map(x => x.reference));
    const rows = intents.map(i => ({ id: i.id, customerId: i.userId, customer: i.user?.name || i.user?.email || i.userId, reference: i.reference, expectedAmount: Number(i.amount), status: i.status, credited: creditRefs.has(i.reference), createdAt: i.createdAt, issue: i.status === 'Completed' && !creditRefs.has(i.reference) ? 'Completed intent has no matching wallet ledger credit' : i.status === 'Pending' && i.createdAt < new Date(Date.now()-30*60*1000) ? 'Pending for more than 30 minutes' : null }));
    const orphanCredits = credits.filter(c => !intents.some(i => i.reference === c.reference)).map(c => ({ reference: c.reference, customerId: c.userId, amount: Number(c.amount), issue: 'Paystack wallet credit has no matching funding intent' }));
    const issues = rows.filter(r => r.issue).length + orphanCredits.length;
    res.json({ date: start.toISOString().slice(0,10), totals: { intents: intents.length, verifiedDeposits: intents.filter(i => i.status === 'Completed').length, creditedAmount: credits.reduce((n,c)=>n+Number(c.amount),0), pendingOlderThan30Minutes: pending, issues }, rows, orphanCredits, status: issues ? 'review' : 'matched' });
  } catch (e) { next(e); }
});

app.get('/api/admin/reconciliation', auth, requireAdmin, async (_req, res, next) => { try { const start = new Date(); start.setHours(0, 0, 0, 0); const end = new Date(start); end.setDate(end.getDate() + 1); const paid = await prisma.order.aggregate({ where: { paidAt: { gte: start, lt: end }, paymentStatus: 'Paid', paymentProvider: 'Paystack' }, _sum: { price: true }, _count: { _all: true } }); const orderTotal = Number(paid._sum.price || 0); let paystackTotal = 0; if (PAYSTACK_SECRET_KEY) { for (let page = 1; page <= 10; page++) { const r = await fetch(`https://api.paystack.co/transaction?perPage=100&page=${page}`, { headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}` } }); const d = await r.json().catch(() => ({})); if (!r.ok || !d.status) break; const txs = d.data || []; for (const t of txs) { const dt = new Date(t.paid_at || t.created_at); if (t.status === 'success' && t.currency === 'GHS' && dt >= start && dt < end) paystackTotal += Number(t.amount || 0) / 100; } if (txs.length < 100) break; } } const difference = Number((paystackTotal - orderTotal).toFixed(2)); res.json({ date: start.toISOString().slice(0, 10), paystackTotal, orderTotal, difference, status: Math.abs(difference) < 0.01 ? 'matched' : 'review', paidOrders: paid._count._all }); } catch (e) { next(e); } });

app.post('/api/admin/orders/:id/recheck-mtn-verification', auth, requireAdmin, async (req, res, next) => {
  try {
    await logAudit(req.user.id, 'ORDER_MTN_RECHECK', 'Order', String(req.params.id).slice(0, 80), null, req);
    const order = await prisma.order.findUnique({ where: { id: req.params.id } });
    if (!order) return res.status(404).json({ error: 'Order not found.' });
    if (order.network !== 'MTN' || !isMtnVerificationPending(order) || order.paymentStatus !== 'Paid' || order.deliveredAt || order.providerOrderReference) {
      return res.status(409).json({ error: 'Only paid MTN orders awaiting verification can be rechecked.' });
    }
    const result = await verifyNotifyBeneficiary(order.phone);
    if (result.unavailable) {
      await prisma.order.update({ where: { id: order.id }, data: {
        lastDeliveryError: `${MTN_VERIFICATION_PENDING_PREFIX}${result.message}`,
        deliveryStatus: 'Queued', status: 'Processing',
        deliveryLockedUntil: new Date(Date.now() + NOTIFY_VERIFICATION_RECHECK_MS)
      } });
      return res.status(503).json({ verified: false, pending: true, error: result.message });
    }
    if (!result.eligible) {
      await prisma.order.update({ where: { id: order.id }, data: {
        lastDeliveryError: `${MTN_VERIFICATION_PENDING_PREFIX}${result.message}`,
        deliveryStatus: 'Queued', status: 'Processing',
        deliveryLockedUntil: new Date(Date.now() + NOTIFY_VERIFICATION_RECHECK_MS)
      } });
      return res.json({ verified: false, pending: true, message: result.message });
    }
    await prisma.order.update({ where: { id: order.id }, data: {
      lastDeliveryError: null, deliveryStatus: 'Queued', status: 'Processing',
      deliveryLockedUntil: null, deliveryAttempts: 0
    } });
    await notifyUser(order.userId, 'Delivery', 'MTN number verified', 'Your MTN number has been approved. Your data order is now being submitted for delivery.');
    kickDelivery(order.id);
    liveDeliveryChanged();
    return res.json({ verified: true, message: 'Number verified. Delivery has been queued.' });
  } catch (error) { next(error); }
});

app.patch('/api/admin/orders/:id/status', auth, requireAdmin, async (req, res, next) => {
  try {
    const parsed = statusSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid status.' });
    const { status: target, manualDeliveryConfirmed, confirmationNote } = parsed.data;
    const id = req.params.id;
    const existing = await prisma.order.findUnique({ where: { id } });
    if (!existing) return res.status(404).json({ error: 'Order not found.' });
    const paid = existing.paymentStatus === 'Paid';

    if (existing.deliveryStatus === 'Delivered') {
      return res.status(409).json({ error: target === 'Completed' ? 'This order is already marked delivered.' : 'A delivered order cannot be moved back to another status.' });
    }

    if (target === 'Completed') {
      if (!paid) return res.status(400).json({ error: 'An unpaid order cannot be marked Completed.' });
      if (!manualDeliveryConfirmed || !confirmationNote) return res.status(400).json({ error: 'Manual delivery confirmation and a confirmation note are required.' });
      // Atomic, so the worker and an admin can never both finalise the same order. Rewards and messages then run exactly once.
      const done = await prisma.order.updateMany({
        where: { id, paymentStatus: 'Paid', deliveredAt: null, deliveryStatus: { not: 'Delivered' } },
        data: { status: 'Completed', deliveryStatus: 'Delivered', deliveredAt: new Date(), deliveryProvider: 'Manual admin confirmation', deliveryLockedUntil: null, lastDeliveryError: null }
      });
      if (done.count !== 1) return res.status(409).json({ error: 'This order was just updated by someone else. Refresh and try again.' });
      await logAudit(req.user.id, 'ORDER_MANUAL_DELIVERY_CONFIRMED', 'Order', id, { status: 'Completed', confirmationNote }, req);
      await runDeliveredEffects(id);
    } else if (target === 'Failed') {
      // Also stops the delivery worker. Refunds are not automatic when an admin fails an order by hand.
      await prisma.order.update({ where: { id }, data: { status: 'Failed', deliveryStatus: 'Failed', deliveryLockedUntil: null } });
    } else if (target === 'Processing') {
      if (!paid) return res.status(400).json({ error: 'Only paid orders can be moved to Processing.' });
      await prisma.order.update({ where: { id }, data: { status: 'Processing', deliveryStatus: 'Queued', deliveryAttempts: 0, deliveryLockedUntil: null, lastDeliveryError: null } });
      kickDelivery(id);
    } else {
      if (paid) return res.status(400).json({ error: 'A paid order cannot be moved back to Pending.' });
      await prisma.order.update({ where: { id }, data: { status: 'Pending' } });
    }

    const order = await prisma.order.findUnique({ where: { id } });
    if (target !== 'Completed') await logAudit(req.user.id, 'ORDER_STATUS_CHANGED', 'Order', id, { from: existing.status, to: order.status }, req);
    await safely('live-broadcast', liveDeliveryChanged);
    res.json({ order: { id: order.id, status: order.status, deliveryStatus: order.deliveryStatus } });
  } catch (error) {
    if (isPrismaCode(error, 'P2025')) return res.status(404).json({ error: 'Order not found.' });
    next(error);
  }
});

// =============================================================================================
// Airtime, MTN AFA, MTN Mashup and WAEC result checkers (Notify reseller API)
// The customer pays US (wallet or Paystack). We then buy from Notify with our own Notify wallet.
// Notify's airtime / AFA / checker endpoints have no idempotency key, so an order is sent AT MOST ONCE:
// a definite rejection is refunded, an uncertain outcome is held for an administrator, nothing is ever auto-resent.
// =============================================================================================
const BASE_PRODUCTS = [
  { kind: 'airtime', code: 'AIRTIME', name: 'Other amount', description: 'Any amount you choose', sortOrder: 9999, active: true },
  { kind: 'afa', code: 'AFA', name: 'MTN AFA Registration', description: 'Register an MTN AFA SIM', network: 'MTN', sortOrder: 0, active: false },
  { kind: 'checker', code: 'WASSCE', name: 'WASSCE Result Checker', description: 'WAEC WASSCE result checker serial and PIN', sortOrder: 0, active: false },
  { kind: 'checker', code: 'BECE', name: 'BECE Result Checker', description: 'WAEC BECE result checker serial and PIN', sortOrder: 1, active: false }
];
const SERVICE_LABEL = { airtime: 'Airtime', afa: 'AFA registration', checker: 'Result checker', mashup: 'MTN Mashup' };
const SERVICE_MAX_ATTEMPTS = 5;
const nameSchema = z.string().trim().min(3).max(100).regex(/^[\p{L}\p{M}][\p{L}\p{M} .'’-]{2,99}$/u, 'Enter the full name as it appears on the Ghana Card.');
const townSchema = z.string().trim().min(2).max(60).regex(/^[\p{L}\p{M}0-9][\p{L}\p{M}0-9 .,'’/-]{1,59}$/u, 'Enter a valid town or city.');
const serviceBase = { phone: phoneSchema, method: z.enum(['Paystack', 'Wallet']), email: z.string().trim().email().max(254).optional() };
const serviceOrderSchema = z.discriminatedUnion('service', [
  // A fixed airtime product (AIR-MTN-500) carries its own network and amount. Only the "Other amount" product (AIRTIME) takes them from the customer.
  z.object({ service: z.literal('airtime'), productCode: z.string().trim().regex(AIRTIME_ORDER_CODE_RE).optional().default('AIRTIME'), network: z.enum(AIRTIME_NETWORKS).optional(), amount: z.number().finite().optional(), ...serviceBase }),
  z.object({ service: z.literal('afa'), productCode: z.string().trim().regex(AFA_ORDER_CODE_RE).optional().default('AFA'), fullName: nameSchema, ghanaCard: z.string().trim().max(30), town: townSchema, ...serviceBase }),
  z.object({ service: z.literal('checker'), checkerType: z.enum(CHECKER_TYPES), ...serviceBase }),
  z.object({ service: z.literal('mashup'), productCode: z.string().trim().regex(MASHUP_CODE_RE), ...serviceBase })
]);
const serviceVerifyLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false, ...shared('service-verify'), message: { error: 'Too many payment checks. Please wait a few minutes and try again.' } });
const serviceLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 40, standardHeaders: 'draft-7', legacyHeaders: false, ...shared('service'), message: { error: 'Too many purchase attempts. Please try again later.' } });

async function seedServiceProducts() {
  // One row per service holds the service-level switch. Its first creation also marks the one-time seeding of default airtime amounts,
  // so amounts an administrator later deletes are never brought back.
  const firstRun = !(await prisma.serviceProduct.findUnique({ where: { code: SERVICE_ROWS.airtime } }));
  for (const kind of SERVICE_KINDS) {
    await prisma.serviceProduct.upsert({ where: { code: SERVICE_ROWS[kind] }, update: {}, create: { kind: 'service', code: SERVICE_ROWS[kind], name: SERVICE_NAMES[kind], description: kind, price: 0, active: true } });
  }
  // Prices and switches are never overwritten once an administrator has saved them.
  for (const p of BASE_PRODUCTS) await prisma.serviceProduct.upsert({ where: { code: p.code }, update: {}, create: { ...p, price: 0 } });
  if (firstRun) {
    const rows = [];
    AIRTIME_NETWORKS.forEach((network) => AIRTIME_DENOMINATIONS.forEach(amount => rows.push({ kind: 'airtime', code: airtimeProductCode(network, amount), name: `${network} GH₵${amount}`, description: '', network, price: amount, discountPct: 0, active: true, sortOrder: amount })));
    await prisma.serviceProduct.createMany({ data: rows, skipDuplicates: true });
  }
}

const serviceTestSalesBlocked = () => NOTIFY_MODE !== 'live' && /^sk_live_/.test(PAYSTACK_SECRET_KEY || '') && process.env.ALLOW_SERVICE_TEST_SALES !== 'true';
const serviceNeedsNotify = kind => kind !== 'mashup';
/** What the environment allows, independent of admin switches: no Notify key, or test mode with live money, closes airtime/AFA/checkers. */
const serviceEnvironmentState = kind => (serviceNeedsNotify(kind) && (!NOTIFY_API_KEY || serviceTestSalesBlocked())) ? 'temporary' : 'enabled';

/** The service-level switch (Airtime, AFA, Mashup, Checkers), combined with the environment. A missing row counts as enabled. */
function serviceLevelState(kind, rows) {
  return combineStates(stateOfRow(rows[SERVICE_ROWS[kind]] || { active: true }), serviceEnvironmentState(kind));
}
/** The real state of one product: its own switch, its service, the environment, and whether it has a usable price. */
function effectiveProductState(p, rows) {
  if (!p) return 'disabled';
  let own = stateOfRow(p);
  if (own === 'enabled' && p.code !== 'AIRTIME' && !(Number(p.price) > 0)) own = 'temporary';
  return combineStates(serviceLevelState(p.kind, rows), own);
}
async function serviceRowMap() {
  const rows = await prisma.serviceProduct.findMany({ where: { kind: 'service' } });
  return Object.fromEntries(rows.map(r => [r.code, r]));
}

const publicServiceProduct = (p, rows) => {
  const state = effectiveProductState(p, rows);
  const face = p.kind === 'airtime' && p.code !== 'AIRTIME' ? Number(p.price) : null;
  return {
    code: p.code, kind: p.kind, name: p.name, description: p.description || '', network: p.network || null,
    face, price: p.kind === 'airtime' ? (face == null ? null : airtimeCustomerPrice(face, p.discountPct)) : Number(p.price),
    discountPct: p.kind === 'airtime' ? Number(p.discountPct) : 0, state, available: state === 'enabled'
  };
};

let serviceCatalogCache = { at: 0, body: null };
const invalidateServiceCatalog = () => { serviceCatalogCache = { at: 0, body: null }; };
app.get('/api/services/catalog', generalLimiter, async (_req, res) => {
  try {
    if (serviceCatalogCache.body && Date.now() - serviceCatalogCache.at < 15000) return res.json(serviceCatalogCache.body);
    const [all, settings] = await Promise.all([prisma.serviceProduct.findMany({ orderBy: [{ sortOrder: 'asc' }, { name: 'asc' }] }), getSettings()]);
    const rows = Object.fromEntries(all.filter(p => p.kind === 'service').map(r => [r.code, r]));
    // Disabled products are not shown at all; temporarily unavailable ones are shown but cannot be bought.
    const items = all.filter(p => p.kind !== 'service').map(p => publicServiceProduct(p, rows)).filter(p => p.state !== 'disabled');
    const body = {
      simulated: NOTIFY_MODE !== 'live',
      services: Object.fromEntries(SERVICE_KINDS.map(k => [k, serviceLevelState(k, rows)])),
      airtime: { min: AIRTIME_MIN_GHS, max: AIRTIME_MAX_GHS, custom: items.find(p => p.code === 'AIRTIME') || null, products: items.filter(p => p.kind === 'airtime' && p.code !== 'AIRTIME') },
      afa: items.filter(p => p.kind === 'afa'),
      checkers: items.filter(p => p.kind === 'checker'),
      mashup: items.filter(p => p.kind === 'mashup'),
      networkStatus: settings?.content?.networkStatus || {}
    };
    serviceCatalogCache = { at: Date.now(), body };
    res.json(body);
  } catch (error) {
    console.error('[services] catalog failed. Has `npx prisma migrate deploy` been run?', String(error?.message || error).slice(0, 200));
    res.status(503).json({ error: 'Services are being set up. Please try again shortly.' });
  }
});

// ---- Ordering -------------------------------------------------------------------------------
async function serviceUserFromSession(req) {
  const payload = await getActiveSessionPayload(req);
  if (!payload?.sub) return null;
  const user = await prisma.user.findUnique({ where: { id: payload.sub }, select: { id: true, role: true, email: true } });
  return user?.role === 'customer' ? user : null;
}

app.post('/api/services/orders', serviceLimiter, async (req, res, next) => {
  try {
    const parsed = serviceOrderSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message && !/^Invalid|Required/i.test(parsed.error.issues[0].message) ? parsed.error.issues[0].message : 'Please check the details you entered.' });
    const input = parsed.data;
    const user = await serviceUserFromSession(req);
    if (input.method === 'Wallet' && !user) return res.status(401).json({ error: 'Login is required to pay with your wallet.' });
    if (input.method === 'Paystack' && !PAYSTACK_SECRET_KEY) return res.status(503).json({ error: 'Card and Mobile Money payments are not available right now. No payment has been taken.' });
    // One key per purchase attempt (wallet AND Paystack). Pressing Pay twice, a retry after a lost reply or a second tab can never create or charge a second order.
    const serviceScope = user ? user.id : `ip-${req.ip}`;
    const suppliedServiceKey = scopedIdempotencyKey(serviceScope, req.get('Idempotency-Key'));
    const serviceFingerprint = crypto.createHash('sha256').update(`${serviceScope}|${JSON.stringify(input)}|${Math.floor(Date.now() / 300000)}`).digest('hex').slice(0, 40);
    const idemKey = suppliedServiceKey || `auto:${serviceFingerprint}`;
    if (idemKey) {
      const existing = await prisma.serviceOrder.findUnique({ where: { clientIdempotencyKey: idemKey } });
      if (existing) return replayServiceOrder(res, existing, user, input);
    }

    // The server decides what is sold and at what price. The browser only says which product it wants.
    const [settings, rows] = await Promise.all([getSettings(), serviceRowMap()]);
    const paused = net => { const st = settings?.content?.networkStatus?.[net]; return st?.state === 'paused' ? `${net} orders are paused right now.${st.note ? ' ' + st.note : ''} No payment has been taken.` : null; };
    const blockedBy = (p, label) => { const st = effectiveProductState(p, rows); return st === 'enabled' ? null : unavailableMessage(st, label); };
    let product, price, cost = null, face = null, network = null, details = {}, productName;
    if (input.service === 'airtime') {
      product = await prisma.serviceProduct.findUnique({ where: { code: input.productCode } });
      if (!product || product.kind !== 'airtime') return res.status(409).json({ error: 'This airtime amount is no longer available. Please choose another.' });
      const why = blockedBy(product, product.code === 'AIRTIME' ? 'Airtime' : product.name);
      if (why) return res.status(503).json({ error: why });
      if (product.code === 'AIRTIME') {
        if (!input.network) return res.status(400).json({ error: 'Choose a network.' });
        if (!validAirtimeAmount(input.amount)) return res.status(400).json({ error: `Enter an amount from GH₵${AIRTIME_MIN_GHS} to GH₵${AIRTIME_MAX_GHS}, with at most two decimal places.` });
        network = input.network; face = round2(input.amount); productName = `${network} airtime`;
      } else {
        network = product.network; face = round2(product.price); productName = product.name;
      }
      const stopped = paused(network); if (stopped) return res.status(503).json({ error: stopped });
      price = airtimeCustomerPrice(face, product.discountPct);
      cost = airtimeCostPrice(face);
    } else if (input.service === 'afa') {
      product = await prisma.serviceProduct.findUnique({ where: { code: input.productCode } });
      if (!product || product.kind !== 'afa') return res.status(409).json({ error: 'This AFA product is no longer available. Please choose another.' });
      const why = blockedBy(product, 'AFA registration'); if (why) return res.status(503).json({ error: why });
      const card = normaliseGhanaCard(input.ghanaCard);
      if (!card) return res.status(400).json({ error: 'Enter the Ghana Card number like GHA-123456789-0.' });
      const stopped = paused('MTN'); if (stopped) return res.status(503).json({ error: stopped });
      network = 'MTN'; price = round2(product.price); cost = product.costPrice == null ? null : round2(product.costPrice);
      details = { fullName: input.fullName, ghanaCard: card, town: input.town };
      productName = product.name;
    } else if (input.service === 'checker') {
      product = await prisma.serviceProduct.findUnique({ where: { code: input.checkerType } });
      if (!product || product.kind !== 'checker') return res.status(409).json({ error: 'This result checker is no longer available.' });
      const why = blockedBy(product, `${input.checkerType} result checker`); if (why) return res.status(503).json({ error: why });
      price = round2(product.price); cost = product.costPrice == null ? null : round2(product.costPrice);
      details = { checkerType: input.checkerType };
      productName = product.name;
    } else {
      product = await prisma.serviceProduct.findUnique({ where: { code: input.productCode } });
      if (!product || product.kind !== 'mashup') return res.status(409).json({ error: 'This Mashup offer is no longer available. Please choose another.' });
      const why = blockedBy(product, 'This Mashup offer'); if (why) return res.status(503).json({ error: why });
      const stopped = paused('MTN'); if (stopped) return res.status(503).json({ error: stopped });
      network = 'MTN'; price = round2(product.price); cost = product.costPrice == null ? null : round2(product.costPrice);
      productName = product.name;
    }

    if (!(price > 0)) return res.status(409).json({ error: 'This item has no price yet. No payment has been taken.' });
    if (input.method === 'Wallet') {
      // A double tap without an idempotency key: an identical wallet order seconds ago is the same purchase.
      const recent = await prisma.serviceOrder.findFirst({ where: { userId: user.id, method: 'Wallet', service: input.service, productCode: product.code, phone: input.phone, price, createdAt: { gt: new Date(Date.now() - 15000) } }, orderBy: { createdAt: 'desc' } });
      if (recent) return res.status(200).json({ order: publicServiceOrder(recent, { showResult: true }), replayed: true });
    }

    const wallet = input.method === 'Wallet';
    let order;
    for (let attempt = 0; attempt < 5 && !order; attempt++) {
      const id = `SVC-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
      try {
        order = await prisma.$transaction(async tx => {
          if (wallet) {
            const debited = await tx.user.updateMany({ where: { id: user.id, walletBalance: { gte: price } }, data: { walletBalance: { decrement: price } } });
            if (debited.count !== 1) { const e = new Error('Insufficient wallet balance.'); e.statusCode = 400; throw e; }
          }
          const created = await tx.serviceOrder.create({ data: {
            id, userId: user?.id || null, service: input.service, productCode: product.code, productName, network, phone: input.phone,
            faceValue: face, price, costSnapshot: cost, details, method: wallet ? 'Wallet' : 'Paystack', clientIdempotencyKey: idemKey,
            paymentStatus: wallet ? 'Paid' : 'Unpaid', paidAt: wallet ? new Date() : null, status: wallet ? 'Processing' : 'Pending', stage: wallet ? 'Queued' : 'Unpaid'
          } });
          if (wallet) await tx.walletTransaction.create({ data: { userId: user.id, type: 'Debit', amount: price, reference: `SVCORDER-${created.id}`, note: `${SERVICE_LABEL[input.service]} ${created.id}` } });
          return created;
        });
      } catch (error) {
        if (error?.statusCode) return res.status(error.statusCode).json({ error: error.message });
        if (idemKey && isPrismaCode(error, 'P2002')) {
          const winner = await prisma.serviceOrder.findUnique({ where: { clientIdempotencyKey: idemKey } });
          if (winner) return replayServiceOrder(res, winner, user, input);
        }
        if (!isPrismaCode(error, 'P2002')) throw error;
      }
    }
    if (!order) return res.status(503).json({ error: 'Could not create a unique order number. Please try again.' });

    if (wallet) {
      await fulfilServiceOrder(order.id);
      const latest = await prisma.serviceOrder.findUnique({ where: { id: order.id } });
      return res.status(201).json({ order: publicServiceOrder(latest || order, { showResult: true }) });
    }

    // Paystack: reserve our own reference first so every payment can always be matched back to its order.
    const email = input.email || user?.email;
    if (!email) { await prisma.serviceOrder.update({ where: { id: order.id }, data: { status: 'Failed', stage: 'Failed', lastError: 'No email for payment receipt.' } }); return res.status(400).json({ error: 'Enter an email address for your payment receipt.' }); }
    const reference = `SVC-PAY-${crypto.randomBytes(12).toString('hex')}`;
    await prisma.serviceOrder.update({ where: { id: order.id }, data: { paymentReference: reference, paymentStatus: 'Pending' } });
    const response = await httpFetch('https://api.paystack.co/transaction/initialize', {
      method: 'POST', headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, amount: paystackCharge(price), currency: 'GHS', reference, metadata: { serviceOrderId: order.id, service: input.service, product: productName }, channels: ['mobile_money'] })
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.status) {
      await prisma.serviceOrder.updateMany({ where: { id: order.id, paymentStatus: 'Pending' }, data: { status: 'Failed', stage: 'Failed', paymentStatus: 'Failed', lastError: 'Could not start the payment.' } });
      return res.status(400).json({ error: data.message || 'Could not start the payment. Nothing was charged.' });
    }
    await prisma.serviceOrder.update({ where: { id: order.id }, data: { details: { ...details, paystackAccessCode: data.data.access_code } } });
    res.status(201).json({ order: publicServiceOrder({ ...order, paymentReference: reference }), accessCode: data.data.access_code, reference });
  } catch (error) { next(error); }
});

// The same purchase attempt arrived again. Never create a second order: report the first, or let the customer finish the SAME payment.
async function replayServiceOrder(res, existing, user, input) {
  if (existing.service !== input.service || existing.phone !== input.phone || existing.method !== input.method || (existing.userId || null) !== (user?.id || null)) {
    return res.status(409).json({ error: 'This purchase attempt was already used. Please refresh the page and try again.' });
  }
  const own = Boolean(user && existing.userId === user.id);
  if (existing.method === 'Wallet') return res.status(200).json({ order: publicServiceOrder(existing, { showResult: own }), replayed: true });
  if (existing.paymentStatus === 'Paid' || existing.paymentStatus === 'Refunded') return res.status(200).json({ order: publicServiceOrder(existing, { showResult: false }), replayed: true, alreadyPaid: true, reference: existing.paymentReference });
  if (existing.status === 'Failed' || !existing.paymentReference) return res.status(409).json({ error: 'The previous attempt did not go through. Nothing was charged. Please try again.' });
  // Maybe the customer already paid and only the confirmation was lost: check with Paystack before offering to pay again.
  try {
    const { httpOk, body } = await paystackVerifyTransaction(existing.paymentReference);
    const tx = body?.data;
    if (httpOk && body?.status && tx?.status === 'success' && checkPaystackTransactionForService(tx, existing, paystackCharge(existing.price)).ok) {
      if (await markServiceOrderPaid(existing, existing.paymentReference, Number(tx.amount) / 100, null)) await fulfilServiceOrder(existing.id);
      return res.status(200).json({ order: publicServiceOrder(existing, { showResult: false }), replayed: true, alreadyPaid: true, reference: existing.paymentReference });
    }
  } catch (error) { console.error('[service-replay]', String(error?.message || error).slice(0, 160)); }
  const accessCode = existing.details && typeof existing.details === 'object' ? existing.details.paystackAccessCode : null;
  if (!accessCode) return res.status(409).json({ error: 'The previous attempt could not be resumed. Nothing was charged. Please try again.' });
  return res.status(200).json({ order: publicServiceOrder(existing), accessCode, reference: existing.paymentReference, replayed: true });
}

// Atomically move a service order from unpaid to paid. Safe to call from verify and the webhook at the same time.
async function markServiceOrderPaid(order, reference, paidAmount, req) {
  const claimed = await prisma.serviceOrder.updateMany({
    where: { id: order.id, paymentReference: reference, paymentStatus: { in: ['Unpaid', 'Pending'] } },
    data: { paymentStatus: 'Paid', paidAt: new Date(), status: 'Processing', stage: 'Queued', lockedUntil: null }
  });
  if (claimed.count !== 1) return false;
  await logAudit(order.userId, 'SERVICE_PAYMENT_VERIFIED', 'ServiceOrder', order.id, { reference, amount: paidAmount }, req);
  await notifyUser(order.userId, 'Payment', 'Payment confirmed', `Payment for ${SERVICE_LABEL[order.service].toLowerCase()} order ${order.id} has been confirmed.`);
  return true;
}

app.post('/api/services/paystack/verify', serviceVerifyLimiter, async (req, res, next) => {
  try {
    if (!PAYSTACK_SECRET_KEY) return res.status(503).json({ error: 'Paystack verification is not configured.' });
    const body = z.object({ orderId: z.string().trim().regex(/^SVC-[A-Z0-9]{6,20}$/), reference: z.string().trim().min(3).max(150) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Invalid payment verification details.' });
    const order = await prisma.serviceOrder.findUnique({ where: { id: body.data.orderId } });
    if (!order) return res.status(404).json({ error: 'Order not found.' });
    if (order.paymentStatus === 'Paid') return res.json({ verified: true, order: publicServiceOrder(order, { showResult: true }), alreadyPaid: true });
    if (!['Unpaid', 'Pending'].includes(order.paymentStatus)) return res.status(409).json({ error: 'This order can no longer be paid.' });
    if (!order.paymentReference || order.paymentReference !== body.data.reference) return res.status(400).json({ error: 'Payment reference does not match this order.' });
    const { httpOk, body: result } = await paystackVerifyTransaction(body.data.reference);
    const tx = result?.data;
    if (httpOk && result?.status && ['pending', 'ongoing', 'processing'].includes(tx?.status)) return res.status(202).json({ verified: false, pending: true, order: publicServiceOrder(order) });
    if (!httpOk || !result?.status || tx?.status !== 'success') return res.status(400).json({ error: 'Paystack payment could not be verified.' });
    const check = checkPaystackTransactionForService(tx, order, paystackCharge(order.price));
    if (!check.ok) return res.status(400).json({ error: check.reason });
    const paid = await markServiceOrderPaid(order, body.data.reference, Number(tx.amount) / 100, req);
    if (paid) await fulfilServiceOrder(order.id);
    const latest = await prisma.serviceOrder.findUnique({ where: { id: order.id } });
    res.json({ verified: latest?.paymentStatus === 'Paid', order: latest ? publicServiceOrder(latest, { showResult: true }) : null, alreadyPaid: !paid });
  } catch (error) { next(error); }
});

// ---- Fulfilment -----------------------------------------------------------------------------
function serviceRequestFor(order) {
  const d = order.details && typeof order.details === 'object' ? order.details : {};
  if (order.service === 'airtime') return { path: '/airtime', body: buildAirtimeRequest({ phone: order.phone, network: order.network, amount: Number(order.faceValue) }) };
  if (order.service === 'checker') return { path: '/result-checker', body: buildCheckerRequest({ checkerType: d.checkerType || order.productCode, phone: order.phone }) };
  if (order.service === 'afa') return { path: '/afa-register', body: buildAfaRequest({ fullName: d.fullName, ghanaCard: d.ghanaCard, town: d.town, phone: order.phone }) };
  return null;
}

async function refundServiceToWallet(order, reason) {
  if (!order.userId) return false;
  return prisma.$transaction(async tx => {
    const claimed = await tx.serviceOrder.updateMany({
      where: { id: order.id, paymentStatus: 'Paid', refundStatus: { in: ['None', 'Pending'] }, status: { not: 'Completed' } },
      data: { paymentStatus: 'Refunded', refundStatus: 'Refunded', status: 'Failed', stage: 'Failed', lockedUntil: null, lastError: String(reason || 'Refunded').slice(0, 500) }
    });
    if (claimed.count !== 1) return false;
    await tx.user.update({ where: { id: order.userId }, data: { walletBalance: { increment: order.price } } });
    await tx.walletTransaction.create({ data: { userId: order.userId, type: 'Refund', amount: order.price, reference: `SVCREFUND-${order.id}`, note: `Refund for ${SERVICE_LABEL[order.service]} ${order.id}` } });
    return true;
  });
}

// A definite failure: Notify did nothing. Wallet customers are refunded at once; Paystack customers are queued for an administrator.
async function failServiceOrder(orderId, reason) {
  const order = await prisma.serviceOrder.findUnique({ where: { id: orderId } });
  if (!order || order.status === 'Completed') return;
  const label = SERVICE_LABEL[order.service];
  if (order.method === 'Wallet' && await refundServiceToWallet(order, reason)) {
    await notifyUser(order.userId, 'Payment', `${label} order failed — refund issued`, `Order ${order.id} could not be completed. GH₵${Number(order.price).toFixed(2)} has been returned to your wallet.`);
    return;
  }
  const marked = await prisma.serviceOrder.updateMany({ where: { id: order.id, paymentStatus: 'Paid', refundStatus: 'None' }, data: { status: 'Failed', stage: 'Failed', refundStatus: 'Pending', lockedUntil: null, lastError: String(reason || 'Failed').slice(0, 500) } });
  if (marked.count === 1) {
    await notifyUser(order.userId, 'Payment', `${label} order failed`, `Order ${order.id} could not be completed. A refund of GH₵${Number(order.price).toFixed(2)} is being arranged.`);
    await notifyAdmins('Payment', `${label} order needs a refund`, `Order ${order.id} (GH₵${Number(order.price).toFixed(2)}) failed after payment. Refund it under Admin > Airtime, AFA & Checkers.`);
  }
}

async function completeServiceOrder(order, { providerReference, result, providerResponse } = {}) {
  const done = await prisma.serviceOrder.updateMany({
    where: { id: order.id, status: { not: 'Completed' }, refundStatus: 'None' },
    data: { status: 'Completed', stage: 'Done', completedAt: new Date(), lockedUntil: null, lastError: null, ...(providerReference ? { providerReference: String(providerReference).slice(0, 150) } : {}), ...(result ? { result } : {}), ...(providerResponse ? { providerResponse } : {}) }
  });
  if (done.count === 1) {
    await notifyUser(order.userId, 'Delivery', `${SERVICE_LABEL[order.service]} completed`, order.service === 'checker' ? `Your ${order.productName} is ready. Open Services > Orders to see it.` : `Order ${order.id} has been completed.`);
    return true;
  }
  return false;
}

async function holdServiceOrder(order, reason, raw = null) {
  const held = await prisma.serviceOrder.updateMany({ where: { id: order.id, stage: 'Submitting' }, data: { stage: 'Held', lockedUntil: null, lastError: `Outcome unknown: ${reason}`.slice(0, 500), ...(raw ? { providerResponse: raw } : {}) } });
  if (held.count === 1) await notifyAdmins('Delivery', `${SERVICE_LABEL[order.service]} order on hold`, `Order ${order.id} was paid but Notify's answer was unclear (${String(reason).slice(0, 160)}). It was NOT resent. Check Notify, then complete or refund it under Admin > Airtime, AFA & Checkers.`);
}

async function fulfilServiceOrder(orderId) {
  try {
    await loadRuntimeSecrets();
    const claimed = await prisma.serviceOrder.updateMany({
      where: { id: orderId, paymentStatus: 'Paid', stage: 'Queued', refundStatus: 'None', OR: [{ lockedUntil: null }, { lockedUntil: { lt: new Date() } }] },
      data: { stage: 'Submitting', attempts: { increment: 1 }, lockedUntil: new Date(Date.now() + 120000) }
    });
    if (claimed.count !== 1) return;
    const order = await prisma.serviceOrder.findUnique({ where: { id: orderId } });
    if (order.service === 'mashup') {
      // Notify's API has no Mashup endpoint, so these are fulfilled by hand and marked complete by an administrator.
      await prisma.serviceOrder.update({ where: { id: order.id }, data: { stage: 'ManualQueue', status: 'Processing', lockedUntil: null } });
      await notifyAdmins('Delivery', 'New MTN Mashup order', `Order ${order.id}: ${order.productName} for ${order.phone}. Send it, then mark it complete under Admin > Airtime, AFA & Checkers.`);
      return;
    }
    if (!NOTIFY_API_KEY) {
      // Nothing was sent, so waiting is safe.
      const first = order.lastError !== 'Notify credentials are not configured.';
      await prisma.serviceOrder.update({ where: { id: order.id }, data: { stage: 'Queued', attempts: { decrement: 1 }, lockedUntil: new Date(Date.now() + 300000), lastError: 'Notify credentials are not configured.' } });
      if (first) await notifyAdmins('System', 'Notify credentials missing', `Order ${order.id} is paused. Configure the active Notify API key before it can be delivered.`);
      return;
    }
    const request = serviceRequestFor(order);
    let httpStatus = 0, parsed = null, networkError = false;
    try {
      const response = await fetch(`${NOTIFY_API_BASE}${request.path}`, {
        method: 'POST', signal: AbortSignal.timeout(25000),
        headers: { 'x-api-key': NOTIFY_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(request.body)
      });
      httpStatus = response.status;
      parsed = await response.json().catch(() => null);
    } catch (error) { networkError = true; console.error('[service-fulfil]', order.id, String(error?.message || error).slice(0, 160)); }

    const verdict = classifyServiceResponse(httpStatus, parsed, networkError);
    const raw = JSON.stringify(parsed ?? {}).slice(0, 4000);
    if (verdict.outcome === 'success' && NOTIFY_MODE === 'live' && isSandboxAnswer(parsed)) {
      // A test-mode answer on a live site means the wrong key is configured. Never hand a customer a simulated PIN or airtime.
      await notifyAdmins('System', 'Notify key is in SANDBOX mode', `Order ${order.id} got a simulated answer from Notify while the site is set to live. Check the live API key. The order is on hold and was not delivered.`);
      return holdServiceOrder(order, 'Notify answered in sandbox mode while the site is live (wrong API key?).', raw);
    }
    if (verdict.outcome === 'success') {
      if (order.service === 'checker') {
        const card = extractChecker(parsed);
        if (!card) return holdServiceOrder(order, 'Notify accepted the order but the serial and PIN were missing from the answer.', raw);
        await completeServiceOrder(order, { providerReference: parsed?.reference, result: card, providerResponse: raw });
      } else if (order.service === 'airtime') {
        await completeServiceOrder(order, { providerReference: parsed?.reference, providerResponse: raw });
      } else {
        // AFA registrations are queued at Notify and processed by its administrators: submitted, not yet complete.
        const ok = await prisma.serviceOrder.updateMany({ where: { id: order.id, stage: 'Submitting' }, data: { stage: 'Submitted', status: 'Processing', lockedUntil: null, lastError: null, providerReference: String(parsed?.reference || '').slice(0, 150) || null, providerResponse: raw } });
        if (ok.count === 1) await notifyUser(order.userId, 'Delivery', 'AFA registration submitted', `Order ${order.id} has been submitted and is being processed.`);
      }
      await logAudit(order.userId, 'SERVICE_ORDER_SUBMITTED', 'ServiceOrder', order.id, { service: order.service, providerReference: parsed?.reference || null }, null);
    } else if (verdict.outcome === 'rejected') {
      // Notify refused before doing anything, so refunding is safe.
      await prisma.serviceOrder.updateMany({ where: { id: order.id, stage: 'Submitting' }, data: { providerResponse: raw, lockedUntil: null } });
      if (/balance|insufficient|fund|wallet/i.test(verdict.reason)) await notifyAdmins('System', 'Notify wallet may be empty', `Order ${order.id} was refused: ${verdict.reason}. Top up the Notify wallet.`);
      await failServiceOrder(order.id, `Notify refused: ${verdict.reason}`);
    } else if (verdict.outcome === 'retry') {
      if (order.attempts >= SERVICE_MAX_ATTEMPTS) await failServiceOrder(order.id, 'Notify was too busy after several tries.');
      else await prisma.serviceOrder.updateMany({ where: { id: order.id, stage: 'Submitting' }, data: { stage: 'Queued', lockedUntil: new Date(Date.now() + 60000), lastError: verdict.reason } });
    } else {
      await holdServiceOrder(order, verdict.reason, raw);
    }
  } catch (error) { console.error('[service-fulfil]', orderId, error?.message || error); }
}

// Runs every minute: pick up paid orders left Queued (e.g. a restart right after payment) and hold anything stuck mid-send.
async function serviceSweep() {
  const now = new Date();
  const queued = await prisma.serviceOrder.findMany({ where: { stage: 'Queued', paymentStatus: 'Paid', refundStatus: 'None', OR: [{ lockedUntil: null }, { lockedUntil: { lt: now } }] }, orderBy: { createdAt: 'asc' }, take: 10 });
  for (const o of queued) await fulfilServiceOrder(o.id);
  const stuck = await prisma.serviceOrder.findMany({ where: { stage: 'Submitting', lockedUntil: { lt: now } }, take: 20 });
  for (const o of stuck) {
    const held = await prisma.serviceOrder.updateMany({ where: { id: o.id, stage: 'Submitting', lockedUntil: { lt: now } }, data: { stage: 'Held', lockedUntil: null, lastError: 'Outcome unknown: the server stopped while this order was being sent to Notify.' } });
    if (held.count === 1) await notifyAdmins('Delivery', `${SERVICE_LABEL[o.service]} order on hold`, `Order ${o.id} was interrupted while being sent. It was NOT resent. Check Notify, then complete or refund it.`);
  }
}

// ---- Customer views -------------------------------------------------------------------------
app.post('/api/services/track', trackLimiter, async (req, res, next) => {
  try {
    const body = z.object({ orderId: z.string().trim().toUpperCase().regex(/^SVC-[A-Z0-9]{6,20}$/), phone: phoneSchema }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Enter the order reference and the 10-digit phone number used.' });
    const order = await prisma.serviceOrder.findUnique({ where: { id: body.data.orderId } });
    // Unknown order and wrong phone give the same answer so references cannot be probed.
    if (!order || order.phone !== body.data.phone) return res.status(404).json({ error: 'No order matches those details.' });
    res.json({ order: publicServiceOrder(order, { showResult: true }) });
  } catch (error) { next(error); }
});

app.get('/api/services/mine', auth, requireCustomer, async (req, res, next) => {
  try {
    const service = SERVICE_KINDS.includes(String(req.query.service)) ? String(req.query.service) : undefined;
    const orders = await prisma.serviceOrder.findMany({ where: { userId: req.user.id, ...(service ? { service } : {}) }, orderBy: { createdAt: 'desc' }, take: 200 });
    res.json({ orders: orders.map(o => publicServiceOrder(o, { showResult: true })) });
  } catch (error) { next(error); }
});

// ---- Administrator tools --------------------------------------------------------------------
async function fetchNotifyWallet() {
  if (!NOTIFY_API_KEY) return { ok: false, message: 'No Notify key is configured for the active mode.' };
  try {
    const response = await httpFetch(`${NOTIFY_API_BASE}/wallet`, { headers: { 'x-api-key': NOTIFY_API_KEY, Accept: 'application/json' } });
    const body = await response.json().catch(() => ({}));
    const balance = extractWalletBalance(body);
    if (!response.ok) return { ok: false, message: String(body?.message || `Notify answered HTTP ${response.status}.`).slice(0, 200) };
    return { ok: balance !== null, balance, mode: body?.mode || NOTIFY_MODE, message: balance === null ? 'Notify did not return a balance.' : '' };
  } catch (error) { return { ok: false, message: `Could not reach Notify: ${String(error?.message || error).slice(0, 120)}` }; }
}

app.get('/api/admin/services/overview', auth, requireAdmin, async (_req, res, next) => {
  try {
    const [stages, paid, wallet] = await Promise.all([
      prisma.serviceOrder.groupBy({ by: ['stage'], _count: { _all: true }, where: { paymentStatus: { in: ['Paid', 'Refunded'] } } }),
      prisma.serviceOrder.groupBy({ by: ['service'], where: { paymentStatus: 'Paid', status: 'Completed' }, _sum: { price: true, costSnapshot: true }, _count: { _all: true } }),
      fetchNotifyWallet()
    ]);
    const stageCounts = Object.fromEntries(stages.map(s => [s.stage, s._count._all]));
    const refundsPending = await prisma.serviceOrder.count({ where: { refundStatus: { in: ['Pending', 'Review'] } } });
    res.json({
      mode: NOTIFY_MODE, keyConfigured: Boolean(NOTIFY_API_KEY), testSalesBlocked: serviceTestSalesBlocked(), wallet, stageCounts, refundsPending,
      needsAttention: (stageCounts.Held || 0) + (stageCounts.ManualQueue || 0) + (stageCounts.Submitted || 0) + refundsPending,
      sales: paid.map(p => ({ service: p.service, orders: p._count._all, revenue: Number(p._sum.price || 0), cost: p._sum.costSnapshot == null ? null : Number(p._sum.costSnapshot) }))
    });
  } catch (error) { next(error); }
});

const productUpdateSchema = z.object({
  name: z.string().trim().min(2).max(100).optional(),
  description: z.string().trim().max(200).optional(),
  price: z.number().finite().min(0).max(100000).optional(),
  costPrice: z.number().finite().min(0).max(100000).nullable().optional(),
  discountPct: z.number().finite().min(0).max(NOTIFY_AIRTIME_COMMISSION_PCT).optional(),
  active: z.boolean().optional(),
  outOfStock: z.boolean().optional(),
  state: z.enum(['enabled', 'disabled', 'temporary']).optional()
});
function productProblem(next) {
  const priced = !['airtime', 'service'].includes(next.kind);
  const price = Number(next.price), cost = next.costPrice == null ? null : Number(next.costPrice);
  if (priced && next.active && !next.outOfStock && !(price > 0)) return 'Set a selling price above zero before enabling this product.';
  if (priced && cost !== null && price < cost) return 'The selling price cannot be lower than your cost price.';
  return null;
}
app.get('/api/admin/services/products', auth, requireAdmin, async (_req, res, next) => {
  try {
    const products = await prisma.serviceProduct.findMany({ orderBy: [{ kind: 'asc' }, { sortOrder: 'asc' }, { name: 'asc' }] });
    res.json({ products: products.map(p => ({ code: p.code, kind: p.kind, name: p.name, description: p.description || '', network: p.network, price: Number(p.price), costPrice: p.costPrice == null ? null : Number(p.costPrice), discountPct: Number(p.discountPct), active: p.active, outOfStock: p.outOfStock, state: stateOfRow(p), deletable: DELETABLE_CODE_RE.test(p.code) })) });
  } catch (error) { next(error); }
});

app.put('/api/admin/services/products/:code', auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const body = productUpdateSchema.safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: body.error.issues[0]?.path?.[0] === 'discountPct' ? `The airtime discount cannot be more than ${NOTIFY_AIRTIME_COMMISSION_PCT}% (Notify's own discount).` : 'Check the values you entered.' });
    const before = await prisma.serviceProduct.findUnique({ where: { code: req.params.code } });
    if (!before) return res.status(404).json({ error: 'Product not found.' });
    if (body.data.state) { body.data.active = body.data.state !== 'disabled'; body.data.outOfStock = body.data.state === 'temporary'; delete body.data.state; }
    // An airtime product's amount is fixed when it is created (delete it and add a new one to change it); a service row only has a switch.
    if (before.kind === 'airtime') delete body.data.price;
    if (before.kind === 'service') for (const k of ['name', 'description', 'price', 'costPrice', 'discountPct']) delete body.data[k];
    const merged = { ...before, ...body.data };
    const problem = productProblem(merged);
    if (problem) return res.status(400).json({ error: problem });
    const updated = await prisma.serviceProduct.update({ where: { code: before.code }, data: body.data });
    const changes = {};
    for (const key of Object.keys(body.data)) if (String(before[key] ?? '') !== String(updated[key] ?? '')) changes[key] = { before: before[key] == null ? null : String(before[key]), after: updated[key] == null ? null : String(updated[key]) };
    await logAudit(req.user.id, before.kind === 'service' ? 'SERVICE_SWITCH_UPDATED' : 'SERVICE_PRODUCT_UPDATED', 'ServiceProduct', updated.code, changes, req);
    invalidateServiceCatalog();
    res.json({ ok: true });
  } catch (error) { next(error); }
});

const productCreateSchema = z.preprocess(v => ({ kind: 'mashup', ...(v && typeof v === 'object' ? v : {}) }), z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('airtime'), network: z.enum(AIRTIME_NETWORKS), amount: z.number().finite(), discountPct: z.number().finite().min(0).max(NOTIFY_AIRTIME_COMMISSION_PCT).optional().default(0) }),
  z.object({ kind: z.literal('afa'), name: z.string().trim().min(2).max(100), description: z.string().trim().max(200).optional().default(''), price: z.number().finite().positive().max(100000), costPrice: z.number().finite().min(0).max(100000).nullable().optional() }),
  z.object({ kind: z.literal('mashup'), name: z.string().trim().min(2).max(100), description: z.string().trim().max(200).optional().default(''), price: z.number().finite().positive().max(100000), costPrice: z.number().finite().min(0).max(100000).nullable().optional() })
]));
app.post('/api/admin/services/products', auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    const body = productCreateSchema.safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Check the details: a name and a selling price above zero, or a network and an amount for airtime.' });
    const d = body.data;
    let data;
    if (d.kind === 'airtime') {
      if (!validAirtimeAmount(d.amount)) return res.status(400).json({ error: `Enter an amount from GH₵${AIRTIME_MIN_GHS} to GH₵${AIRTIME_MAX_GHS}, with at most two decimal places.` });
      data = { kind: 'airtime', code: airtimeProductCode(d.network, d.amount), name: `${d.network} GH₵${round2(d.amount)}`, description: '', network: d.network, price: round2(d.amount), discountPct: d.discountPct, active: true, sortOrder: Math.round(d.amount) };
      try { await prisma.serviceProduct.create({ data }); }
      catch (error) { if (isPrismaCode(error, 'P2002')) return res.status(409).json({ error: `${d.network} GH₵${round2(d.amount)} already exists.` }); throw error; }
    } else {
      if (d.costPrice != null && d.price < d.costPrice) return res.status(400).json({ error: 'The selling price cannot be lower than your cost price.' });
      const prefix = d.kind === 'afa' ? 'AFA' : 'MASHUP';
      let created;
      for (let attempt = 0; attempt < 5 && !created; attempt++) {
        const code = `${prefix}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
        try { created = await prisma.serviceProduct.create({ data: { kind: d.kind, code, network: 'MTN', name: d.name, description: d.description, price: d.price, costPrice: d.costPrice ?? null, active: true } }); data = created; }
        catch (error) { if (!isPrismaCode(error, 'P2002')) throw error; }
      }
      if (!created) return res.status(503).json({ error: 'Could not create the product. Please try again.' });
    }
    await logAudit(req.user.id, 'SERVICE_PRODUCT_CREATED', 'ServiceProduct', data.code, { name: data.name, price: Number(data.price) }, req);
    invalidateServiceCatalog();
    res.status(201).json({ ok: true, code: data.code });
  } catch (error) { next(error); }
});

app.delete('/api/admin/services/products/:code', auth, requireAdmin, requireSuperAdmin, async (req, res, next) => {
  try {
    if (!DELETABLE_CODE_RE.test(req.params.code)) return res.status(400).json({ error: 'The four base products and the service switches cannot be deleted. Disable them instead.' });
    const open = await prisma.serviceOrder.count({ where: { productCode: req.params.code, status: { in: ['Pending', 'Processing'] } } });
    if (open > 0) return res.status(409).json({ error: 'This product has open orders. Complete or refund them first, or just disable it.' });
    const removed = await prisma.serviceProduct.deleteMany({ where: { code: req.params.code } });
    if (removed.count !== 1) return res.status(404).json({ error: 'Product not found.' });
    await logAudit(req.user.id, 'SERVICE_PRODUCT_DELETED', 'ServiceProduct', req.params.code, null, req);
    invalidateServiceCatalog();
    res.json({ ok: true });
  } catch (error) { next(error); }
});

app.get('/api/admin/services/orders', auth, requireAdmin, async (req, res, next) => {
  try {
    const service = SERVICE_KINDS.includes(String(req.query.service)) ? String(req.query.service) : undefined;
    const attention = String(req.query.attention || '') === '1';
    const orders = await prisma.serviceOrder.findMany({
      where: { ...(service ? { service } : {}), ...(attention ? { OR: [{ stage: { in: ['Held', 'ManualQueue', 'Submitted'] } }, { refundStatus: { in: ['Pending', 'Review'] } }] } : { paymentStatus: { in: ['Paid', 'Refunded', 'Pending'] } }) },
      orderBy: { createdAt: 'desc' }, take: 500
    });
    res.json({ orders: orders.map(adminServiceOrder) });
  } catch (error) { next(error); }
});

const serviceActionSchema = z.object({
  action: z.enum(['complete', 'refund', 'check-status']),
  note: z.string().trim().max(400).optional().default(''),
  refundTo: z.enum(['wallet', 'paystack']).optional(),
  serial: z.string().trim().max(80).optional(),
  pin: z.string().trim().max(80).optional()
});

app.post('/api/admin/services/orders/:id/action', auth, requireAdmin, async (req, res, next) => {
  try {
    const body = serviceActionSchema.safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'Choose a valid action.' });
    const order = await prisma.serviceOrder.findUnique({ where: { id: req.params.id } });
    if (!order) return res.status(404).json({ error: 'Order not found.' });
    if (order.paymentStatus !== 'Paid' && !(body.data.action === 'refund' && order.refundStatus === 'Review')) return res.status(409).json({ error: 'Only paid orders can be actioned.' });
    const { action, note } = body.data;

    if (action === 'complete') {
      if (!['Held', 'Submitted', 'ManualQueue'].includes(order.stage)) return res.status(409).json({ error: 'Only held, submitted or queued orders can be completed by hand.' });
      if (order.refundStatus !== 'None') return res.status(409).json({ error: 'This order is being refunded.' });
      if (note.length < 5) return res.status(400).json({ error: 'Add a short note saying how you confirmed delivery (at least 5 characters).' });
      let result;
      if (order.service === 'checker') {
        if (!body.data.serial || !body.data.pin) return res.status(400).json({ error: 'Enter the serial number and PIN from Notify so the customer can see them.' });
        result = { serial: body.data.serial, pin: body.data.pin };
      }
      const done = await prisma.serviceOrder.updateMany({ where: { id: order.id, stage: { in: ['Held', 'Submitted', 'ManualQueue'] }, refundStatus: 'None' }, data: { status: 'Completed', stage: 'Done', completedAt: new Date(), lockedUntil: null, lastError: null, adminNote: note, ...(result ? { result } : {}) } });
      if (done.count !== 1) return res.status(409).json({ error: 'This order changed while you were working. Refresh and try again.' });
      await logAudit(req.user.id, 'SERVICE_ORDER_COMPLETED', 'ServiceOrder', order.id, { note }, req);
      await notifyUser(order.userId, 'Delivery', `${SERVICE_LABEL[order.service]} completed`, order.service === 'checker' ? `Your ${order.productName} is ready. Open Services > Orders to see it.` : `Order ${order.id} has been completed.`);
      return res.json({ ok: true });
    }

    if (action === 'check-status') {
      if (order.service !== 'airtime' || !order.providerReference) return res.status(409).json({ error: 'Status lookup is only available for airtime orders that Notify has given a reference.' });
      if (!NOTIFY_API_KEY) return res.status(503).json({ error: 'No Notify key is configured.' });
      const response = await httpFetch(`${NOTIFY_API_BASE}/airtime/status/${encodeURIComponent(order.providerReference)}`, { headers: { 'x-api-key': NOTIFY_API_KEY, Accept: 'application/json' } });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) return res.status(502).json({ error: String(data?.message || `Notify answered HTTP ${response.status}.`).slice(0, 200) });
      const state = mapAirtimeStatus(data?.data?.status ?? data?.data?.api_status ?? data?.status);
      if (state === 'delivered') { await completeServiceOrder(order, {}); await logAudit(req.user.id, 'SERVICE_ORDER_STATUS_CHECKED', 'ServiceOrder', order.id, { state }, req); return res.json({ ok: true, state, message: 'Notify confirms the airtime was delivered. The order is now complete.' }); }
      if (state === 'failed') { await failServiceOrder(order.id, 'Notify reports the airtime failed.'); await logAudit(req.user.id, 'SERVICE_ORDER_STATUS_CHECKED', 'ServiceOrder', order.id, { state }, req); return res.json({ ok: true, state, message: 'Notify reports the airtime failed. The customer is being refunded.' }); }
      return res.json({ ok: true, state, message: 'Notify has not confirmed delivery yet. Check again shortly.' });
    }

    // refund
    if (order.status === 'Completed') return res.status(409).json({ error: 'A completed order cannot be refunded here.' });
    if (note.length < 5) return res.status(400).json({ error: 'Add a short reason for the refund (at least 5 characters).' });
    if (order.refundStatus === 'Refunded') return res.status(409).json({ error: 'This order has already been refunded.' });
    if (order.method === 'Paystack' && body.data.refundTo === 'wallet') {
      return res.status(409).json({ error: 'This order was paid through Paystack. Refunds must go back through Paystack to the original payment method, not be converted into wallet credit.' });
    }
    const wantsWallet = order.method === 'Wallet';
    if (wantsWallet) {
      if (!order.userId) return res.status(409).json({ error: 'This was a guest order with no wallet. Refund it to the payment method instead.' });
      if (!await refundServiceToWallet(order, note)) return res.status(409).json({ error: 'This order was already refunded or changed. Refresh and check.' });
      await prisma.serviceOrder.update({ where: { id: order.id }, data: { adminNote: note } });
      await logAudit(req.user.id, 'SERVICE_ORDER_REFUNDED', 'ServiceOrder', order.id, { to: 'wallet', note }, req);
      await notifyUser(order.userId, 'Payment', 'Refund issued', `GH₵${Number(order.price).toFixed(2)} for order ${order.id} has been returned to your wallet.`);
      return res.json({ ok: true, message: 'Refunded to the customer wallet.' });
    }
    if (order.method !== 'Paystack' || !order.paymentReference || !PAYSTACK_SECRET_KEY) return res.status(409).json({ error: 'Paystack is not configured or the payment reference is missing. No refund was sent.' });
    const claimed = await prisma.serviceOrder.updateMany({ where: { id: order.id, refundStatus: { in: ['None', 'Pending'] }, status: { not: 'Completed' } }, data: { refundStatus: 'Review', status: 'Failed', stage: 'Failed', adminNote: note } });
    if (claimed.count !== 1) return res.status(409).json({ error: 'This refund is already being handled. Refresh and check.' });
    let paystack;
    try {
      const response = await httpFetch('https://api.paystack.co/refund', { method: 'POST', headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ transaction: order.paymentReference, customer_note: `Refund for Nebula Data Plus order ${order.id}`, merchant_note: `Approved by admin ${req.user.id}. ${note}`.slice(0, 250) }) });
      paystack = { ok: response.ok, body: await response.json().catch(() => ({})) };
    } catch {
      await logAudit(req.user.id, 'SERVICE_REFUND_UNKNOWN', 'ServiceOrder', order.id, { note }, req);
      return res.status(502).json({ error: 'Paystack did not answer clearly. The order is marked "Review": check the Paystack dashboard before trying again.' });
    }
    if (!paystack.ok || !paystack.body?.status) {
      await prisma.serviceOrder.update({ where: { id: order.id }, data: { refundStatus: 'Pending', lastError: `Paystack refused the refund: ${String(paystack.body?.message || 'unknown').slice(0, 300)}` } });
      return res.status(502).json({ error: `Paystack did not accept the refund: ${paystack.body?.message || 'unknown reason'}` });
    }
    await prisma.serviceOrder.update({ where: { id: order.id }, data: { refundStatus: 'Refunded', paymentStatus: 'Refunded' } });
    await logAudit(req.user.id, 'SERVICE_ORDER_REFUNDED', 'ServiceOrder', order.id, { to: 'paystack', note }, req);
    await notifyUser(order.userId, 'Payment', 'Refund submitted', `Your refund for order ${order.id} was sent to your payment method. Your bank or mobile money provider may take extra time to show it.`);
    res.json({ ok: true, message: 'Refund submitted to Paystack.' });
  } catch (error) { next(error); }
});

// robots.txt and sitemap.xml are generated from APP_ORIGIN, so there are no placeholder domains to forget.
app.get('/robots.txt', (_req, res) => {
  res.type('text/plain').send(`User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /admin\nSitemap: ${ORIGIN}/sitemap.xml\n`);
});
app.get('/sitemap.xml', (_req, res) => {
  res.type('application/xml').send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>${ORIGIN}/</loc><changefreq>daily</changefreq><priority>1.0</priority></url>\n</urlset>\n`);
});

// Unknown API routes must be a JSON 404, never the HTML app shell.
app.use('/api', (_req, res) => res.status(404).json({ error: 'Not found.' }));

// The administrator console is its own page (separate sign-in, never indexed, never cached).
// Its HTML holds no data and is not a security boundary: every /api/admin/* route still enforces role=admin and MFA.
app.get(['/admin', '/admin/', '/admin.html'], (req, res) => {
  if (req.path === '/admin.html') return res.redirect(301, '/admin');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// The customer home page is served from memory, already compressed (Brotli or gzip): much faster than compressing it for every visitor.
// Link previews (WhatsApp, Facebook, X) need the share image as a full web address, so the placeholder in the page becomes the real site address.
const homePage = createPrecompressedPage(path.join(__dirname, 'public', 'index.html'), { transform: html => html.replaceAll('__APP_ORIGIN__', ORIGIN) });
app.get(['/', '/index.html'], (req, res) => homePage.send(req, res));

// Serve the frontend. Admin HTML is not a security boundary; /api/admin/* always enforces role=admin.
app.use(express.static(path.join(__dirname, 'public'), {
  extensions: ['html'],
  setHeaders: (res, filePath) => {
    if (/(?:^|[\\/])(?:sw\.js|index\.html|admin\.html|manifest\.webmanifest)$/.test(filePath)) res.setHeader('Cache-Control', 'no-cache');
    else if (/\.(?:png|jpg|jpeg|webp|svg|ico|woff2?)$/i.test(filePath)) res.setHeader('Cache-Control', 'public, max-age=604800');
  }
}));
app.get('*', (req, res) => {
  if (path.extname(req.path)) return res.status(404).type('text/plain').send('Not found');
  homePage.send(req, res);
});

app.use((error, _req, res, next) => {
  if (res.headersSent) return next(error);
  const status = Number(error?.status || error?.statusCode);
  // Client mistakes (malformed JSON, oversized body) are 4xx, not server errors.
  if (status >= 400 && status < 500) return res.status(status).json({ error: status === 413 ? 'Request body is too large.' : 'Invalid request.' });
  console.error(error);
  res.status(500).json({ error: 'An unexpected server error occurred.' });
});

process.on('unhandledRejection', reason => console.error('Unhandled promise rejection:', reason));
process.on('uncaughtException', error => { console.error('Uncaught exception:', error); process.exit(1); });

async function start() {
  await prisma.$connect();
  await loadRuntimeSecrets();
  await getSettings();
  await seedBundles();
  try { await seedServiceProducts(); } catch (error) { console.error('[services] Could not prepare service products. Run `npx prisma migrate deploy`.', String(error?.message || error).slice(0, 200)); }
  await bootstrapAdmin();
  try { (await prisma.user.findMany({ where: { role: 'admin', isActive: false }, select: { id: true } })).forEach(a => deactivatedAdminIds.add(a.id)); } catch (error) { console.error('[admin] could not load deactivated administrators:', error?.message || error); }
  startDeliveryWorker();
  await safely('business-alerts:initial', refreshBusinessAlerts);
  businessAlertTimer = setInterval(() => safely('business-alerts:scheduled', refreshBusinessAlerts), 5 * 60 * 1000);
  businessAlertTimer.unref?.();
  serviceSweepTimer = setInterval(() => safely('service-sweep', serviceSweep), 60 * 1000);
  serviceSweepTimer.unref?.();
  safely('service-sweep:initial', serviceSweep);
  startLiveDeliveryStream();
  const server = loadRewardSettings(true).catch(() => {}); // warm the cache so the first purchase and points check use the saved settings
const httpServer = app.listen(PORT, () => console.log(`Nebula Data Plus running at ${ORIGIN}`));
// Render's proxy keeps idle connections for about 60 seconds. Node closes them after 5 by default, which can make a reused
// connection fail with a random 502. Keep ours open longer than the proxy's, with headersTimeout just above it.
httpServer.keepAliveTimeout = 65_000;
httpServer.headersTimeout = 66_000;
  let shuttingDown = false;
  const shutdown = signal => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`${signal}: shutting down...`);
    clearInterval(deliveryWorkerTimer);
    clearInterval(businessAlertTimer);
    clearInterval(serviceSweepTimer);
    clearInterval(liveDeliveryTimer);
    // Open SSE streams never end on their own and would keep server.close() waiting forever.
    for (const client of liveDeliveryClients) { try { client.end(); } catch { /* already closed */ } }
    liveDeliveryClients.clear();
    const force = setTimeout(() => process.exit(1), 10000);
    force.unref();
    server.close(async () => { await prisma.$disconnect(); process.exit(0); });
    server.closeIdleConnections?.();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

start().catch(async error => {
  console.error('Failed to start Nebula Data Plus:', error);
  await prisma.$disconnect().catch(() => { });
  process.exit(1);
});
