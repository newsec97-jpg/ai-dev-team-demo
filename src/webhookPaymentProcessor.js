/**
 * src/webhookPaymentProcessor.js
 * Senior Software Engineer implementation.
 * Zero-dependency, fail-closed payment webhook orchestration.
 */

const crypto = require('crypto');

// --- SECTION A: Constants & Error Taxonomy ---

class ConfigError extends Error { constructor(reason) { super(reason); this.name = 'ConfigError'; this.code = 'CONFIG_INVALID'; } }
class SignatureError extends Error { constructor(reason) { super(reason); this.reason = reason; this.name = 'SignatureError'; } }
class PayloadError extends Error { constructor(reason) { super(reason); this.reason = reason; this.name = 'PayloadError'; } }
class StorageError extends Error { constructor(reason) { super(reason); this.reason = reason; this.name = 'StorageError'; } }

const REGEX_ID = /^[A-Za-z0-9_.-]+$/;
const REGEX_CURRENCY = /^[A-Z]{3}$/;

// --- SECTION B: Internal Pure Utilities ---

/** Validates string patterns and lengths */
const isInvalidId = (val) => typeof val !== 'string' || val.length === 0 || val.length > 256 || !REGEX_ID.test(val);

/** Promise timeout wrapper with timer cleanup */
const withTimeout = (promise, ms) => {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new StorageError('operation_timeout')), ms);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
};

// --- SECTION C: Signature Verification Engine ---

/**
 * Validates Stripe-style HMAC-SHA256 signatures with multi-v1 support and raw buffer concatenation
 * @param {string|Buffer} rawBody 
 * @param {string} header 
 * @param {string} secret 
 * @param {number} tolerance 
 */
const verifySignature = (rawBody, header, secret, tolerance) => {
  if (!header || typeof header !== 'string') throw new SignatureError('missing_header');

  let timestampStr = null;
  const signatures = [];

  const parts = header.split(',');
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key === 't') {
      timestampStr = val;
    } else if (key === 'v1' && val) {
      signatures.push(val);
    }
  }

  if (!timestampStr || signatures.length === 0) throw new SignatureError('malformed_header');

  const timestamp = parseInt(timestampStr, 10);
  const now = Math.floor(Date.now() / 1000);

  if (isNaN(timestamp) || Math.abs(now - timestamp) > tolerance) {
    throw new SignatureError('stale_timestamp');
  }

  const prefix = Buffer.from(`${timestampStr}.`, 'utf8');
  const payloadBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');
  const signedPayload = Buffer.concat([prefix, payloadBuf]);
  const expectedSig = crypto.createHmac('sha256', secret).update(signedPayload).digest();

  let matched = false;
  for (const sigHex of signatures) {
    if (typeof sigHex !== 'string' || sigHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(sigHex)) {
      continue;
    }
    const actualSig = Buffer.from(sigHex, 'hex');
    if (actualSig.length === expectedSig.length && crypto.timingSafeEqual(actualSig, expectedSig)) {
      matched = true;
      break;
    }
  }

  if (!matched) {
    throw new SignatureError('signature_mismatch');
  }

  return true;
};

// --- SECTION D: Payload Parsing & Validation ---

/**
 * Validates the structure and types of the parsed JSON
 * @param {string|Buffer} rawBody 
 * @param {string[]} allowedTypes 
 */
const parseAndValidatePayload = (rawBody, allowedTypes) => {
  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch (e) {
    throw new PayloadError('malformed_json');
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new PayloadError('invalid_payload_shape');
  }

  const { eventId, orderId, amount, currency, type, userId } = payload;

  if (isInvalidId(eventId)) throw new PayloadError('invalid_event_id');
  if (isInvalidId(orderId)) throw new PayloadError('invalid_order_id');
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0 || !Number.isSafeInteger(amount)) throw new PayloadError('invalid_amount');
  if (currency !== undefined && currency !== null) {
    if (typeof currency !== 'string' || !REGEX_CURRENCY.test(currency)) {
      throw new PayloadError('invalid_currency');
    }
  }
  if (userId && isInvalidId(userId)) throw new PayloadError('invalid_user_id');
  if (!allowedTypes.includes(type)) throw new PayloadError('unsupported_event_type');

  return payload;
};

// --- SECTION E: Default Adapters ---

const NullLogger = {
  info: () => {},
  warn: () => {},
  error: () => {}
};

class InMemoryStorageAdapter {
  constructor() { this.events = new Set(); }
  async tryClaimEvent(eventId) {
    if (this.events.has(eventId)) return false;
    this.events.add(eventId);
    return true;
  }
  async markEventFailed(eventId) { this.events.delete(eventId); }
  async updateOrderToPaid(orderId, meta) { return; }
  async creditWallet(userId, amount, currency, eventId) { return; }
}

// --- SECTION F: Core Orchestration ---

/**
 * Main Webhook Processing Entry Point
 */
async function processWebhook(rawBody, headers, storageAdapter, config = {}) {
  const {
    signingSecret,
    toleranceSeconds = 300,
    claimTimeoutMs = 5000,
    logger = NullLogger,
    allowedEventTypes = ['charge.succeeded', 'payment_intent.succeeded'],
    signatureHeaderName = 'stripe-signature'
  } = config;

  try {
    // STEP 0 & 1: Guard config and input
    if (!signingSecret || typeof signingSecret !== 'string') throw new ConfigError('signing_secret_required');
    if (!rawBody || (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody))) {
      throw new PayloadError('raw_body_required');
    }
    if (!headers || typeof headers !== 'object') {
      throw new SignatureError('missing_header');
    }

    // STEP 2, 3, 4: Signature Verification
    const headerKey = Object.keys(headers).find(k => k.toLowerCase() === signatureHeaderName.toLowerCase());
    const headerValue = headerKey ? headers[headerKey] : undefined;
    verifySignature(rawBody, headerValue, signingSecret, toleranceSeconds);

    // STEP 5 & 6 & 7: Parse and Sanitize
    const payload = parseAndValidatePayload(rawBody, allowedEventTypes);
    const { eventId, orderId, amount, currency, type, userId } = payload;

    // STEP 8 & 9: Atomic Claim
    const claimed = await withTimeout(storageAdapter.tryClaimEvent(eventId), claimTimeoutMs).catch(err => {
      logger.error('storage_claim_failed', { eventId, error: err.message });
      throw new StorageError('claim_operation_failed');
    });

    logger.info('audit_log', { eventId, outcome: claimed ? 'claimed' : 'duplicate', ts: Date.now() });

    if (!claimed) {
      logger.info('duplicate_event_rejected', { eventId });
      return { statusCode: 200, body: { received: true, duplicate: true } };
    }

    // STEP 10: Business Logic Execution
    try {
      await withTimeout(storageAdapter.updateOrderToPaid(orderId, { eventId, type }), claimTimeoutMs);
      if (userId) {
        const targetCurrency = (currency && currency.trim() !== '') ? currency : 'USD';
        await withTimeout(storageAdapter.creditWallet(userId, amount, targetCurrency, eventId), claimTimeoutMs);
      }
    } catch (bizErr) {
      logger.error('business_logic_failed', { eventId, orderId, error: bizErr.message });
      // Best-effort release - properly awaited with error isolation
      try {
        await storageAdapter.markEventFailed(eventId);
      } catch (cleanupErr) {
        logger.error('mark_failed_cleanup_error', { eventId, error: cleanupErr.message });
      }
      throw new StorageError('execution_failed');
    }

    // STEP 11: Success
    logger.info('webhook_processed', { eventId, orderId });
    return { statusCode: 200, body: { received: true, duplicate: false } };

  } catch (err) {
    if (err instanceof SignatureError) {
      return { statusCode: 400, body: { error: 'signature_invalid' } };
    }
    if (err instanceof PayloadError) {
      return { statusCode: 400, body: { error: 'payload_invalid' } };
    }
    if (err instanceof ConfigError) {
      return { statusCode: 500, body: { error: 'server_configuration_error' } };
    }
    // StorageError or unexpected
    return { statusCode: 500, body: { error: 'internal_processing_error' } };
  }
}

// --- SECTION G: Public Exports ---

module.exports = {
  processWebhook,
  InMemoryStorageAdapter,
  NullLogger,
  errors: {
    SignatureError,
    PayloadError,
    StorageError,
    ConfigError,
  },
  __internal: {
    verifySignature,
    parseAndValidatePayload,
    withTimeout,
  },
};
