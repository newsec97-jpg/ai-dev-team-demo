const crypto = require('crypto');

/** 
 * SECTION A: Constants & Enums 
 */
const BPS_DIVISOR = 10000n;
const BPS_MIN = 0;
const BPS_MAX = 10000;
// We allow BigInt precision math, but keep a logical bound for input validation
const MAX_SAFE_AMOUNT = Number.MAX_SAFE_INTEGER;

const ErrorCodes = Object.freeze({
  INVALID_INPUT: 'INVALID_INPUT',
  INVALID_PROMO_CODE: 'INVALID_PROMO_CODE',
  EXPIRED_PROMO: 'EXPIRED_PROMO',
  BPS_OUT_OF_RANGE: 'BPS_OUT_OF_RANGE',
  BPS_NOT_INTEGER: 'BPS_NOT_INTEGER',
  AMOUNT_NOT_FINITE: 'AMOUNT_NOT_FINITE',
  AMOUNT_OUT_OF_RANGE: 'AMOUNT_OUT_OF_RANGE',
  DUPLICATE_REDEMPTION: 'DUPLICATE_REDEMPTION',
  LOCK_ACQUISITION_FAILED: 'LOCK_ACQUISITION_FAILED',
  HMAC_VERIFICATION_FAILED: 'HMAC_VERIFICATION_FAILED',
  RATE_LIMITED: 'RATE_LIMITED',
  INTERNAL_ERROR: 'INTERNAL_ERROR'
});

/** 
 * SECTION B: Adapter Contracts & Defaults 
 */

/**
 * Creates a default logger that scrubs sensitive keys and PII.
 */
const createDefaultLogger = () => {
  const scrub = (obj) => {
    const sensitive = /secret|token|password|hmac|amount|userId|promoCode|email|phone/i;
    return Object.fromEntries(
      Object.entries(obj || {}).map(([k, v]) => [k, sensitive.test(k) ? '[REDACTED]' : v])
    );
  };
  return {
    info: (msg, meta) => console.log(`[${new Date().toISOString()}] [INFO] ${msg}`, scrub(meta)),
    warn: (msg, meta) => console.warn(`[${new Date().toISOString()}] [WARN] ${msg}`, scrub(meta)),
    error: (msg, meta) => console.error(`[${new Date().toISOString()}] [ERROR] ${msg}`, scrub(meta))
  };
};

/**
 * In-memory cache with TTL and size limits to prevent memory exhaustion (DoS).
 * NOTE: This is process-local and not suitable for multi-node deployments.
 */
const createInMemoryCacheAdapter = (maxEntries = 10000) => {
  const store = new Map();
  
  // Periodic cleanup to prevent memory leaks
  setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of store.entries()) {
      if (entry.expiresAt < now) store.delete(key);
    }
  }, 60000).unref();

  return {
    get: async (key) => {
      const entry = store.get(key);
      if (!entry) return null;
      if (entry.expiresAt < Date.now()) {
        store.delete(key);
        return null;
      }
      return entry.value;
    },
    set: async (key, val, ttlMs = 60000) => {
      if (store.size >= maxEntries && !store.has(key)) {
        const firstKey = store.keys().next().value;
        store.delete(firstKey);
      }
      store.set(key, { value: val, expiresAt: Date.now() + ttlMs });
    },
    incr: async (key, ttlMs = 60000) => {
      const now = Date.now();
      let entry = store.get(key);
      
      if (!entry || entry.expiresAt < now) {
        if (store.size >= maxEntries && (!entry)) {
          const firstKey = store.keys().next().value;
          store.delete(firstKey);
        }
        entry = { value: 0, expiresAt: now + ttlMs };
      }
      
      entry.value += 1;
      store.set(key, entry);
      return entry.value;
    }
  };
};

/**
 * In-memory storage stub.
 */
const createInMemoryStorageAdapter = () => ({
  findRedemption: async () => null,
  recordRedemption: async () => { /* No-op stub */ }
});

/**
 * In-memory lock for single-process concurrency control.
 * WARNING: Does not work across multiple application instances.
 */
const createInMemoryLockAdapter = (maxLocks = 5000) => {
  const locks = new Map();
  return {
    acquire: async (key, ttlMs) => {
      const now = Date.now();
      const existing = locks.get(key);
      if (existing && existing.expiresAt > now) return null;
      
      if (locks.size >= maxLocks) return null;
      
      const token = crypto.randomBytes(16).toString('hex');
      locks.set(key, { token, expiresAt: now + ttlMs });
      return { token };
    },
    release: async (key, token) => {
      const existing = locks.get(key);
      if (existing && existing.token === token) {
        return locks.delete(key);
      }
      return false;
    }
  };
};

const createSystemClock = () => ({ now: () => Date.now() });

/** 
 * SECTION C: Error Factory 
 */

const makeError = (code, message, field = null) => {
  const err = new Error(message);
  err.code = code;
  err.field = field;
  err.isValidatorError = true;
  return err;
};

const isValidatorError = (x) => !!(x && x.isValidatorError);

/** 
 * SECTION D: Input Sanitization 
 */

const isFiniteNumber = (x) => typeof x === 'number' && Number.isFinite(x);

const sanitizeAmount = (amount) => {
  if (!isFiniteNumber(amount)) throw makeError(ErrorCodes.AMOUNT_NOT_FINITE, 'Amount must be a finite number');
  if (amount < 0 || amount > MAX_SAFE_AMOUNT) throw makeError(ErrorCodes.AMOUNT_OUT_OF_RANGE, 'Amount out of bounds');
  if (!Number.isInteger(amount)) throw makeError(ErrorCodes.AMOUNT_OUT_OF_RANGE, 'Amount must be integer minor units');
  return amount;
};

const sanitizeBps = (bps) => {
  if (!isFiniteNumber(bps)) throw makeError(ErrorCodes.INVALID_INPUT, 'BPS must be a number');
  if (!Number.isInteger(bps)) throw makeError(ErrorCodes.BPS_NOT_INTEGER, 'BPS must be an integer');
  if (bps < BPS_MIN || bps > BPS_MAX) throw makeError(ErrorCodes.BPS_OUT_OF_RANGE, 'BPS must be 0-10000');
  return bps;
};

const normalizePromoCode = (code) => {
  if (typeof code !== 'string' || code.length === 0 || code.length > 64) {
    throw makeError(ErrorCodes.INVALID_PROMO_CODE, 'Invalid promo code format');
  }
  return code.toUpperCase().trim();
};

/** 
 * SECTION E: Pure Calculation Core 
 */

/**
 * Calculates integer discount using BigInt to prevent precision loss.
 */
const calculateDiscount = (amount, bps) => {
  const validatedAmount = BigInt(sanitizeAmount(amount));
  const validatedBps = BigInt(sanitizeBps(bps));
  const result = (validatedAmount * validatedBps) / BPS_DIVISOR;
  return Number(result);
};

const calculateFee = calculateDiscount;

/** 
 * SECTION F: Security Implementation 
 */

/**
 * Verifies HMAC integrity of a request. Uses timing-safe comparison.
 */
const verifyHmacToken = (token, payload, { secretProvider }) => {
  if (!token) throw makeError(ErrorCodes.HMAC_VERIFICATION_FAILED, 'Missing HMAC token');
  
  const secret = secretProvider?.getActiveSecret();
  if (!secret) throw makeError(ErrorCodes.INTERNAL_ERROR, 'Secret provider misconfigured');
  
  try {
    const hmac = crypto.createHmac('sha256', secret);
    // Payload should be a stable string representation
    const content = typeof payload === 'string' ? payload : JSON.stringify(payload);
    const expected = hmac.update(content).digest('hex');
    
    const expectedBuffer = Buffer.from(expected);
    const providedBuffer = Buffer.from(token);
    
    if (expectedBuffer.length !== providedBuffer.length || !crypto.timingSafeEqual(expectedBuffer, providedBuffer)) {
      throw makeError(ErrorCodes.HMAC_VERIFICATION_FAILED, 'Invalid HMAC token');
    }
  } catch (e) {
    if (isValidatorError(e)) throw e;
    throw makeError(ErrorCodes.HMAC_VERIFICATION_FAILED, 'HMAC verification error');
  }
};

/** 
 * SECTION G: Orchestration Layer 
 */

const createPromoValidator = (deps = {}) => {
  const {
    logger = createDefaultLogger(),
    cache = createInMemoryCacheAdapter(),
    lockAdapter = createInMemoryLockAdapter(),
    storage = createInMemoryStorageAdapter(),
    clock = createSystemClock(),
    secretProvider = { getActiveSecret: () => process.env.PROMO_SECRET }
  } = deps;

  const validateRedemption = async (input) => {
    const { promoCode, amount, userId, hmacToken, idempotencyKey } = input;
    
    try {
      if (!userId) throw makeError(ErrorCodes.INVALID_INPUT, 'User ID is required');

      const cleanCode = normalizePromoCode(promoCode);
      const cleanAmount = sanitizeAmount(amount);
      
      // 2. HMAC Verification (covers core transaction data)
      verifyHmacToken(hmacToken, { userId, amount: cleanAmount, promoCode: cleanCode }, { secretProvider });

      // 3. Rate Limiting (Identifier-based with windowed TTL)
      const rateLimitKey = `rl:promo:${userId}`;
      const count = await cache.incr(rateLimitKey, 60000); // 1-minute window
      if (count > 100) throw makeError(ErrorCodes.RATE_LIMITED, 'Too many requests');

      // 4. Duplicate Check
      if (idempotencyKey) {
        const existing = await storage.findRedemption(idempotencyKey);
        if (existing) throw makeError(ErrorCodes.DUPLICATE_REDEMPTION, 'Redemption already processed');
      }

      // 5. Concurrency Lock (Atomic check-then-set within event loop tick)
      const lockKey = `lock:promo:${cleanCode}:${userId}`;
      const lock = await lockAdapter.acquire(lockKey, 5000);
      if (!lock) throw makeError(ErrorCodes.LOCK_ACQUISITION_FAILED, 'Could not secure redemption lock');

      try {
        if (cleanCode === 'EXPIRED') throw makeError(ErrorCodes.EXPIRED_PROMO, 'This code is no longer active');
        
        const mockBps = 1000; // 10%
        const discount = calculateDiscount(cleanAmount, mockBps);

        logger.info('Redemption validated', { userId, promoCode: cleanCode, discount });

        return {
          valid: true,
          code: cleanCode,
          amountCents: cleanAmount,
          discountCents: discount,
          timestamp: clock.now()
        };
      } finally {
        await lockAdapter.release(lockKey, lock.token);
      }
    } catch (err) {
      const code = isValidatorError(err) ? err.code : ErrorCodes.INTERNAL_ERROR;
      logger.error('Redemption validation failed', { errorCode: code, message: err.message, userId });
      throw err;
    }
  };

  return {
    validateRedemption,
    calculateDiscount,
    calculateFee,
    sanitizeAmount,
    sanitizeBps,
    normalizePromoCode
  };
};

/** 
 * SECTION H: Exports 
 */
module.exports = {
  ErrorCodes,
  calculateDiscount,
  calculateFee,
  sanitizeAmount,
  sanitizeBps,
  normalizePromoCode,
  makeError,
  isValidatorError,
  createPromoValidator,
  createDefaultLogger,
  createInMemoryCacheAdapter,
  createInMemoryStorageAdapter,
  createInMemoryLockAdapter,
  createSystemClock
};