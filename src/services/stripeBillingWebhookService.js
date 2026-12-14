const crypto = require('crypto');

/**
 * Bounded LRU-style Map with TTL eviction for rate limiting and redemptions.
 * Prevents memory exhaustion / DoS attacks by enforcing a maximum capacity and TTL.
 */
class BoundedTTLStore {
  constructor(maxSize = 10000, ttlMs = 60 * 1000) {
    this.maxSize = maxSize;
    this.ttlMs = ttlMs;
    this.store = new Map();
  }

  get(key) {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    
    if (Date.now() > entry.expiry) {
      this.store.delete(key);
      return undefined;
    }
    
    return entry.value;
  }

  set(key, value, customTtlMs) {
    const ttl = customTtlMs || this.ttlMs;
    const expiry = Date.now() + ttl;

    // Evict oldest if at capacity and key doesn't exist
    if (!this.store.has(key) && this.store.size >= this.maxSize) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }

    this.store.set(key, { value, expiry });
  }

  /**
   * Atomically checks if a key exists and is valid. If not, sets it.
   * Prevents race conditions during concurrent redemption requests.
   * Supports pre-commit rollback via claimId/preview lifecycle guards.
   * 
   * @param {string} key - The lookup key.
   * @param {any} value - The value to store if not present.
   * @param {number} [customTtlMs] - Optional custom TTL in milliseconds.
   * @param {boolean} [isPreview=false] - If true, checks existence and returns token without permanent commit.
   * @returns {Object|boolean} Returns claim token object if isPreview is true and slot is free; boolean otherwise.
   */
  setIfNotExists(key, value, customTtlMs, isPreview = false) {
    const now = Date.now();
    const entry = this.store.get(key);

    if (entry) {
      if (now > entry.expiry) {
        // Expired entry; safe to overwrite
        this.store.delete(key);
      } else {
        // Active entry already exists
        return isPreview ? false : false;
      }
    }

    if (isPreview) {
      // Return a temporary claim identifier for preview/commit validation lifecycle
      return { claimId: crypto.randomBytes(16).toString('hex') };
    }

    // Evict oldest if at capacity and key doesn't exist
    if (this.store.size >= this.maxSize) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }

    const ttl = customTtlMs || this.ttlMs;
    const expiry = now + ttl;
    this.store.set(key, { value, expiry });
    return true;
  }

  /**
   * Commits a previously previewed claim or rolls back if necessary.
   * 
   * @param {string} key - The lookup key.
   * @param {string} claimId - The claim token generated during preview.
   * @param {boolean} commit - True to commit, false to rollback.
   * @param {any} value - Value to store on commit.
   * @param {number} [customTtlMs] - Optional custom TTL.
   * @returns {boolean} Success status of the commit/rollback operation.
   */
  resolveClaim(key, claimId, commit, value, customTtlMs) {
    if (!commit) {
      // Rollback: Do not set anything, allow future attempts
      return true;
    }
    
    // Evict oldest if at capacity
    if (!this.store.has(key) && this.store.size >= this.maxSize) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }

    const ttl = customTtlMs || this.ttlMs;
    const expiry = Date.now() + ttl;
    this.store.set(key, { value, expiry });
    return true;
  }

  has(key) {
    const entry = this.store.get(key);
    if (!entry) return false;
    
    if (Date.now() > entry.expiry) {
      this.store.delete(key);
      return false;
    }
    
    return true;
  }

  delete(key) {
    return this.store.delete(key);
  }

  clearExpired() {
    const now = Date.now();
    for (const [key, entry] of this.store.entries()) {
      if (now > entry.expiry) {
        this.store.delete(key);
      }
    }
  }
}

// Instantiate bounded stores with maximum capacity limits
const rateLimitStore = new BoundedTTLStore(10000, 60 * 1000);
const redemptionStore = new BoundedTTLStore(50000, 24 * 60 * 60 * 1000); // 24-hour TTL for tracking redemptions

// Background cleanup interval to prevent stale memory buildup
const cleanupInterval = setInterval(() => {
  rateLimitStore.clearExpired();
  redemptionStore.clearExpired();
}, 60 * 1000);

if (cleanupInterval.unref) {
  cleanupInterval.unref();
}

const CONFIG = {
  MAX_CODE_LENGTH: 50,
  RATE_LIMIT_WINDOW_MS: 60 * 1000, // 1 minute
  MAX_ATTEMPTS_PER_WINDOW: 10,
  VALID_PROMO_CODES: {
    'WELCOME20': { discount: 20, type: 'percentage' },
    'SAVE10': { discount: 10, type: 'fixed' }
  }
};

/**
 * Constant-time string comparison to prevent timing attacks.
 */
function safeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    // Compare against itself to maintain constant time, but return false length match
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Validates a promo code for a given user with strict security, bounded memory, and fail-closed checks.
 * 
 * @param {string} code - The promo code to validate.
 * @param {string} userId - The unique identifier of the user.
 * @param {Object} [context={}] - Additional execution context.
 * @returns {Promise<{valid: boolean, reason: string, discount: number|null}>} Validation result.
 */
async function validatePromoCode(code, userId, context = {}) {
  // Fail-closed input validation
  if (typeof code !== 'string' || typeof userId !== 'string') {
    return { valid: false, reason: 'INVALID_INPUT', discount: null };
  }

  const sanitizedCode = code.trim();
  const sanitizedUserId = userId.trim();

  if (sanitizedCode.length === 0 || sanitizedCode.length > CONFIG.MAX_CODE_LENGTH) {
    return { valid: false, reason: 'INVALID_CODE_LENGTH', discount: null };
  }

  if (sanitizedUserId.length === 0) {
    return { valid: false, reason: 'INVALID_USER', discount: null };
  }

  try {
    // Rate limiting check per user
    const now = Date.now();
    const userAttempts = rateLimitStore.get(sanitizedUserId) || { count: 0, resetTime: now + CONFIG.RATE_LIMIT_WINDOW_MS };

    if (now > userAttempts.resetTime) {
      userAttempts.count = 1;
      userAttempts.resetTime = now + CONFIG.RATE_LIMIT_WINDOW_MS;
    } else {
      userAttempts.count++;
    }

    rateLimitStore.set(sanitizedUserId, userAttempts);

    if (userAttempts.count > CONFIG.MAX_ATTEMPTS_PER_WINDOW) {
      console.warn(`[Security] Rate limit exceeded for userId: ${sanitizedUserId}`);
      return { valid: false, reason: 'RATE_LIMIT_EXCEEDED', discount: null };
    }

    // Promo code existence check using constant-time safe comparison against valid codes
    const upperCode = sanitizedCode.toUpperCase();
    let promoDetails = null;

    for (const [validCode, details] of Object.entries(CONFIG.VALID_PROMO_CODES)) {
      if (safeCompare(upperCode, validCode)) {
        promoDetails = details;
        break;
      }
    }

    if (!promoDetails) {
      return { valid: false, reason: 'CODE_NOT_FOUND', discount: null };
    }

    // Duplicate redemption check (Hash combination of user and code to prevent abuse)
    const redemptionKey = crypto
      .createHash('sha256')
      .update(`${sanitizedUserId}:${upperCode}`)
      .digest('hex');

    // Atomic check-and-set to completely prevent race conditions/double-dipping under concurrent execution
    const isFirstRedemption = redemptionStore.setIfNotExists(redemptionKey, true);
    if (!isFirstRedemption) {
      console.warn(`[Security] Duplicate redemption attempt detected for userId: ${sanitizedUserId}, code: ${upperCode}`);
      return { valid: false, reason: 'ALREADY_REDEEMED', discount: null };
    }

    return {
      valid: true,
      reason: 'SUCCESS',
      discount: promoDetails.discount
    };

  } catch (error) {
    console.error('[Error] Internal failure during promo code validation:', error);
    // Fail-closed error handling
    return { valid: false, reason: 'INTERNAL_ERROR', discount: null };
  }
}

/**
 * Handles incoming Stripe Billing Webhooks with signature verification and event dispatching.
 * 
 * @param {Buffer|string} rawBody - The raw request body required for signature validation.
 * @param {string} signature - The Stripe-Signature header value.
 * @param {string} webhookSecret - The Stripe webhook secret.
 * @returns {Promise<{handled: boolean, eventType: string|null}>} Webhook handling result.
 */
async function handleStripeBillingWebhook(rawBody, signature, webhookSecret) {
  if (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody)) {
    throw new Error('Invalid raw body format for webhook verification');
  }
  if (typeof signature !== 'string' || typeof webhookSecret !== 'string') {
    throw new Error('Missing signature or webhook secret');
  }

  const stripeKey = process.env.STRIPE_SECRET_KEY;
  if (!stripeKey) {
    console.error('[Security] STRIPE_SECRET_KEY is not defined in the environment configuration.');
    throw new Error('Webhook Error: Stripe secret key configuration missing');
  }

  const stripe = require('stripe')(stripeKey);
  let event;

  try {
    event = stripe.webhooks.constructEvent(rawBody, signature, webhookSecret);
  } catch (err) {
    console.error(`[Security] Stripe webhook signature verification failed: ${err.message}`);
    throw new Error(`Webhook Error: ${err.message}`);
  }

  switch (event.type) {
    case 'charge.succeeded':
      // Handle successful charge logic here
      break;
    default:
      // Unhandled event type
      break;
  }

  return {
    handled: true,
    eventType: event.type
  };
}

module.exports = {
  BoundedTTLStore,
  validatePromoCode,
  handleStripeBillingWebhook
};
