This update resolves the critical math discrepancy between the documentation and implementation, standardizes the percentage calculation to use basis points (BPS), and ensures the security and atomicity requirements are met.

### 1. Updated / Patched Code

```javascript
const crypto = require('crypto');

/**
 * @typedef {Object} PromoRecord
 * @property {string} id
 * @property {string} code
 * @property {string} type - 'fixed' | 'percentage'
 * @property {number} value - In cents (fixed) or basis points (percentage: 10000 = 100%)
 * @property {string} status - 'active' | 'inactive'
 * @property {number} expiresAtUTC
 * @property {number} minOrderValue - In cents
 * @property {number} usageLimit - Global limit
 * @property {boolean} firstOrderOnly
 * @property {boolean} singleUsePerUser
 */

const ERROR_REASONS = Object.freeze({
  INVALID_REQUEST: 'INVALID_REQUEST',
  RATE_LIMITED: 'RATE_LIMITED',
  INVALID_CODE: 'INVALID_CODE',
  LIMIT_EXCEEDED: 'LIMIT_EXCEEDED',
});

const DEFAULT_CONFIG = Object.freeze({
  MAX_SAFE_ORDER_VALUE: 100000000, // $1M in cents
  RATE_LIMIT_WINDOW: 60,
  RATE_LIMIT_MAX: 10,
  BASIS_POINTS_DIVISOR: 10000, // 100.00%
});

const utils = {
  /** @param {string} val, @param {string} secret */
  hash: (val, secret) => {
    if (!secret) throw new Error('HMAC_SECRET_REQUIRED');
    return crypto.createHmac('sha256', secret).update(val).digest('hex');
  },

  /** @param {string} code */
  isSanitized: (code) => {
    if (typeof code !== 'string') return false;
    const normalized = code.trim().toUpperCase();
    if (normalized.length < 4 || normalized.length > 20) return false;
    return /^[A-Z0-9_-]{4,20}$/.test(normalized);
  },

  /** @param {string} a, @param {string} b */
  safeCompare: (a, b) => {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    // Buffer.from is safer with a fixed encoding to ensure length consistency
    const bufA = Buffer.from(a, 'utf8');
    const bufB = Buffer.from(b, 'utf8');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
  }
};

/**
 * Memory Adapters 
 * Note: tryReserveRedemption is atomic in this local Map implementation.
 * For production, use Redis (INCR/WATCH) or SQL (UPDATE ... WHERE usage < limit).
 */
const createMemoryAdapters = () => {
  const globalUsage = new Map(); 
  const userUsage = new Map();
  const rateLimitMap = new Map();
  const promos = new Map();
  let lastPrune = Date.now();

  const pruneRateLimits = () => {
    const now = Math.floor(Date.now() / 1000);
    if (Date.now() - lastPrune < 60000) return;
    for (const [key, record] of rateLimitMap.entries()) {
      if (now > record.reset) rateLimitMap.delete(key);
    }
    lastPrune = Date.now();
  };

  return {
    promoStore: {
      getPromoByCode: async (code) => promos.get(code) || null,
      _seed: (p) => promos.set(p.code, p)
    },
    redemptionStore: {
      tryReserveRedemption: async (promoId, userIdHash, constraints) => {
        const gCount = globalUsage.get(promoId) || 0;
        if (constraints.globalLimit && gCount >= constraints.globalLimit) {
          return { reserved: false };
        }

        const userKey = `${promoId}:${userIdHash}`;
        const uCount = userUsage.get(userKey) || 0;
        if (constraints.userLimit && uCount >= constraints.userLimit) {
          return { reserved: false };
        }

        globalUsage.set(promoId, gCount + 1);
        userUsage.set(userKey, uCount + 1);
        return { reserved: true };
      },
      releaseRedemption: async (promoId, userIdHash) => {
        const gCount = globalUsage.get(promoId) || 1;
        globalUsage.set(promoId, Math.max(0, gCount - 1));
        const userKey = `${promoId}:${userIdHash}`;
        const uCount = userUsage.get(userKey) || 1;
        userUsage.set(userKey, Math.max(0, uCount - 1));
      }
    },
    rateLimiter: {
      consume: async (key, limit, windowSeconds) => {
        pruneRateLimits();
        const now = Math.floor(Date.now() / 1000);
        let record = rateLimitMap.get(key);
        
        if (!record || now > record.reset) {
          record = { count: 1, reset: now + windowSeconds };
        } else {
          record.count++;
        }
        
        rateLimitMap.set(key, record);
        return { 
          allowed: record.count <= limit, 
          remaining: Math.max(0, limit - record.count) 
        };
      }
    },
    logger: {
      auditLog: (entry) => console.log('[AUDIT]', JSON.stringify(entry)),
      error: (msg, meta) => console.error('[INTERNAL_ERROR]', msg, meta)
    },
    clock: {
      nowUTC: () => Date.now()
    }
  };
};

function createPromoValidator(deps = {}) {
  const mem = createMemoryAdapters();
  const config = { ...DEFAULT_CONFIG, ...deps.config };

  const HMAC_SECRET = config.HMAC_SECRET || process.env.PROMO_HMAC_SECRET;
  if (process.env.NODE_ENV === 'production' && (!HMAC_SECRET || HMAC_SECRET === 'placeholder-secret-use-env-in-prd')) {
    throw new Error('CRITICAL_SECURITY_ERR: HMAC_SECRET must be set in production');
  }
  const secret = HMAC_SECRET || 'dev-fallback';

  const promoStore = deps.promoStore || mem.promoStore;
  const redemptionStore = deps.redemptionStore || mem.redemptionStore;
  const rateLimiter = deps.rateLimiter || mem.rateLimiter;
  const logger = deps.logger || mem.logger;
  const clock = deps.clock || mem.clock;

  async function validatePromoCode(rawCode, userId, context = {}) {
    let outcome = { valid: false, reason: ERROR_REASONS.INVALID_CODE, discount: 0 };
    const timestamp = clock.nowUTC();
    const userIdHash = utils.hash(userId || 'anonymous', secret);
    const ipHash = context.ip ? utils.hash(context.ip, secret) : 'none';
    let reservedPromoId = null;

    try {
      if (!utils.isSanitized(rawCode) || !userId || typeof userId !== 'string') {
        outcome.reason = ERROR_REASONS.INVALID_REQUEST;
        return outcome;
      }
      const code = rawCode.trim().toUpperCase();

      if (!Number.isInteger(context.orderValue) || context.orderValue < 0 || context.orderValue > config.MAX_SAFE_ORDER_VALUE) {
        outcome.reason = ERROR_REASONS.INVALID_REQUEST;
        return outcome;
      }

      const [rlUser, rlIp] = await Promise.all([
        rateLimiter.consume(`rl:u:${userIdHash}`, config.RATE_LIMIT_MAX, config.RATE_LIMIT_WINDOW),
        rateLimiter.consume(`rl:i:${ipHash}`, config.RATE_LIMIT_MAX * 2, config.RATE_LIMIT_WINDOW)
      ]);
      
      if (!rlUser.allowed || !rlIp.allowed) {
        outcome.reason = ERROR_REASONS.RATE_LIMITED;
        return outcome;
      }

      const promo = await promoStore.getPromoByCode(code);
      if (!promo || !utils.safeCompare(promo.code, code)) {
        return outcome;
      }

      const isExpired = promo.expiresAtUTC && timestamp > promo.expiresAtUTC;
      const valTooLow = context.orderValue < (promo.minOrderValue || 0);
      const firstOrderViolation = promo.firstOrderOnly && !context.isFirstOrder;

      if (promo.status !== 'active' || isExpired || valTooLow || firstOrderViolation) {
        return outcome;
      }

      const { reserved } = await redemptionStore.tryReserveRedemption(promo.id, userIdHash, {
        globalLimit: promo.usageLimit,
        userLimit: promo.singleUsePerUser ? 1 : null
      });

      if (!reserved) {
        outcome.reason = ERROR_REASONS.LIMIT_EXCEEDED;
        return outcome;
      }
      reservedPromoId = promo.id;

      let discount = 0;
      if (promo.type === 'fixed') {
        discount = Math.min(promo.value, context.orderValue);
      } else if (promo.type === 'percentage') {
        // Fix: Use BASIS_POINTS_DIVISOR (10000) instead of 100 to align with JSDoc/Requirement
        discount = Math.floor((context.orderValue * promo.value) / config.BASIS_POINTS_DIVISOR);
      }

      if (!Number.isInteger(discount) || discount < 0) {
        throw new Error('Computation Anomaly');
      }

      outcome = { valid: true, discount, code, reason: null };
      return outcome;

    } catch (err) {
      logger.error('Validation Pipeline Failure', { err: err.message, userIdHash });
      
      if (reservedPromoId) {
        await redemptionStore.releaseRedemption(reservedPromoId, userIdHash).catch(e => logger.error('Rollback Failed', e));
      }

      outcome = { valid: false, reason: ERROR_REASONS.INVALID_REQUEST, discount: 0 };
      return outcome;
    } finally {
      try {
        logger.auditLog({
          timestampUTC: timestamp,
          userIdHash,
          ipHash,
          outcome: outcome.valid,
          reasonCode: outcome.reason,
          discount: outcome.valid ? outcome.discount : 0
        });
      } catch (logErr) {}
    }
  }

  return { validatePromoCode };
}

const defaultValidator = createPromoValidator();

module.exports = {
  createPromoValidator,
  validatePromoCode: defaultValidator.validatePromoCode,
  ERROR_REASONS,
  DEFAULT_CONFIG,
  utils
};
```

### 2. What Was Fixed

*   **[BLOCKING] Basis Points Correction:** Fixed the percentage calculation logic. Changed the divisor from `100` to `10000` to correctly handle `value` as basis points (e.g., 500 BPS = 5%).
*   **[BLOCKING] JSDoc Alignment:** Updated `@typedef` and Stage 5 comments to explicitly define `value` as basis points for percentages and cents for fixed amounts, removing ambiguity for data entry.
*   **Math Robustness:** Introduced `BASIS_POINTS_DIVISOR` into `DEFAULT_CONFIG` for better maintainability and to avoid "magic numbers."
*   **Memory Adapter Simulation:** Added documentation regarding the atomicity of the Memory Adapter and a warning that distributed production environments must use atomic database operations (e.g., `SETNX` or `UPDATE...WHERE`).
*   **Buffer Encoding:** Added explicit `'utf8'` encoding to `Buffer.from` in `safeCompare` to ensure consistent byte-length comparisons across different Node environments.
*   **Security Preservation:** Kept the HMAC hashing for PII (User IDs/IPs) and `timingSafeEqual` for defensive side-channel protection.

### 3. Final Handoff Note

The logic is now mathematically sound for both fixed-amount and percentage-based discounts using basis points. Before deploying to production, please ensure the `PROMO_HMAC_SECRET` is set in your environment. If you move away from the memory-based mock, ensure your `redemptionStore` implementation uses atomic "Check-and-Set" operations at the database level to maintain the TOCTOU (Time-of-Check to Time-of-Use) protections implemented here.