"use strict";

/**
 * @file src/promoValidatorV2.js
 * @version 2.1.1
 */

const PromoErrorCodes = Object.freeze({
  PROMO_NOT_FOUND: "PROMO_NOT_FOUND",
  PROMO_INACTIVE: "PROMO_INACTIVE",
  PROMO_EXPIRED: "PROMO_EXPIRED",
  PROMO_NOT_YET_ACTIVE: "PROMO_NOT_YET_ACTIVE",
  PROMO_REDEMPTION_LIMIT_REACHED: "PROMO_REDEMPTION_LIMIT_REACHED",
  ALREADY_REDEEMED: "ALREADY_REDEEMED",
  INVALID_INPUT: "INVALID_INPUT",
  REDEMPTION_FAILED: "REDEMPTION_FAILED",
  LOCK_ACQUISITION_FAILED: "LOCK_ACQUISITION_FAILED",
  ADAPTER_CONTRACT_VIOLATION: "ADAPTER_CONTRACT_VIOLATION",
  INTERNAL_ERROR: "INTERNAL_ERROR"
});

const CODE_REGEX = /^[A-Z0-9_-]{3,32}$/;
const USER_ID_REGEX = /^[A-Z0-9_-]{1,64}$/i;

/**
 * [SECTION B] Default In-Memory Adapters
 */

const createInMemoryStorageAdapter = () => {
  const codes = new Map();
  const redemptions = new Map();
  const usageCounts = new Map();

  return {
    getPromoCode: async (code) => codes.get(code) || null,
    /**
     * Atomic Redemption: Increments count and writes record in one operation.
     */
    redeemTransactionally: async (code, scopeKey, max, record) => {
      const usageKey = `${code}:${scopeKey}`;
      const current = usageCounts.get(usageKey) || 0;
      
      if (current >= max) return false;
      
      // In a real DB, this happens inside a BEGIN/COMMIT block
      usageCounts.set(usageKey, current + 1);
      redemptions.set(`${code}:${scopeKey}`, record);
      return true;
    },
    getRedemptionRecord: async (code, scopeKey) => redemptions.has(`${code}:${scopeKey}`),
    _seed: (code, data) => codes.set(code, data),
  };
};

const createInMemoryCacheAdapter = () => {
  const store = new Map();
  const timeouts = new Map();

  return {
    get: async (key) => store.get(key),
    set: async (key, val, ttlMs) => {
      if (timeouts.has(key)) {
        clearTimeout(timeouts.get(key));
        timeouts.delete(key);
      }
      store.set(key, val);
      if (ttlMs) {
        const timer = setTimeout(() => {
          store.delete(key);
          timeouts.delete(key);
        }, ttlMs);
        timeouts.set(key, timer);
      }
    },
    del: async (key) => {
      if (timeouts.has(key)) {
        clearTimeout(timeouts.get(key));
        timeouts.delete(key);
      }
      return store.delete(key);
    },
  };
};

const createNoopLogger = () => ({
  info: () => {},
  warn: () => {},
  error: () => {},
  audit: () => {},
});

const createInMemoryLockAdapter = () => {
  const locks = new Set();
  return {
    acquire: async (key) => {
      if (locks.has(key)) return null;
      locks.add(key);
      return key;
    },
    release: async (key) => locks.delete(key),
    async withLock(key, ttlMs, fn) {
      const token = await this.acquire(key);
      if (!token) throw new Error(PromoErrorCodes.LOCK_ACQUISITION_FAILED);
      try {
        return await fn();
      } finally {
        await this.release(token);
      }
    },
  };
};

/**
 * [SECTION D] Pure Functions
 */

const normalizeCode = (rawCode) => {
  if (typeof rawCode !== "string") return "";
  return rawCode.normalize("NFKC").trim().toUpperCase();
};

const assertSafeAmount = (amount) => {
  if (typeof amount !== "number" || !Number.isSafeInteger(amount) || amount < 0) {
    throw new Error(PromoErrorCodes.INVALID_INPUT);
  }
};

const validateSchema = (input) => {
  if (!input || typeof input !== "object") throw new Error(PromoErrorCodes.INVALID_INPUT);
  if (!CODE_REGEX.test(normalizeCode(input.code))) throw new Error(PromoErrorCodes.INVALID_INPUT);
  if (input.userId && !USER_ID_REGEX.test(input.userId)) throw new Error(PromoErrorCodes.INVALID_INPUT);
  assertSafeAmount(input.amountMinorUnits);
};

const calculateDiscount = (amount, bps) => {
  if (bps <= 0) return 0;
  const discount = (BigInt(amount) * BigInt(bps)) / 10000n;
  return Number(discount);
};

/**
 * [SECTION E] Core Orchestration
 */

const createPromoValidator = (deps) => {
  const { storage, cache, lock, logger, config } = deps;
  
  const required = {
    storage: ["getPromoCode", "redeemTransactionally", "getRedemptionRecord"],
    cache: ["get", "set", "del"],
    lock: ["withLock"],
    logger: ["audit"],
  };

  for (const [dep, methods] of Object.entries(required)) {
    const target = deps[dep];
    for (const m of methods) {
      if (!target || typeof target[m] !== "function") {
        throw new Error(`${PromoErrorCodes.ADAPTER_CONTRACT_VIOLATION}: ${dep}.${m}`);
      }
    }
  }

  const settings = {
    now: config?.now || (() => Date.now()),
    idempotencyTtlMs: config?.idempotencyTtlMs || 86400000,
    lockTtlMs: config?.lockTtlMs || 5000,
    minChargeableAmount: config?.minChargeableAmount || 0,
  };

  const evaluateRules = (promo, now) => {
    if (promo.status !== "active") return PromoErrorCodes.PROMO_INACTIVE;
    if (now < promo.validFrom) return PromoErrorCodes.PROMO_NOT_YET_ACTIVE;
    if (now > promo.validUntil) return PromoErrorCodes.PROMO_EXPIRED;
    return null;
  };

  const validatePromoCode = async (code, context) => {
    try {
      const normalized = normalizeCode(code);
      validateSchema({ code: normalized, ...context });

      let promo = await cache.get(`promo:${normalized}`);
      if (!promo) {
        promo = await storage.getPromoCode(normalized);
        if (promo) await cache.set(`promo:${normalized}`, promo, 30000);
      }

      if (!promo) return { valid: false, errorCode: PromoErrorCodes.PROMO_NOT_FOUND };

      const error = evaluateRules(promo, settings.now());
      if (error) return { valid: false, errorCode: error };

      const scopeKey = promo.usageScope === "per-user" ? context.userId : "global";
      const alreadyRedeemed = await storage.getRedemptionRecord(normalized, scopeKey);
      if (alreadyRedeemed) return { valid: false, errorCode: PromoErrorCodes.ALREADY_REDEEMED };

      logger.audit({ event: "promo_validated", code: normalized, userId: context.userId, valid: true });

      return {
        valid: true,
        discountBps: promo.discountBps,
        usageScope: promo.usageScope,
      };
    } catch (err) {
      logger.audit({ event: "promo_validation_failed", error: err.message });
      const errorCode = Object.values(PromoErrorCodes).includes(err.message)
        ? err.message
        : PromoErrorCodes.INTERNAL_ERROR;
      return { valid: false, errorCode };
    }
  };

  const redeemPromoCode = async (code, context) => {
    const normalized = normalizeCode(code);

    try {
      validateSchema({ code: normalized, ...context });

      if (context.idempotencyKey) {
        const cachedResult = await cache.get(`idem:${context.idempotencyKey}`);
        if (cachedResult) return cachedResult;
      }

      // 1. Acquire lock on the code itself to safely determine scope/rules
      const lockKey = `redeem:lock:${normalized}`;

      return await lock.withLock(lockKey, settings.lockTtlMs, async () => {
        // 2. Authoritative read inside lock
        const freshPromo = await storage.getPromoCode(normalized);
        if (!freshPromo) throw new Error(PromoErrorCodes.PROMO_NOT_FOUND);

        const error = evaluateRules(freshPromo, settings.now());
        if (error) throw new Error(error);

        // 3. Derive scope key inside lock boundary
        const scopeKey = freshPromo.usageScope === "per-user" ? context.userId : "global";

        const alreadyRedeemed = await storage.getRedemptionRecord(normalized, scopeKey);
        if (alreadyRedeemed) throw new Error(PromoErrorCodes.ALREADY_REDEEMED);

        const discountAmount = calculateDiscount(context.amountMinorUnits, freshPromo.discountBps);
        const finalAmount = Math.max(settings.minChargeableAmount, context.amountMinorUnits - discountAmount);

        const redemptionRecord = {
          code: normalized,
          scopeKey,
          amount: context.amountMinorUnits,
          discount: discountAmount,
          timestamp: settings.now(),
          correlationId: context.correlationId,
        };

        // 4. Atomic Storage Mutation (Transaction)
        const success = await storage.redeemTransactionally(
          normalized, 
          scopeKey, 
          freshPromo.maxRedemptions, 
          redemptionRecord
        );

        if (!success) throw new Error(PromoErrorCodes.PROMO_REDEMPTION_LIMIT_REACHED);

        const result = { success: true, discountAmount, finalAmount, code: normalized };

        if (context.idempotencyKey) {
          await cache.set(`idem:${context.idempotencyKey}`, result, settings.idempotencyTtlMs);
        }

        logger.audit({ event: "promo_redeemed", code: normalized, userId: context.userId });
        return result;
      });
    } catch (err) {
      const errorCode = Object.values(PromoErrorCodes).includes(err.message)
        ? err.message
        : PromoErrorCodes.REDEMPTION_FAILED;

      logger.audit({ event: "redemption_error", code: normalized, internalError: err.message });
      return { success: false, errorCode };
    }
  };

  return { validatePromoCode, redeemPromoCode, calculateDiscount };
};

const defaultStorage = createInMemoryStorageAdapter();
const defaultInstance = createPromoValidator({
  storage: defaultStorage,
  cache: createInMemoryCacheAdapter(),
  lock: createInMemoryLockAdapter(),
  logger: defaultLogger,
  config: { environment: "memory" },
});

module.exports = {
  PromoErrorCodes,
  calculateDiscount,
  createPromoValidator,
  validatePromoCode: defaultInstance.validatePromoCode,
  redeemPromoCode: defaultInstance.redeemPromoCode,
  _seedInternalStore: defaultStorage._seed,
};
