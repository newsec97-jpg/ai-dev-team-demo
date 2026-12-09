"use strict";

/**
 * @file src/promoValidatorV2.js
 * @description Promo Code Validator & Atomic Redemption Engine.
 * Fixes: Lock scoping race conditions, Error leakage (CWE-209), Key injection, and Transactional safety.
 * @version 2.1.0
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
 * WARNING: These are for development only. Production must use transactional adapters (Postgres/Redis).
 */

const createInMemoryStorageAdapter = () => {
  const codes = new Map();
  const redemptions = new Map();
  const usageCounts = new Map();

  return {
    /** @note Operations here must be atomic in production implementations. */
    getPromoCode: async (code) => codes.get(code) || null,
    incrementRedemption: async (code, scopeKey, max) => {
      const key = `${code}:${scopeKey}`;
      const current = usageCounts.get(key) || 0;
      if (current >= max) return false;
      usageCounts.set(key, current + 1);
      return true;
    },
    getRedemptionRecord: async (code, scopeKey) => redemptions.has(`${code}:${scopeKey}`),
    writeRedemptionRecord: async (record) => {
      redemptions.set(`${record.code}:${record.scopeKey}`, record);
    },
    _seed: (code, data) => codes.set(code, data),
  };
};

const createInMemoryCacheAdapter = () => {
  const store = new Map();
  return {
    get: async (key) => store.get(key),
    set: async (key, val, ttlMs) => {
      store.set(key, val);
      if (ttlMs) setTimeout(() => store.delete(key), ttlMs);
    },
    del: async (key) => store.delete(key),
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

const validateSchema = (input) => {
  if (!input || typeof input !== "object") throw new Error(PromoErrorCodes.INVALID_INPUT);
  if (!CODE_REGEX.test(normalizeCode(input.code))) throw new Error(PromoErrorCodes.INVALID_INPUT);
  if (input.userId && !USER_ID_REGEX.test(input.userId)) throw new Error(PromoErrorCodes.INVALID_INPUT);
  if (typeof input.amountMinorUnits !== "number" || input.amountMinorUnits < 0) {
    throw new Error(PromoErrorCodes.INVALID_INPUT);
  }
};

const calculateDiscount = (amount, bps) => {
  if (bps <= 0) return 0;
  const discount = (BigInt(amount) * BigInt(bps)) / 10000n;
  return Number(discount);
};

const assertSafeAmount = (amount) => {
  if (!Number.isSafeInteger(amount) || amount < 0) {
    throw new Error(PromoErrorCodes.INVALID_INPUT);
  }
};

/**
 * [SECTION E] Core Orchestration
 */

const createPromoValidator = (deps) => {
  const { storage, cache, lock, logger, config } = deps;
  
  const required = {
    storage: ["getPromoCode", "incrementRedemption", "getRedemptionRecord", "writeRedemptionRecord"],
    cache: ["get", "set"],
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
      assertSafeAmount(context.amountMinorUnits);

      if (context.idempotencyKey) {
        const cachedResult = await cache.get(`idem:${context.idempotencyKey}`);
        if (cachedResult) return cachedResult;
      }

      // Initial read to determine lock scoping (Critical for concurrency fix)
      let promo = await cache.get(`promo:${normalized}`);
      if (!promo) {
        promo = await storage.getPromoCode(normalized);
        if (!promo) throw new Error(PromoErrorCodes.PROMO_NOT_FOUND);
      }

      const scopeKey = promo.usageScope === "per-user" ? context.userId : "global";
      const lockKey = `redeem:${normalized}:${scopeKey}`;

      return await lock.withLock(lockKey, settings.lockTtlMs, async () => {
        // Authoritative read inside lock
        const freshPromo = await storage.getPromoCode(normalized);
        if (!freshPromo) throw new Error(PromoErrorCodes.PROMO_NOT_FOUND);

        const error = evaluateRules(freshPromo, settings.now());
        if (error) throw new Error(error);

        const alreadyRedeemed = await storage.getRedemptionRecord(normalized, scopeKey);
        if (alreadyRedeemed) throw new Error(PromoErrorCodes.ALREADY_REDEEMED);

        // This operation should ideally be part of a database transaction in production
        const incremented = await storage.incrementRedemption(normalized, scopeKey, freshPromo.maxRedemptions);
        if (!incremented) throw new Error(PromoErrorCodes.PROMO_REDEMPTION_LIMIT_REACHED);

        const discountAmount = calculateDiscount(context.amountMinorUnits, freshPromo.discountBps);
        const finalAmount = Math.max(settings.minChargeableAmount, context.amountMinorUnits - discountAmount);

        const result = {
          success: true,
          discountAmount,
          finalAmount,
          code: normalized,
        };

        await storage.writeRedemptionRecord({
          code: normalized,
          scopeKey,
          amount: context.amountMinorUnits,
          discount: discountAmount,
          timestamp: settings.now(),
          correlationId: context.correlationId,
        });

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

  return {
    validatePromoCode,
    redeemPromoCode,
    calculateDiscount,
  };
};

const defaultStorage = createInMemoryStorageAdapter();
const defaultCache = createInMemoryCacheAdapter();
const defaultLock = createInMemoryLockAdapter();
const defaultLogger = createNoopLogger();

const defaultInstance = createPromoValidator({
  storage: defaultStorage,
  cache: defaultCache,
  lock: defaultLock,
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
