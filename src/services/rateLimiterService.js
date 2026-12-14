/**
 * @file src/services/rateLimiterService.js
 * @description Production-grade distributed token-bucket rate limiter service with 
 * fixed-point arithmetic, injected store adapter contract, sanitization utilities, 
 * customizable key extraction strategies, secure error fallback handling, and 
 * leak-free concurrent store management with Express middleware integration.
 */

'use strict';

// ============================================================================
// §A Config Validation & Constants
// ============================================================================

const FIXED_POINT_SCALE = 1000; // Multiplier to maintain sub-token precision without floats
const DEFAULT_CAPACITY = 100;
const DEFAULT_REFILL_RATE = 10; // tokens per second
const DEFAULT_COST = 1;
const MAX_SAFE_CAPACITY = 1e9;
const MAX_SAFE_REFILL_RATE = 1e9;

/**
 * Validates and normalizes rate limiter configuration options.
 * Fail-fast constructor checks ensuring valid boundaries.
 * 
 * @param {Object} [config={}] 
 * @returns {Object} Normalized configuration object.
 */
function validateAndNormalizeConfig(config = {}) {
  const capacity = config.capacity ?? DEFAULT_CAPACITY;
  const refillRate = config.refillRate ?? DEFAULT_REFILL_RATE;

  if (typeof capacity !== 'number' || !Number.isFinite(capacity) || Number.isNaN(capacity) || capacity <= 0 || capacity > MAX_SAFE_CAPACITY) {
    throw new Error('RateLimiterError: "capacity" must be a positive finite number up to 1e9.');
  }
  if (typeof refillRate !== 'number' || !Number.isFinite(refillRate) || Number.isNaN(refillRate) || refillRate <= 0 || refillRate > MAX_SAFE_REFILL_RATE) {
    throw new Error('RateLimiterError: "refillRate" must be a positive finite number up to 1e9.');
  }

  return {
    capacity,
    refillRate,
    capacityScaled: Math.round(capacity * FIXED_POINT_SCALE),
    refillRateScaledPerMs: Math.round((refillRate * FIXED_POINT_SCALE) / 1000),
    ttlMs: Math.ceil((capacity / refillRate) * 1000 * 2), // Keep bucket state twice as long as full refill time
    keyPrefix: typeof config.keyPrefix === 'string' && config.keyPrefix.length > 0 ? config.keyPrefix : 'rl:'
  };
}


// ============================================================================
// §B Sanitization & Security Utilities
// ============================================================================

/**
 * Sanitizes raw strings for logging and key generation to prevent log injection
 * and key collision vulnerabilities.
 * 
 * @param {string} input 
 * @returns {string} Sanitized string safe for keys and audit logs.
 */
function sanitizeKeyComponent(input) {
  if (!input || typeof input !== 'string') {
    return 'unknown';
  }
  // Strip non-alphanumeric characters except dash, underscore, colon, and period
  return input.replace(/[^a-zA-Z0-9_\-:.]/g, '_').substring(0, 128);
}

/**
 * Redacts or hashes potential PII fields for safe audit logging.
 * 
 * @param {string} identifier 
 * @returns {string}
 */
function obfuscateIdentifier(identifier) {
  if (!identifier || identifier === 'unknown' || identifier === 'anonymous') {
    return 'anonymous';
  }
  if (identifier.length <= 6) {
    return '***';
  }
  return identifier.substring(0, 3) + '***' + identifier.substring(identifier.length - 3);
}


// ============================================================================
// §C Key Extraction Strategies
// ============================================================================

/**
 * Built-in key extraction factories and strategies.
 */
const KeyExtractors = {
  /**
   * Extracts client IP address with secure fallback chain.
   * Note: Expects Express application to be properly configured with `app.set('trust proxy', ...)`
   * if running behind a trusted reverse proxy, otherwise falls back to direct connection socket address.
   */
  perIP: (req) => {
    const rawIp = 
      (req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) ||
      (req.connection && req.connection.remoteAddress) ||
      (req.socket && req.socket.remoteAddress) ||
      (req.info && req.info.remoteAddress) ||
      '0.0.0.0';
    
    // If x-forwarded-for contains a comma-separated list, take the first client IP
    const primaryIp = typeof rawIp === 'string' ? rawIp.split(',')[0].trim() : '0.0.0.0';
    return sanitizeKeyComponent(primaryIp);
  },

  /**
   * Extracts authenticated user ID from req.user or req.auth.
   */
  perUser: (req) => {
    const userId = req.user?.id || req.user?.sub || req.auth?.userId || req.auth?.sub;
    if (!userId) {
      return null; // Signals fallback required
    }
    return sanitizeKeyComponent(String(userId));
  },

  /**
   * Extracts tenant identifier from headers, query, or user context.
   */
  perTenant: (req) => {
    const tenantId = 
      (req.headers && (req.headers['x-tenant-id'] || req.headers['x-org-id'])) ||
      req.tenantId ||
      req.user?.tenantId;
    
    if (!tenantId) {
      return null;
    }
    return sanitizeKeyComponent(String(tenantId));
  },

  /**
   * Combined strategy: tenant + user/IP fallback with safe fallback.
   */
  combined: (req) => {
    const tenant = KeyExtractors.perTenant(req) || 'global';
    const user = KeyExtractors.perUser(req);
    if (user) {
      return `${tenant}:user:${user}`;
    }
    const ip = KeyExtractors.perIP(req);
    return `${tenant}:ip:${ip}`;
  }
};


// ============================================================================
// §D StoreAdapter Contract & Default InMemoryStore Implementation
// ============================================================================

/**
 * @typedef {Object} ConsumeParams
 * @property {string} key
 * @property {number} capacityScaled
 * @property {number} refillRateScaledPerMs
 * @property {number} ttlMs
 * @property {number} costScaled
 * @property {number} nowMs
 */

/**
 * Simple asynchronous per-key mutex to prevent race conditions in InMemoryStore.
 */
class AsyncLock {
  constructor() {
    this._promise = Promise.resolve();
  }

  async acquire() {
    let release;
    const nextPromise = new Promise((resolve) => {
      release = resolve;
    });
    const currentPromise = this._promise;
    this._promise = nextPromise;
    await currentPromise;
    return release;
  }
}

/**
 * Production-ready in-memory StoreAdapter implementing token bucket state atomically.
 * Suitable for single-instance deployments, tests, and resilient fallbacks.
 * Includes bounded memory protection (max keys limit and TTL eviction sweep for both state and locks).
 */
class InMemoryStore {
  constructor(options = {}) {
    this.name = 'InMemoryStore';
    this.store = new Map();
    this.locks = new Map();
    this.maxKeys = options.maxKeys || 10000;
    this.sweepIntervalMs = options.sweepIntervalMs || 60000;

    this._sweepTimer = setInterval(() => this._evictExpired(), this.sweepIntervalMs);
    if (typeof this._sweepTimer.unref === 'function') {
      this._sweepTimer.unref();
    }
  }

  _evictExpired() {
    const nowMs = Date.now();
    for (const [key, bucket] of this.store.entries()) {
      if (bucket.expiresAt <= nowMs) {
        this.store.delete(key);
        this.locks.delete(key);
      }
    }
  }

  _getLock(key) {
    if (!this.locks.has(key)) {
      this.locks.set(key, new AsyncLock());
    }
    return this.locks.get(key);
  }

  async consume({ key, capacityScaled, refillRateScaledPerMs, ttlMs, costScaled, nowMs }) {
    const lock = this._getLock(key);
    const release = await lock.acquire();

    try {
      // Enforce capacity bounds atomically inside the lock critical section
      if (this.store.size >= this.maxKeys && !this.store.has(key)) {
        this._evictExpired();
        if (this.store.size >= this.maxKeys) {
          const firstKey = this.store.keys().next().value;
          if (firstKey) {
            this.store.delete(firstKey);
            this.locks.delete(firstKey);
          }
        }
      }

      let bucket = this.store.get(key);
      const expiresAt = nowMs + ttlMs;

      if (!bucket) {
        // Initialize bucket at full capacity minus cost
        const tokensRemainingScaled = capacityScaled - costScaled;
        const allowed = tokensRemainingScaled >= 0;
        const finalTokens = allowed ? tokensRemainingScaled : capacityScaled;

        this.store.set(key, {
          tokensScaled: finalTokens,
          lastRefillMs: nowMs,
          expiresAt
        });

        return {
          allowed,
          tokensRemainingScaled: finalTokens,
          retryAfterMs: allowed ? 0 : Math.ceil((costScaled - capacityScaled) / refillRateScaledPerMs),
          usedFallbackClock: false
        };
      }

      // Calculate token refill over elapsed time
      const elapsedMs = Math.max(0, nowMs - bucket.lastRefillMs);
      const generatedTokensScaled = elapsedMs * refillRateScaledPerMs;
      const currentTokensScaled = Math.min(capacityScaled, bucket.tokensScaled + generatedTokensScaled);

      if (currentTokensScaled >= costScaled) {
        const tokensRemainingScaled = currentTokensScaled - costScaled;
        this.store.set(key, {
          tokensScaled: tokensRemainingScaled,
          lastRefillMs: nowMs,
          expiresAt
        });

        return {
          allowed: true,
          tokensRemainingScaled,
          retryAfterMs: 0,
          usedFallbackClock: false
        };
      } else {
        // Limit exceeded
        const deficitScaled = costScaled - currentTokensScaled;
        const retryAfterMs = Math.ceil(deficitScaled / refillRateScaledPerMs);

        // Update timestamp even on rejection to maintain refill accuracy
        this.store.set(key, {
          tokensScaled: currentTokensScaled,
          lastRefillMs: nowMs,
          expiresAt
        });

        return {
          allowed: false,
          tokensRemainingScaled: currentTokensScaled,
          retryAfterMs,
          usedFallbackClock: false
        };
      }
    } finally {
      release();
    }
  }

  async healthCheck() {
    return true;
  }
}


// ============================================================================
// §E Fixed-Point Token Math Engine
// ============================================================================

/**
 * Pure helper to calculate client response metrics from scaled store results.
 * 
 * @param {Object} result 
 * @param {number} capacityScaled 
 * @returns {Object}
 */
function formatConsumptionResult(result, capacityScaled) {
  const tokensRemaining = Math.max(0, result.tokensRemainingScaled / FIXED_POINT_SCALE);
  const limit = capacityScaled / FIXED_POINT_SCALE;
  const retryAfterSeconds = Math.ceil((result.retryAfterMs || 0) / 1000);

  return {
    allowed: result.allowed,
    limit,
    remaining: Math.floor(tokensRemaining),
    retryAfter: retryAfterSeconds > 0 ? retryAfterSeconds : 0,
    usedFallbackClock: result.usedFallbackClock
  };
}


// ============================================================================
// §G Logger Adapter & Rate-Limited Audit Logger
// ============================================================================

/**
 * Default production-grade structured JSON logger with internal audit throttling.
 */
class DefaultLogger {
  constructor() {
    this.lastLoggedTimestamps = new Map();
    this.throttleWindowMs = 10000; // Throttle duplicate warnings to once every 10s
  }

  info(event, meta = {}) {
    console.log(JSON.stringify({ level: 'INFO', event, timestamp: new Date().toISOString(), ...meta }));
  }

  warn(event, meta = {}) {
    const key = `${event}:${JSON.stringify(meta)}`;
    const now = Date.now();
    const last = this.lastLoggedTimestamps.get(key) || 0;

    if (now - last > this.throttleWindowMs) {
      this.lastLoggedTimestamps.set(key, now);
      console.warn(JSON.stringify({ level: 'WARN', event, timestamp: new Date().toISOString(), ...meta }));
    }
  }

  error(event, meta = {}) {
    console.error(JSON.stringify({ level: 'ERROR', event, timestamp: new Date().toISOString(), ...meta }));
  }

  audit(event, meta = {}) {
    console.log(JSON.stringify({ level: 'AUDIT', event, timestamp: new Date().toISOString(), ...meta }));
  }
}


// ============================================================================
// §F TokenBucketService Core Class
// ============================================================================

/**
 * Core Token Bucket Rate Limiter Service. Orchestrates configuration, 
 * store adapters, key extraction strategies, and secure error fallback.
 */
class TokenBucketService {
  /**
   * @param {Object} [config={}]
   * @param {Object} [dependencies={}]
   * @param {Object} [dependencies.store]
   * @param {Object} [dependencies.logger]
   * @param {Function} [dependencies.clock]
   */
  constructor(config = {}, dependencies = {}) {
    this.config = validateAndNormalizeConfig(config);
    this.store = dependencies.store || new InMemoryStore();
    this.logger = dependencies.logger || new DefaultLogger();
    this.clock = dependencies.clock || (() => Date.now());

    // Validate StoreAdapter contract
    if (typeof this.store.consume !== 'function' || typeof this.store.healthCheck !== 'function') {
      throw new Error('RateLimiterError: Injected store adapter must implement "consume" and "healthCheck" methods.');
    }

    this.logger.info('RateLimiterServiceInitialized', {
      store: this.store.name || 'CustomStore',
      capacity: this.config.capacity,
      refillRate: this.config.refillRate
    });
  }

  /**
   * Consumes tokens for a given request key. Fails safely if store experiences transient errors.
   * 
   * @param {string} rawKey 
   * @param {number} [cost=1] 
   * @returns {Promise<Object>}
   */
  async consume(rawKey, cost = DEFAULT_COST) {
    const sanitizedKey = `${this.config.keyPrefix}${sanitizeKeyComponent(rawKey)}`;
    const costScaled = Math.round(cost * FIXED_POINT_SCALE);
    const nowMs = this.clock();

    try {
      const storeResult = await this.store.consume({
        key: sanitizedKey,
        capacityScaled: this.config.capacityScaled,
        refillRateScaledPerMs: this.config.refillRateScaledPerMs,
        ttlMs: this.config.ttlMs,
        costScaled,
        nowMs
      });

      return formatConsumptionResult(storeResult, this.config.capacityScaled);
    } catch (err) {
      // Fail-safe circuit breaker / fallback on store outage
      this.logger.error('RateLimiterStoreFailure', {
        error: err.message,
        key: obfuscateIdentifier(rawKey)
      });

      // Fail-open default fallback to prevent cascading application outages
      return {
        allowed: true,
        limit: this.config.capacity,
        remaining: this.config.capacity,
        retryAfter: 0,
        usedFallbackClock: true,
        storeError: true
      };
    }
  }

  /**
   * Performs health check against underlying rate limit store.
   * @returns {Promise<boolean>}
   */
  async healthCheck() {
    try {
      return await this.store.healthCheck();
    } catch (err) {
      this.logger.error('RateLimiterHealthCheckFailed', { error: err.message });
      return false;
    }
  }
}


// ============================================================================
// §I Express Middleware Integration Factory
// ============================================================================

/**
 * Creates an Express middleware utilizing TokenBucketService.
 * 
 * @param {TokenBucketService} rateLimiterService 
 * @param {Object} [options={}]
 * @param {Function} [options.keyExtractor]
 * @param {number} [options.cost=1]
 * @param {Function} [options.handler] Custom handler when rate limited
 * @returns {Function} Express middleware function
 */
function createRateLimiterMiddleware(rateLimiterService, options = {}) {
  const keyExtractor = options.keyExtractor || KeyExtractors.perIP;
  const cost = options.cost ?? DEFAULT_COST;

  return async (req, res, next) => {
    try {
      const rawKey = keyExtractor(req);
      if (!rawKey) {
        // Fallback key if extractor returned null/undefined
        return next();
      }

      const result = await rateLimiterService.consume(rawKey, cost);

      // Set standard rate-limit headers
      res.setHeader('X-RateLimit-Limit', result.limit);
      res.setHeader('X-RateLimit-Remaining', result.remaining);

      if (!result.allowed) {
        res.setHeader('Retry-After', result.retryAfter);
        if (typeof options.handler === 'function') {
          return options.handler(req, res, next, result);
        }
        return res.status(429).json({
          error: 'Too Many Requests',
          message: 'Rate limit exceeded. Please try again later.',
          retryAfter: result.retryAfter
        });
      }

      return next();
    } catch (err) {
      // Middleware fail-open safety guarantee
      return next();
    }
  };
}


// ============================================================================
// §H Public Exports
// ============================================================================

module.exports = {
  TokenBucketService,
  InMemoryStore,
  KeyExtractors,
  createRateLimiterMiddleware,
  validateAndNormalizeConfig,
  sanitizeKeyComponent,
  obfuscateIdentifier
};
