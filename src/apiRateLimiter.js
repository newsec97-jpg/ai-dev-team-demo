'use strict';

const crypto = require('crypto');

/**
 * Custom error class for rate limiter and validation issues.
 * @class RateLimiterError
 * @extends Error
 */
class RateLimiterError extends Error {
  constructor(message, code = 'RATE_LIMITER_ERROR') {
    super(message);
    this.name = 'RateLimiterError';
    this.code = code;
  }
}

// [SECTION A] Constants & Defaults

const DEFAULT_POLICIES = Object.freeze({
  general: {
    burst: { limit: 20, windowMs: 10000 },
    sustained: { limit: 100, windowMs: 60000 }
  }
});

const DEFAULT_CIRCUIT_BREAKER = Object.freeze({
  failureThreshold: 3,
  cooldownMs: 5000
});

const DEFAULT_OPTIONS = Object.freeze({
  trustProxy: false,
  storeTimeoutMs: 50,
  circuitBreaker: DEFAULT_CIRCUIT_BREAKER
});

/**
 * Internal NoopLogger fallback.
 */
class NoopLogger {
  info() {}
  warn() {}
  error() {}
  security() {}
}

// [SECTION B] Utility: Sanitization & Hashing

/**
 * Sanitizes and normalizes an input key string.
 * @param {string|null|undefined} input 
 * @returns {string|null}
 */
function sanitizeKey(input) {
  if (typeof input !== 'string' && typeof input !== 'number') {
    return null;
  }
  const str = String(input).trim();
  if (str.length === 0 || str.length > 256) {
    return null;
  }
  // Strip non-alphanumeric except safe characters
  return str.replace(/[^a-zA-Z0-9_\-.:@]/g, '');
}

/**
 * Creates a fast cryptographic SHA-256 hash of a string for logging (prevents scope leak).
 * @param {string} str 
 * @returns {string}
 */
function hashScope(str) {
  if (!str) return 'nil';
  return crypto.createHash('sha256').update(str).digest('hex').substring(0, 16);
}

// [SECTION C] Utility: Key Resolution (identity extraction)

/**
 * Default IP extractor securely respecting trustProxy configuration.
 * @param {import('http').IncomingMessage} req 
 * @param {boolean|number|string|function} trustProxy 
 * @param {string[]} proxyAllowlist 
 * @returns {string}
 */
function defaultIpExtractor(req, trustProxy, proxyAllowlist) {
  const remoteAddress = req.socket?.remoteAddress || req.connection?.remoteAddress || '127.0.0.1';
  let ip = '';

  if (trustProxy) {
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded) {
      const parts = String(forwarded).split(',').map(s => s.trim()).filter(Boolean);
      if (parts.length > 0) {
        if (typeof trustProxy === 'function') {
          ip = trustProxy(remoteAddress, parts);
        } else if (Array.isArray(proxyAllowlist) && proxyAllowlist.length > 0) {
          // If a proxy allowlist is defined, scan from right to left to find the first untrusted proxy / client IP
          let candidate = parts[parts.length - 1];
          for (let i = parts.length - 1; i >= 0; i--) {
            if (!proxyAllowlist.includes(parts[i])) {
              candidate = parts[i];
              break;
            }
          }
          ip = candidate;
        } else if (trustProxy === true) {
          // Standard safe default for trustProxy: true in many Express setups if no strict allowlist is given
          // Take the immediate client IP (rightmost or leftmost depending on standard conventions, standard secure Express takes first entry from right that is trusted, or fallback to remoteAddress)
          // To prevent IP spoofing entirely when trustProxy is boolean true without allowlist, fall back to remoteAddress or trust the leftmost if behind a known single-hop gateway, but safest is right-most or standard trust hop parsing. Here we take parts[parts.length - 1] or socket remote address if single hop.
          ip = parts[parts.length - 1];
        } else if (typeof trustProxy === 'number') {
          // Number of trusted hops from the right
          const index = parts.length - trustProxy;
          ip = parts[Math.max(0, index)];
        }
      }
    }
  }

  if (!ip) {
    ip = remoteAddress;
  }

  return sanitizeKey(ip) || '127.0.0.1';
}

/**
 * Default User identifier extractor.
 * @param {import('http').IncomingMessage} req 
 * @returns {string|null}
 */
function defaultUserExtractor(req) {
  const userId = req.user?.id || req.user?.sub || req.headers['x-api-key'] || null;
  return sanitizeKey(userId);
}

// [SECTION D] Utility: Clock & Window Math

/**
 * Computes retry-after seconds safely, clamped to minimum 1.
 * @param {number} windowStart 
 * @param {number} windowMs 
 * @param {number} now 
 * @returns {number}
 */
function computeRetryAfter(windowStart, windowMs, now) {
  const expiresAt = windowStart + windowMs;
  const diffMs = expiresAt - now;
  const seconds = Math.ceil(diffMs / 1000);
  return Math.max(1, seconds);
}

/**
 * Creates a timeout promise for racing store operations.
 * @param {number} ms 
 * @returns {Promise<never>}
 */
function timeoutPromise(ms) {
  return new Promise((_, reject) => {
    const timer = setTimeout(() => {
      reject(new RateLimiterError('Store operation timed out', 'STORE_TIMEOUT'));
    }, ms);
    // Unref so it doesn't block process exit
    if (timer.unref) timer.unref();
  });
}

// [SECTION E & F] Storage Adapter Interface & MemoryStore

/**
 * @typedef {Object} StorageAdapter
 * @property {function(string): Promise<{timestamps: number[], count: number}|null>} get
 * @property {function(string, number, number): Promise<{count: number, windowStart: number}>} increment
 * @property {function(string): Promise<void>} reset
 * @property {function(): Promise<boolean>} healthCheck
 */

/**
 * MemoryStore implementation (zero-dep, synchronous critical section per entry).
 * @implements {StorageAdapter}
 */
class MemoryStore {
  constructor() {
    /** @type {Map<string, number[]>} */
    this.storage = new Map();
    // Periodic cleanup of expired entries to prevent memory leaks
    this.cleanupInterval = setInterval(() => this._sweep(), 60000);
    if (this.cleanupInterval.unref) this.cleanupInterval.unref();
  }

  async get(key) {
    const timestamps = this.storage.get(key);
    if (!timestamps) return null;
    return { timestamps: [...timestamps], count: timestamps.length };
  }

  async increment(key, nowMs, windowMs) {
    let timestamps = this.storage.get(key);
    if (!timestamps) {
      timestamps = [];
      this.storage.set(key, timestamps);
    }

    const windowStart = nowMs - windowMs;
    // Lazy prune expired timestamps
    const validTimestamps = [];
    for (let i = 0; i < timestamps.length; i++) {
      if (timestamps[i] > windowStart) {
        validTimestamps.push(timestamps[i]);
      }
    }

    validTimestamps.push(nowMs);
    this.storage.set(key, validTimestamps);

    return {
      count: validTimestamps.length,
      windowStart: validTimestamps[0] || nowMs
    };
  }

  async reset(key) {
    this.storage.delete(key);
  }

  async healthCheck() {
    return true;
  }

  _sweep() {
    const now = Date.now();
    for (const [key, timestamps] of this.storage.entries()) {
      // Sweep keys where all timestamps are older than their active windows or idle > 5 minutes
      const maxWindowMs = 300000;
      const cutoff = now - maxWindowMs;
      
      let hasValid = false;
      for (let i = timestamps.length - 1; i >= 0; i--) {
        if (timestamps[i] > cutoff) {
          hasValid = true;
          break;
        }
      }
      
      if (!hasValid || timestamps.length === 0 || timestamps[timestamps.length - 1] < now - 300000) {
        this.storage.delete(key);
      }
    }
  }
}

// [SECTION G] RedisStore (optional adapter, lazy-loaded)

/**
 * RedisStore implementation utilizing ioredis or redis lazily.
 * @implements {StorageAdapter}
 */
class RedisStore {
  constructor(redisClientOptions = {}) {
    this.clientOptions = redisClientOptions;
    this.client = null;
    this._initRedis();
  }

  _initRedis() {
    try {
      const Redis = require('ioredis');
      this.client = new Redis(this.clientOptions);
    } catch (err) {
      try {
        const { createClient } = require('redis');
        this.client = createClient(this.clientOptions);
        this.client.connect().catch(() => {});
      } catch (err2) {
        throw new RateLimiterError('Redis client package (ioredis or redis) not installed', 'REDIS_MISSING');
      }
    }
  }

  async get(key) {
    if (!this.client) throw new RateLimiterError('Redis client not initialized', 'REDIS_UNAVAILABLE');
    const now = Date.now();
    const results = await this.client.zrangebyscore(key, now - 86400000, '+inf');
    if (!results || results.length === 0) return null;
    const timestamps = results.map(item => parseInt(item.split('-')[0], 10));
    return { timestamps, count: timestamps.length };
  }

  async increment(key, nowMs, windowMs) {
    if (!this.client) throw new RateLimiterError('Redis client not initialized', 'REDIS_UNAVAILABLE');
    const windowStart = nowMs - windowMs;
    // Use cryptographically secure random bytes to eliminate collision risks under high throughput
    const uniqueMember = `${nowMs}-${crypto.randomBytes(6).toString('hex')}`;

    const multi = this.client.multi();
    multi.zremrangebyscore(key, 0, windowStart);
    multi.zadd(key, nowMs, uniqueMember);
    // Explicitly scope cardinality check to the active window using zcount instead of zcard
    multi.zcount(key, windowStart + 1, '+inf');
    multi.pexpire(key, windowMs);

    const results = await multi.exec();
    // results structure: [[err, countRem], [err, countAdd], [err, countInWindow], [err, expire]]
    const count = results && results[2] && results[2][1] !== null ? results[2][1] : 1;

    return {
      count: Number(count),
      windowStart
    };
  }

  async reset(key) {
    if (!this.client) return;
    await this.client.del(key);
  }

  async healthCheck() {
    if (!this.client) return false;
    try {
      const pong = await this.client.ping();
      return pong === 'PONG' || pong === true;
    } catch {
      return false;
    }
  }
}

// [SECTION H] CircuitBreaker (degraded-mode controller)

class CircuitBreaker {
  constructor(config) {
    this.failureThreshold = config.failureThreshold;
    this.cooldownMs = config.cooldownMs;
    this.state = 'CLOSED'; // CLOSED, OPEN, HALF_OPEN
    this.consecutiveFailures = 0;
    this.openedAt = 0;
  }

  isOpen(clock) {
    const now = clock();
    if (this.state === 'OPEN') {
      if (now - this.openedAt >= this.cooldownMs) {
        this.state = 'HALF_OPEN';
        return false;
      }
      return true;
    }
    return false;
  }

  recordSuccess() {
    this.consecutiveFailures = 0;
    this.state = 'CLOSED';
  }

  recordFailure(clock) {
    this.consecutiveFailures++;
    if (this.consecutiveFailures >= this.failureThreshold || this.state === 'HALF_OPEN') {
      this.state = 'OPEN';
      this.openedAt = clock();
    }
  }
}

// [SECTION I] PolicyEngine & [SECTION J] Core Decision Engine Helpers

/**
 * Executes sub-window increment check with timeout race.
 * @param {StorageAdapter} store 
 * @param {string} key 
 * @param {object} subWindow 
 * @param {function} clock 
 * @param {number} timeoutMs 
 * @returns {Promise<{count: number, windowStart: number, blocked: boolean, retryAfter: number}>}
 */
async function checkWindow(store, key, subWindow, clock, timeoutMs) {
  const now = clock();
  const incrementPromise = store.increment(key, now, subWindow.windowMs);
  const result = await Promise.race([
    incrementPromise,
    timeoutPromise(timeoutMs)
  ]);

  const count = result.count;
  const windowStart = result.windowStart;
  const blocked = count > subWindow.limit;
  const retryAfter = computeRetryAfter(windowStart, subWindow.windowMs, now);

  return { count, windowStart, blocked, retryAfter };
}

// [SECTION K] Express Middleware Factory

/**
 * Creates a fully configured sliding-window rate limiter Express middleware.
 * @param {object} options 
 * @returns {function(import('http').IncomingMessage, import('http').ServerResponse, Function): Promise<void>}
 */
function createRateLimiter(options = {}) {
  const store = options.store || new MemoryStore();
  const logger = options.logger || new NoopLogger();
  const policies = options.policies || DEFAULT_POLICIES;
  const routePolicy = typeof options.routePolicy === 'function' ? options.routePolicy : () => 'general';
  
  const trustProxy = options.trustProxy ?? DEFAULT_OPTIONS.trustProxy;
  const proxyAllowlist = options.proxyAllowlist || [];
  const storeTimeoutMs = options.storeTimeoutMs ?? DEFAULT_OPTIONS.storeTimeoutMs;
  
  const cbConfig = Object.assign({}, DEFAULT_CIRCUIT_BREAKER, options.circuitBreaker);
  const circuitBreaker = new CircuitBreaker(cbConfig);

  const ipExtractor = options.keyExtractors?.ip || ((req) => defaultIpExtractor(req, trustProxy, proxyAllowlist));
  const userExtractor = options.keyExtractors?.user || defaultUserExtractor;

  const clock = typeof options.clock === 'function' ? options.clock : Date.now;
  const onLimitExceeded = typeof options.onLimitExceeded === 'function' ? options.onLimitExceeded : null;
  const onStoreError = typeof options.onStoreError === 'function' ? options.onStoreError : null;

  return async function rateLimiterMiddleware(req, res, next) {
    try {
      let policyName = 'general';
      try {
        policyName = routePolicy(req) || 'general';
      } catch {
        policyName = 'general';
      }

      let policy = policies[policyName];
      if (!policy) {
        logger.warn({ event: 'rateLimiter.unknownPolicy', policyName });
        policyName = 'general';
        policy = policies.general || DEFAULT_POLICIES.general;
      }

      const rawIp = ipExtractor(req);
      const rawUser = userExtractor(req);

      const ipKey = sanitizeKey(rawIp);
      const userKey = sanitizeKey(rawUser);

      const keys = [];
      if (ipKey) {
        keys.push({ scope: 'ip', key: `${policyName}:ip:${ipKey}` });
      }
      if (userKey) {
        keys.push({ scope: 'user', key: `${policyName}:user:${userKey}` });
      }
      if (keys.length === 0) {
        keys.push({ scope: 'anonymous', key: `${policyName}:anonymous:fallback` });
      }

      if (circuitBreaker.isOpen(clock)) {
        logger.security({ event: 'rateLimiter.degradedMode.skip', policyName });
        return next();
      }

      let isBlocked = false;
      let maxRetryAfter = 1;

      for (const scopeKeyObj of keys) {
        const subWindows = [
          { type: 'burst', config: policy.burst },
          { type: 'sustained', config: policy.sustained }
        ].filter(item => item.config && item.config.limit > 0);

        for (const subWin of subWindows) {
          let checkResult;
          try {
            checkResult = await checkWindow(store, scopeKeyObj.key, subWin.config, clock, storeTimeoutMs);
            circuitBreaker.recordSuccess();
          } catch (err) {
            circuitBreaker.recordFailure(clock);
            if (onStoreError) {
              try { onStoreError({ err, key: scopeKeyObj.key, policyName }); } catch {}
            }
            logger.error({ event: 'rateLimiter.storeError', message: err.message, code: err.code });
            continue;
          }

          if (checkResult.blocked) {
            isBlocked = true;
            if (checkResult.retryAfter > maxRetryAfter) {
              maxRetryAfter = checkResult.retryAfter;
            }
            break;
          }
        }

        if (isBlocked) break;
      }

      if (isBlocked) {
        const scopeHashed = keys.map(k => hashScope(k.key)).join(',');
        logger.warn({
          event: 'rateLimiter.limitExceeded',
          policyName,
          scopeHashed,
          retryAfterSeconds: maxRetryAfter
        });

        if (onLimitExceeded) {
          try {
            onLimitExceeded({ req, res, policyName, retryAfter: maxRetryAfter });
          } catch {}
        }

        if (!res.headersSent) {
          try {
            res.setHeader('Retry-After', maxRetryAfter);
            res.status(429).json({
              error: 'rate_limited',
              retryAfter: maxRetryAfter
            });
            return;
          } catch (jsonErr) {
            // Safely propagate or pass to next if response closed or headers already sent
            if (!res.headersSent) {
              return next(jsonErr);
            }
            return;
          }
        }
        return;
      }

      return next();
    } catch (err) {
      logger.error({ event: 'rateLimiter.middlewareFatal', message: err.message });
      return next(err);
    }
  };
}

// [SECTION L: Input Validation & Sanitization Module for Promo Codes]

/**
 * Validates promo code parameters adhering to rigorous security rules.
 * @param {string} code 
 * @param {string} userId 
 * @param {object} context 
 * @returns {{valid: boolean, reason?: string, discount?: number}}
 */
function validatePromoCode(code, userId, context = {}) {
  if (typeof code !== 'string' || typeof userId !== 'string') {
    return { valid: false, reason: 'invalid_input' };
  }

  const sanitizedCode = code.trim().toUpperCase();
  const sanitizedUserId = userId.trim();

  if (sanitizedCode.length === 0 || sanitizedCode.length > 32 || sanitizedUserId.length === 0 || sanitizedUserId.length > 64) {
    return { valid: false, reason: 'invalid_length' };
  }

  const codeRegex = /^[A-Z0-9_-]+$/;
  if (!codeRegex.test(sanitizedCode)) {
    return { valid: false, reason: 'malformed_code' };
  }

  const activePromos = context.activePromos || {};
  const promoConfig = activePromos[sanitizedCode];

  if (!promoConfig) {
    return { valid: false, reason: 'code_not_found' };
  }

  const now = context.clock ? context.clock() : Date.now();
  if (promoConfig.expiresAt && now > promoConfig.expiresAt) {
    return { valid: false, reason: 'code_expired' };
  }

  const redeemedUsers = context.redeemedUsers || new Set();
  const redemptionKey = `${sanitizedCode}:${sanitizedUserId}`;
  if (redeemedUsers.has(redemptionKey) || (promoConfig.blacklist && promoConfig.blacklist.includes(sanitizedUserId))) {
    return { valid: false, reason: 'already_redeemed' };
  }

  return {
    valid: true,
    discount: promoConfig.discount || 0
  };
}

// [SECTION M] Public Exports

module.exports = {
  createRateLimiter,
  MemoryStore,
  RedisStore,
  DEFAULT_POLICIES,
  RateLimiterError,
  validatePromoCode
};