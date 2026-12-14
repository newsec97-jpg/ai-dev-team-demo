'use strict';

const crypto = require('crypto');

/**
 * Redacts sensitive fields from headers and payload bodies for structured logging.
 * Enforces safety limits against recursive DoS / deep object traversal attacks.
 * 
 * @param {Object} headers - HTTP request headers.
 * @param {Object|string} payload - Request body payload.
 * @param {number} [maxDepth=10] - Maximum recursion depth to prevent stack overflow/DoS.
 * @returns {{headers: Object, payload: Object|string}} Redacted copies.
 */
function redactLogData(headers = {}, payload = {}, maxDepth = 10) {
  const sensitiveHeaderKeys = new Set([
    'authorization',
    'x-webhook-signature',
    'cookie',
    'x-api-key',
  ]);

  const redactedHeaders = {};
  for (const [key, value] of Object.entries(headers)) {
    if (Object.prototype.hasOwnProperty.call(headers, key)) {
      if (sensitiveHeaderKeys.has(key.toLowerCase())) {
        redactedHeaders[key] = '[REDACTED]';
      } else {
        redactedHeaders[key] = value;
      }
    }
  }

  let redactedPayload = payload;
  if (payload && typeof payload === 'object' && !Buffer.isBuffer(payload)) {
    try {
      const clone = JSON.parse(JSON.stringify(payload));
      const sensitivePayloadKeys = ['password', 'secret', 'token', 'credit_card', 'cvv', 'ssn'];
      
      const redactRecursive = (obj, depth) => {
        if (!obj || typeof obj !== 'object' || depth > maxDepth) return;
        for (const k of Object.keys(obj)) {
          if (Object.prototype.hasOwnProperty.call(obj, k)) {
            // Guard against prototype pollution and dangerous keys
            if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
              continue;
            }
            if (sensitivePayloadKeys.includes(k.toLowerCase())) {
              obj[k] = '[REDACTED]';
            } else if (typeof obj[k] === 'object' && obj[k] !== null) {
              redactRecursive(obj[k], depth + 1);
            }
          }
        }
      };
      redactRecursive(clone, 0);
      redactedPayload = clone;
    } catch (err) {
      redactedPayload = '[UNPARSABLE_PAYLOAD]';
    }
  }

  return { headers: redactedHeaders, payload: redactedPayload };
}

/**
 * WebhookSecurityService handles cryptographic signature verification, replay protection,
 * and atomic idempotency tracking.
 */
class WebhookSecurityService {
  /**
   * @param {Object} options - Configuration options.
   * @param {string} [options.secret] - HMAC secret key (defaults to process.env.WEBHOOK_SECRET).
   * @param {number} [options.toleranceSeconds] - Allowed timestamp window in seconds (defaults to 300).
   * @param {Object} options.idempotencyStore - Storage client implementing atomic check-and-set semantics (e.g., Redis client).
   * @param {Object} [options.logger] - Structured logger implementation (e.g., console/winston).
   */
  constructor(options = {}) {
    this.options = options;
    this._initialized = false;
  }

  /**
   * Validates configuration and ensures environment variables or dependencies are present.
   * Called lazily or explicitly to avoid import-time throwing.
   */
  _ensureInitialized() {
    if (this._initialized) return;

    this.secret = this.options.secret || process.env.WEBHOOK_SECRET;
    if (!this.secret) {
      throw new Error('WebhookSecurityService initialization failed: WEBHOOK_SECRET environment variable is missing.');
    }

    this.toleranceSeconds = Number(this.options.toleranceSeconds || process.env.WEBHOOK_TOLERANCE_SECONDS || 300);
    this.idempotencyStore = this.options.idempotencyStore;
    
    if (!this.idempotencyStore) {
      throw new Error('WebhookSecurityService initialization failed: idempotencyStore client is required.');
    }

    this.logger = this.options.logger || {
      info: (msg, meta) => console.log(JSON.stringify({ level: 'INFO', msg, ...meta })),
      warn: (msg, meta) => console.warn(JSON.stringify({ level: 'WARN', msg, ...meta })),
      error: (msg, meta) => console.error(JSON.stringify({ level: 'ERROR', msg, ...meta }))
    };

    this._initialized = true;
  }

  /**
   * Verifies the HMAC-SHA256 signature of a raw request body using constant-time comparison.
   * 
   * @param {Buffer|string} rawBody - Raw unparsed request body.
   * @param {string} signatureHeader - Signature header value (e.g., "sha256=<hex>" or just hex).
   * @returns {boolean} True if signature is valid.
   */
  verifySignature(rawBody, signatureHeader) {
    this._ensureInitialized();

    if (!rawBody || !signatureHeader) {
      return false;
    }

    const bodyBuffer = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');

    // Extract signature if prefixed (e.g., "sha256=...")
    let receivedSignature = signatureHeader.trim();
    if (receivedSignature.includes('=')) {
      const parts = receivedSignature.split('=');
      receivedSignature = parts[parts.length - 1];
    }

    let computedHmac;
    try {
      computedHmac = crypto
        .createHmac('sha256', this.secret)
        .update(bodyBuffer)
        .digest('hex');
    } catch (err) {
      this.logger.error('Failed to compute HMAC signature', { error: err.message });
      return false;
    }

    let receivedBuffer;
    try {
      receivedBuffer = Buffer.from(receivedSignature, 'hex');
    } catch (err) {
      return false;
    }

    let computedBuffer;
    try {
      computedBuffer = Buffer.from(computedHmac, 'hex');
    } catch (err) {
      return false;
    }

    if (receivedBuffer.length !== computedBuffer.length) {
      return false;
    }

    return crypto.timingSafeEqual(receivedBuffer, computedBuffer);
  }

  /**
   * Enforces replay protection by validating that the event timestamp is within the tolerance window.
   * 
   * @param {number|string} timestamp - Unix timestamp (seconds or milliseconds) or ISO date string.
   * @returns {boolean} True if timestamp is fresh and within tolerance.
   */
  verifyTimestamp(timestamp) {
    this._ensureInitialized();

    if (!timestamp && timestamp !== 0) {
      return false;
    }

    let parsedTimeMs;
    if (typeof timestamp === 'number') {
      parsedTimeMs = timestamp > 10000000000 ? timestamp : timestamp * 1000;
    } else if (typeof timestamp === 'string') {
      const num = Number(timestamp);
      if (!isNaN(num)) {
        parsedTimeMs = num > 10000000000 ? num : num * 1000;
      } else {
        const parsedDate = Date.parse(timestamp);
        if (isNaN(parsedDate)) return false;
        parsedTimeMs = parsedDate;
      }
    } else {
      return false;
    }

    const nowMs = Date.now();
    const toleranceMs = this.toleranceSeconds * 1000;

    const diff = Math.abs(nowMs - parsedTimeMs);

    return diff <= toleranceMs;
  }

  /**
   * Atomically claims an idempotency key or transitions from 'FAILED' to 'PROCESSING' 
   * using an atomic Redis Lua script to prevent TOCTOU race conditions.
   * 
   * @param {string} idempotencyKey - Unique event ID or idempotency key.
   * @param {number} [ttlSeconds=86400] - TTL for idempotency record in seconds.
   * @returns {Promise<{allowed: boolean, status: string, error?: string}>}
   */
  async acquireIdempotencyLock(idempotencyKey, ttlSeconds = 86400) {
    this._ensureInitialized();

    if (!idempotencyKey) {
      return { allowed: false, status: 'INVALID_KEY', error: 'Missing idempotency key' };
    }

    const key = `webhook:idempotency:${idempotencyKey}`;

    try {
      // If store supports eval (Redis clients like ioredis / node-redis), use atomic Lua script with redis.call
      if (typeof this.idempotencyStore.eval === 'function') {
        const luaScript = `
          local current = redis.call('get', KEYS[1])
          if current == false or current == nil then
            redis.call('set', KEYS[1], 'PROCESSING', 'EX', ARGV[1])
            return 'ACQUIRED'
          elseif current == 'FAILED' then
            redis.call('set', KEYS[1], 'PROCESSING', 'EX', ARGV[1])
            return 'RETRY_ACQUIRED'
          else
            return current
          end
        `;
        let res;
        try {
          res = await this.idempotencyStore.eval(luaScript, 1, key, String(ttlSeconds));
        } catch (evalErr) {
          if (typeof this.idempotencyStore.executeIsolated === 'function' || typeof this.idempotencyStore.sendCommand === 'function') {
            res = await this.idempotencyStore.eval(luaScript, { keys: [key], arguments: [String(ttlSeconds)] });
          } else {
            throw evalErr;
          }
        }

        if (res === 'ACQUIRED') {
          return { allowed: true, status: 'PROCESSING' };
        } else if (res === 'RETRY_ACQUIRED') {
          return { allowed: true, status: 'RETRY_PROCESSING' };
        } else if (res === 'COMPLETED') {
          return { allowed: false, status: 'COMPLETED', error: 'Event already successfully processed' };
        } else if (res === 'PROCESSING') {
          return { allowed: false, status: 'PROCESSING', error: 'Event currently processing concurrently' };
        } else {
          return { allowed: true, status: 'PROCESSING' };
        }
      }

      // Fallback implementation if store doesn't support eval directly (e.g. mock stores in unit tests)
      let acquired = false;
      let currentState = null;

      if (typeof this.idempotencyStore.setNX === 'function') {
        acquired = await this.idempotencyStore.setNX(key, 'PROCESSING', ttlSeconds);
        if (!acquired) {
          currentState = await this.idempotencyStore.get(key);
        }
      } else if (typeof this.idempotencyStore.set === 'function') {
        const result = await this.idempotencyStore.set(key, 'PROCESSING', 'NX', 'EX', ttlSeconds);
        acquired = (result === 'OK' || result === true);
        if (!acquired) {
          currentState = await this.idempotencyStore.get(key);
        }
      } else {
        throw new Error('idempotencyStore must implement set/setNX methods.');
      }

      if (acquired) {
        return { allowed: true, status: 'PROCESSING' };
      }

      switch (currentState) {
        case 'COMPLETED':
          return { allowed: false, status: 'COMPLETED', error: 'Event already successfully processed' };
        case 'PROCESSING':
          return { allowed: false, status: 'PROCESSING', error: 'Event currently processing concurrently' };
        case 'FAILED':
          if (typeof this.idempotencyStore.set === 'function') {
            await this.idempotencyStore.set(key, 'PROCESSING', 'EX', ttlSeconds);
          }
          return { allowed: true, status: 'RETRY_PROCESSING' };
        default:
          return { allowed: true, status: 'PROCESSING' };
      }
    } catch (err) {
      this.logger.error('Idempotency lock acquisition error', { idempotencyKey, error: err.message });
      return { allowed: false, status: 'STORE_ERROR', error: 'Internal idempotency store error' };
    }
  }

  /**
   * Updates the final status of an idempotency execution.
   * 
   * @param {string} idempotencyKey - Unique event ID.
   * @param {'COMPLETED'|'FAILED'} status - Final status.
   * @param {number} [ttlSeconds=86400] - TTL in seconds.
   */
  async finalizeIdempotency(idempotencyKey, status, ttlSeconds = 86400) {
    this._ensureInitialized();
    if (!idempotencyKey) return;

    const key = `webhook:idempotency:${idempotencyKey}`;
    try {
      if (typeof this.idempotencyStore.set === 'function') {
        await this.idempotencyStore.set(key, status, 'EX', ttlSeconds);
      }
    } catch (err) {
      this.logger.error('Failed to finalize idempotency state', { idempotencyKey, status, error: err.message });
    }
  }

  /**
   * Generates Express middleware for complete webhook verification, replay protection, and idempotency.
   * 
   * @param {Object} config - Middleware configuration.
   * @param {string} [config.signatureHeaderName] - Header name for signature (default: 'x-webhook-signature').
   * @param {string} [config.timestampHeaderName] - Header name for timestamp (default: 'x-webhook-timestamp').
   * @param {string} [config.idempotencyHeaderName] - Header name for event/idempotency ID (default: 'x-webhook-id').
   * @param {Function} [config.getIdempotencyKey] - Custom extractor function `(req) => string`.
   * @param {Function} [config.getTimestamp] - Custom extractor function `(req) => number|string`.
   * @returns {Function} Express middleware.
   */
  createExpressMiddleware(config = {}) {
    const sigHeader = (config.signatureHeaderName || 'x-webhook-signature').toLowerCase();
    const timeHeader = (config.timestampHeaderName || 'x-webhook-timestamp').toLowerCase();
    const idHeader = (config.idempotencyHeaderName || 'x-webhook-id').toLowerCase();

    return async (req, res, next) => {
      try {
        this._ensureInitialized();

        // Enforce safe raw body parsing requirement
        if (!req.rawBody || !Buffer.isBuffer(req.rawBody)) {
          this.logger.error('Webhook middleware configuration error: req.rawBody Buffer is missing. Ensure upstream body parser populates req.rawBody via verify callback.');
          return res.status(500).json({ error: 'Webhook configuration error' });
        }

        const rawBody = req.rawBody;
        const signature = req.headers[sigHeader];
        
        let timestamp = config.getTimestamp ? config.getTimestamp(req) : req.headers[timeHeader];
        let idempotencyKey = config.getIdempotencyKey ? config.getIdempotencyKey(req) : req.headers[idHeader];

        const redacted = redactLogData(req.headers, req.body || rawBody);

        // 1. Verify Signature
        if (!signature || !this.verifySignature(rawBody, signature)) {
          this.logger.warn('Webhook signature verification failed', { headers: redacted.headers });
          return res.status(401).json({ error: 'Invalid webhook signature' });
        }

        // 2. Verify Timestamp (Replay Protection)
        if (timestamp === undefined || timestamp === null || !this.verifyTimestamp(timestamp)) {
          this.logger.warn('Webhook timestamp validation failed / Replay attack detected', { 
            headers: redacted.headers, 
            timestamp 
          });
          return res.status(400).json({ error: 'Invalid or expired webhook timestamp (replay protection)' });
        }

        // 3. Idempotency Check
        if (!idempotencyKey) {
          this.logger.warn('Webhook missing idempotency ID', { headers: redacted.headers });
          return res.status(400).json({ error: 'Missing webhook idempotency identifier' });
        }

        const lockResult = await this.acquireIdempotencyLock(idempotencyKey);
        if (!lockResult.allowed) {
          if (lockResult.status === 'COMPLETED') {
            this.logger.info('Duplicate webhook delivery detected (already completed)', { idempotencyKey });
            return res.status(200).json({ received: true, status: 'already_processed' });
          }
          if (lockResult.status === 'PROCESSING') {
            this.logger.warn('Concurrent duplicate webhook delivery detected', { idempotencyKey });
            return res.status(409).json({ error: 'Webhook currently processing concurrently' });
          }
          this.logger.error('Webhook idempotency lock rejected', { idempotencyKey, reason: lockResult.error });
          return res.status(500).json({ error: 'Webhook processing error' });
        }

        req.webhookSecurity = {
          idempotencyKey,
          markCompleted: async () => await this.finalizeIdempotency(idempotencyKey, 'COMPLETED'),
          markFailed: async () => await this.finalizeIdempotency(idempotencyKey, 'FAILED')
        };

        this.logger.info('Webhook verified successfully', { idempotencyKey });
        next();
      } catch (err) {
        this.logger.error('Unhandled error in webhook security middleware', { error: err.message, stack: err.stack });
        return res.status(500).json({ error: 'Internal server error' });
      }
    };
  }
}

module.exports = {
  WebhookSecurityService,
  redactLogData
};
