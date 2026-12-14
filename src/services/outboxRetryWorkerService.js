/**
 * @file src/services/outboxRetryWorkerService.js
 * @description Production-grade Transactional Outbox Pattern implementation with
 * atomic state transitions, lease-based worker concurrency control, exponential
 * backoff with jitter, DLQ replay with safety guards, and strict PII/Secret redaction.
 */

'use strict';

const crypto = require('crypto');
const { EventEmitter } = require('events');
const util = require('util');

// ============================================================================
// §A Errors & Enums
// ============================================================================

const OutboxEventStatus = Object.freeze({
  PENDING: 'PENDING',
  PROCESSING: 'PROCESSING',
  COMPLETED: 'COMPLETED',
  FAILED: 'FAILED',
  DLQ: 'DLQ'
});

class OutboxError extends Error {
  constructor(message, code, statusCode = 500, details = {}) {
    super(message);
    this.name = this.constructor.name;
    this.code = code;
    this.statusCode = statusCode;
    this.details = details;
    Error.captureStackTrace(this, this.constructor);
  }
}

class TransientOutboxError extends OutboxError {
  constructor(message, details = {}) {
    super(message, 'TRANSIENT_OUTBOX_ERROR', 503, details);
  }
}

class PermanentOutboxError extends OutboxError {
  constructor(message, details = {}) {
    super(message, 'PERMANENT_OUTBOX_ERROR', 400, details);
  }
}

class ValidationError extends OutboxError {
  constructor(message, details = {}) {
    super(message, 'VALIDATION_ERROR', 422, details);
  }
}

class ConcurrentClaimError extends OutboxError {
  constructor(message, details = {}) {
    super(message, 'CONCURRENT_CLAIM_ERROR', 409, details);
  }
}

class NotFoundError extends OutboxError {
  constructor(message, details = {}) {
    super(message, 'NOT_FOUND_ERROR', 404, details);
  }
}

const OutboxErrors = Object.freeze({
  OutboxError,
  TransientOutboxError,
  PermanentOutboxError,
  ValidationError,
  ConcurrentClaimError,
  NotFoundError,
  EventStatus: OutboxEventStatus
});

// ============================================================================
// §B Utils: backoff (exponentialBackoffWithJitter)
// ============================================================================

/**
 * Calculates exponential backoff delay with full jitter.
 * Formula: sleep = random_between(0, min(maxDelay, baseDelay * 2^attempt))
 * 
 * @param {number} attempt - Current attempt number (0-indexed or 1-indexed)
 * @param {Object} [options]
 * @param {number} [options.baseDelayMs=1000] - Base delay in ms
 * @param {number} [options.maxDelayMs=300000] - Maximum cap delay in ms (5 mins)
 * @param {number} [options.multiplier=2] - Exponential multiplier
 * @returns {number} Delay in milliseconds
 */
function exponentialBackoffWithJitter(attempt, options = {}) {
  const baseDelayMs = options.baseDelayMs ?? 1000;
  const maxDelayMs = options.maxDelayMs ?? 300000;
  const multiplier = options.multiplier ?? 2;

  const safeAttempt = Math.max(0, attempt);
  const exponentialComponent = baseDelayMs * Math.pow(multiplier, safeAttempt);
  const cappedDelay = Math.min(maxDelayMs, exponentialComponent);

  return Math.floor(Math.random() * cappedDelay);
}

// ============================================================================
// §C Utils: redact (createRedactor)
// ============================================================================

const DEFAULT_SENSITIVE_KEYS = new Set([
  'password', 'passwd', 'secret', 'token', 'authorization', 'api_key', 'apikey',
  'credit_card', 'creditcard', 'cc_number', 'cvv', 'ssn', 'social_security',
  'private_key', 'access_token', 'refresh_token', 'auth'
]);

/**
 * Creates a robust redactor instance to scrub sensitive keys and PII patterns.
 * 
 * @param {Object} [options]
 * @param {Set<string>} [options.sensitiveKeys]
 * @param {string} [options.mask='[REDACTED]']
 * @returns {Object} Redactor interface
 */
function createRedactor(options = {}) {
  const sensitiveKeys = options.sensitiveKeys || DEFAULT_SENSITIVE_KEYS;
  const mask = options.mask || '[REDACTED]';

  const ccRegex = /\b(?:\d[ -]*?){13,16}\b/g;
  const ssnRegex = /\b(?!000|666|9\d{2})\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b/g;
  const jwtRegex = /\beyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/=]*\b/g;

  function redactValue(val, key = '') {
    if (val === null || val === undefined) return val;

    const lowerKey = typeof key === 'string' ? key.toLowerCase() : '';
    if (sensitiveKeys.has(lowerKey)) {
      return mask;
    }

    if (typeof val === 'string') {
      let cleaned = val.replace(jwtRegex, mask);
      cleaned = cleaned.replace(ccRegex, mask);
      cleaned = cleaned.replace(ssnRegex, mask);
      return cleaned;
    }

    if (Array.isArray(val)) {
      return val.map(item => redactValue(item, key));
    }

    if (typeof val === 'object') {
      const redactedObj = {};
      for (const [k, v] of Object.entries(val)) {
        if (sensitiveKeys.has(k.toLowerCase())) {
          redactedObj[k] = mask;
        } else {
          redactedObj[k] = redactValue(v, k);
        }
      }
      return redactedObj;
    }

    return val;
  }

  return {
    redact: (input, key = '') => {
      try {
        return redactValue(input, key);
      } catch (err) {
        return '[REDACTION_ERROR_MASKED]';
      }
    }
  };
}

// ============================================================================
// §D Utils: sanitize/validate (validateEventInput, validateConfig)
// ============================================================================

function validateEventInput(eventData) {
  if (!eventData || typeof eventData !== 'object') {
    throw new ValidationError('Event payload must be a valid non-null object');
  }
  if (!eventData.aggregateType || typeof eventData.aggregateType !== 'string') {
    throw new ValidationError('Event missing required string field: aggregateType');
  }
  if (!eventData.aggregateId || typeof eventData.aggregateId !== 'string') {
    throw new ValidationError('Event missing required string field: aggregateId');
  }
  if (!eventData.eventType || typeof eventData.eventType !== 'string') {
    throw new ValidationError('Event missing required string field: eventType');
  }
  if (!eventData.payload || typeof eventData.payload !== 'object') {
    throw new ValidationError('Event missing required object field: payload');
  }
  return true;
}

function validateConfig(config) {
  if (!config || typeof config !== 'object') {
    throw new ValidationError('Configuration object is required');
  }
  if (typeof config.publisher !== 'function') {
    throw new ValidationError('Publisher function is required in service configuration');
  }
  if (typeof config.classifyError !== 'function') {
    throw new ValidationError('ClassifyError function is required in service configuration');
  }
}

// ============================================================================
// §E Adapter Contracts (JSDoc Type Definitions)
// ============================================================================

/**
 * @typedef {Object} OutboxEvent
 * @property {string} id
 * @property {string} aggregateType
 * @property {string} aggregateId
 * @property {string} eventType
 * @property {Object} payload
 * @property {string} status - PENDING | PROCESSING | COMPLETED | FAILED | DLQ
 * @property {number} retryCount
 * @property {number} maxRetries
 * @property {Date|null} nextAttemptAt
 * @property {string|null} lockedBy
 * @property {Date|null} lockedAt
 * @property {Array<Object>} errorHistory
 * @property {Date} createdAt
 * @property {Date} updatedAt
 * @property {number} version
 */

/**
 * @typedef {Object} RepositoryAdapter
 * @property {function(Object, Object=): Promise<OutboxEvent>} saveEventWithinTransaction
 * @property {function(string, number, Date, number): Promise<Array<OutboxEvent>>} claimBatch
 * @property {function(string): Promise<void>} markCompleted
 * @property {function(string, string, Date, number): Promise<void>} markFailedAndScheduleRetry
 * @property {function(string, Object): Promise<void>} moveToDlq
 * @property {function(Date): Promise<number>} reclaimStaleLeases
 * @property {function(string, string, Object=): Promise<OutboxEvent>} getById
 * @property {function(Object=): Promise<Array<OutboxEvent>>} getDlqEvents
 * @property {function(string, string): Promise<OutboxEvent>} replayDlqEvent
 */

/**
 * @typedef {Object} LoggerAdapter
 * @property {function(string, Object=): void} info
 * @property {function(string, Object=): void} warn
 * @property {function(string, Object=): void} error
 * @property {function(string, Object=): void} debug
 */

/**
 * @typedef {Object} CacheAdapter
 * @property {function(string, string, number): Promise<boolean>} setnx
 * @property {function(string): Promise<string|null>} get
 * @property {function(string): Promise<number>} del
 */

/**
 * @typedef {Object} RateLimiterAdapter
 * @property {function(string, number, number): Promise<boolean>} acquireToken
 */

/**
 * @typedef {Object} ClockAdapter
 * @property {function(): Date} now
 */

/**
 * @typedef {Object} IdGeneratorAdapter
 * @property {function(): string} generate
 */

const noopMetrics = {
  increment: () => {},
  gauge: () => {}
};

// ============================================================================
// §F Default In-Memory Repository Adapter
// ============================================================================

/**
 * Default in-memory repository implementing thread-safe atomic claim, leases, and versioning.
 * Production deployments should swap this for a PostgreSQL/MySQL/DynamoDB implementation.
 * 
 * @param {Object} deps
 * @param {ClockAdapter} deps.clock
 * @param {IdGeneratorAdapter} deps.idGenerator
 * @returns {RepositoryAdapter}
 */
function createInMemoryOutboxRepository({ clock, idGenerator }) {
  /** @type {Map<string, OutboxEvent>} */
  const store = new Map();
  
  // Robust queue-based mutex locking primitive to prevent deadlocks and unhandled rejection stalls
  let tail = Promise.resolve();

  async function withLock(fn) {
    let unlock;
    const current = new Promise((resolve) => {
      unlock = resolve;
    });
    const previous = tail;
    tail = current;

    await previous.catch(() => {}); // Swallow previous rejections so queue never deadlocks

    try {
      return await fn();
    } finally {
      unlock();
    }
  }

  const MAX_ERROR_HISTORY = 10;

  function sanitizeErrorMeta(errorMeta) {
    return {
      message: errorMeta && errorMeta.message ? String(errorMeta.message) : 'Unknown error',
      code: errorMeta && errorMeta.code ? String(errorMeta.code) : 'UNKNOWN_ERROR'
    };
  }

  return {
    async saveEventWithinTransaction(eventData, txClient = null) {
      return withLock(async () => {
        validateEventInput(eventData);
        const id = eventData.id || idGenerator.generate();
        const now = clock.now();

        if (store.has(id)) {
          throw new ConcurrentClaimError(`Event with id ${id} already exists`);
        }

        const event = {
          id,
          aggregateType: eventData.aggregateType,
          aggregateId: eventData.aggregateId,
          eventType: eventData.eventType,
          payload: structuredClone(eventData.payload),
          status: OutboxEventStatus.PENDING,
          retryCount: 0,
          maxRetries: eventData.maxRetries ?? 5,
          nextAttemptAt: eventData.nextAttemptAt ? new Date(eventData.nextAttemptAt) : now,
          lockedBy: null,
          lockedAt: null,
          errorHistory: [],
          createdAt: now,
          updatedAt: now,
          version: 1
        };

        store.set(id, event);
        return structuredClone(event);
      });
    },

    async claimBatch(workerId, batchSize = 10, now = clock.now(), leaseDurationMs = 30000) {
      return withLock(async () => {
        const claimed = [];
        for (const [id, event] of store.entries()) {
          if (claimed.length >= batchSize) break;

          const isEligible = 
            (event.status === OutboxEventStatus.PENDING || event.status === OutboxEventStatus.FAILED) &&
            (!event.nextAttemptAt || new Date(event.nextAttemptAt) <= now) &&
            (!event.lockedBy || (event.lockedAt && (now.getTime() - new Date(event.lockedAt).getTime() > leaseDurationMs)));

          if (isEligible) {
            const currentVersion = event.version;
            event.status = OutboxEventStatus.PROCESSING;
            event.lockedBy = workerId;
            event.lockedAt = now;
            event.version = currentVersion + 1;
            event.updatedAt = now;
            claimed.push(structuredClone(event));
          }
        }
        return claimed;
      });
    },

    async markCompleted(id) {
      return withLock(async () => {
        if (!id || typeof id !== 'string') {
          throw new ValidationError('A valid event id string is required');
        }
        const event = store.get(id);
        if (!event) {
          throw new NotFoundError(`Event with id ${id} not found`);
        }
        event.status = OutboxEventStatus.COMPLETED;
        event.lockedBy = null;
        event.lockedAt = null;
        event.updatedAt = clock.now();
        event.version += 1;
      });
    },

    async markFailedAndScheduleRetry(id, workerId, nextAttemptAt, errorMeta) {
      return withLock(async () => {
        if (!id || typeof id !== 'string') {
          throw new ValidationError('A valid event id string is required');
        }
        const event = store.get(id);
        if (!event) {
          throw new NotFoundError(`Event with id ${id} not found`);
        }
        if (event.lockedBy && event.lockedBy !== workerId) {
          throw new ConcurrentClaimError(`Event ${id} is locked by another worker`);
        }
        event.status = OutboxEventStatus.FAILED;
        event.retryCount += 1;
        event.nextAttemptAt = new Date(nextAttemptAt);
        event.lockedBy = null;
        event.lockedAt = null;
        
        const sanitized = sanitizeErrorMeta(errorMeta);
        event.errorHistory.push({
          timestamp: clock.now(),
          message: sanitized.message,
          code: sanitized.code
        });
        if (event.errorHistory.length > MAX_ERROR_HISTORY) {
          event.errorHistory.shift();
        }

        event.updatedAt = clock.now();
        event.version += 1;
      });
    },

    async moveToDlq(id, errorMeta) {
      return withLock(async () => {
        if (!id || typeof id !== 'string') {
          throw new ValidationError('A valid event id string is required');
        }
        const event = store.get(id);
        if (!event) {
          throw new NotFoundError(`Event with id ${id} not found`);
        }
        event.status = OutboxEventStatus.DLQ;
        event.lockedBy = null;
        event.lockedAt = null;

        const sanitized = sanitizeErrorMeta(errorMeta);
        event.errorHistory.push({
          timestamp: clock.now(),
          message: `Moved to DLQ: ${sanitized.message}`,
          code: sanitized.code
        });
        if (event.errorHistory.length > MAX_ERROR_HISTORY) {
          event.errorHistory.shift();
        }

        event.updatedAt = clock.now();
        event.version += 1;
      });
    },

    async reclaimStaleLeases(leaseDurationMs = 30000) {
      return withLock(async () => {
        const now = clock.now();
        let count = 0;
        for (const event of store.values()) {
          if (event.status === OutboxEventStatus.PROCESSING && event.lockedAt) {
            if (now.getTime() - new Date(event.lockedAt).getTime() > leaseDurationMs) {
              event.status = OutboxEventStatus.PENDING;
              event.lockedBy = null;
              event.lockedAt = null;
              event.updatedAt = now;
              event.version += 1;
              count++;
            }
          }
        }
        return count;
      });
    },

    async getById(id) {
      return withLock(async () => {
        if (!id || typeof id !== 'string') {
          throw new ValidationError('A valid event id string is required');
        }
        const event = store.get(id);
        return event ? structuredClone(event) : null;
      });
    },

    async getDlqEvents() {
      return withLock(async () => {
        const dlq = [];
        for (const event of store.values()) {
          if (event.status === OutboxEventStatus.DLQ) {
            dlq.push(structuredClone(event));
          }
        }
        return dlq;
      });
    },

    async replayDlqEvent(id, targetStatus = OutboxEventStatus.PENDING) {
      return withLock(async () => {
        if (!id || typeof id !== 'string') {
          throw new ValidationError('A valid event id string is required');
        }
        const event = store.get(id);
        if (!event) {
          throw new NotFoundError(`Event with id ${id} not found`);
        }
        if (event.status !== OutboxEventStatus.DLQ) {
          throw new ValidationError(`Event ${id} is not in DLQ (status: ${event.status})`);
        }
        event.status = targetStatus;
        event.retryCount = 0;
        event.nextAttemptAt = clock.now();
        event.lockedBy = null;
        event.lockedAt = null;
        event.updatedAt = clock.now();
        event.version += 1;
        return structuredClone(event);
      });
    }
  };
}

// ============================================================================
// §G Default In-Memory Cache/RateLimiter Adapter
// ============================================================================

function createInMemoryCache() {
  const cache = new Map();
  // Synchronized queue-based mutex for atomic setnx operations under asynchronous execution
  let cacheTail = Promise.resolve();

  async function withCacheLock(fn) {
    let unlock;
    const current = new Promise((resolve) => {
      unlock = resolve;
    });
    const previous = cacheTail;
    cacheTail = current;

    await previous.catch(() => {});

    try {
      return await fn();
    } finally {
      unlock();
    }
  }

  return {
    async setnx(key, value, ttlMs) {
      return withCacheLock(async () => {
        if (cache.has(key)) return false;
        cache.set(key, value);
        if (ttlMs) {
          setTimeout(() => {
            withCacheLock(async () => {
              cache.delete(key);
            }).catch(() => {});
          }, ttlMs);
        }
        return true;
      });
    },
    async get(key) {
      return withCacheLock(async () => {
        return cache.get(key) || null;
      });
    },
    async del(key) {
      return withCacheLock(async () => {
        return cache.delete(key) ? 1 : 0;
      });
    }
  };
}

function createInMemoryRateLimiter({ cache }) {
  return {
    async acquireToken(key, limit = 100, windowMs = 1000) {
      const bucketKey = `rl:${key}:${Math.floor(Date.now() / windowMs)}`;
      let count = await cache.get(bucketKey);
      if (count === null) {
        const acquired = await cache.setnx(bucketKey, '1', windowMs);
        if (acquired) return true;
        count = await cache.get(bucketKey);
      }
      const parsed = count !== null ? parseInt(count, 10) : 0;
      if (parsed < limit) {
        await cache.del(bucketKey);
        await cache.setnx(bucketKey, String(parsed + 1), windowMs);
        return true;
      }
      return false;
    }
  };
}

// ============================================================================
// §H Default Logger Adapter
// ============================================================================

function createDefaultLogger({ redactor }) {
  function formatLog(level, msg, meta = {}) {
    const safeMeta = redactor ? redactor.redact(meta) : meta;
    const logEntry = {
      timestamp: new Date().toISOString(),
      level: level.toUpperCase(),
      message: msg,
      ...safeMeta
    };
    console.log(JSON.stringify(logEntry));
  }

  return {
    info: (msg, meta) => formatLog('info', msg, meta),
    warn: (msg, meta) => formatLog('warn', msg, meta),
    error: (msg, meta) => formatLog('error', msg, meta),
    debug: (msg, meta) => formatLog('debug', msg, meta)
  };
}

// ============================================================================
// §I Dispatcher
// ============================================================================

function createDispatcher({ publisher, classifyError, logger, metrics, rateLimiter }) {
  return {
    async dispatch(event) {
      const start = Date.now();
      try {
        if (rateLimiter) {
          const allowed = await rateLimiter.acquireToken(event.aggregateType, 50, 1000);
          if (!allowed) {
            throw new TransientOutboxError('Rate limit exceeded for aggregate type');
          }
        }

        await publisher(event);
        metrics.increment('outbox.dispatch.success', { aggregateType: event.aggregateType });
        logger.info('Event dispatched successfully', { eventId: event.id, eventType: event.eventType });
        return { success: true };
      } catch (err) {
        const classification = classifyError(err);
        metrics.increment('outbox.dispatch.failure', { aggregateType: event.aggregateType, classification });
        logger.error('Event dispatch failed', { 
          eventId: event.id, 
          eventType: event.eventType, 
          error: err.message, 
          classification 
        });

        return {
          success: false,
          classification,
          error: err
        };
      }
    }
  };
}

// ============================================================================
// §J DLQ Replay Module
// ============================================================================

function createDlqReplayService({ repository, logger, metrics, clock }) {
  return {
    async getDlqSummary() {
      const events = await repository.getDlqEvents();
      return {
        totalCount: events.length,
        events: events.map(e => ({ id: e.id, aggregateType: e.aggregateType, eventType: e.eventType, retryCount: e.retryCount }))
      };
    },

    async replayEvent(id) {
      logger.info('Initiating safe DLQ replay for event', { eventId: id });
      const replayed = await repository.replayDlqEvent(id, OutboxEventStatus.PENDING);
      metrics.increment('outbox.dlq.replay', { aggregateType: replayed.aggregateType });
      logger.info('Event successfully replayed from DLQ to PENDING', { eventId: id });
      return replayed;
    },

    async replayBatch(ids = []) {
      const results = { succeeded: [], failed: [] };
      for (const id of ids) {
        try {
          await this.replayEvent(id);
          results.succeeded.push(id);
        } catch (err) {
          logger.error('Failed to replay DLQ event in batch', { eventId: id, error: err.message });
          results.failed.push({ id, error: err.message });
        }
      }
      return results;
    }
  };
}

// ============================================================================
// §K Worker Loop / Orchestrator
// ============================================================================

/**
 * Top-level factory for the Outbox Retry Worker Service.
 * 
 * @param {Object} deps
 * @returns {Object} Worker service instance
 */
function createOutboxRetryWorkerService(deps) {
  validateConfig(deps);

  const clock = deps.clock || { now: () => new Date() };
  const idGenerator = deps.idGenerator || { generate: () => crypto.randomUUID() };
  const redactor = deps.redactor || createRedactor();
  const logger = deps.logger || createDefaultLogger({ redactor });
  const metrics = deps.metrics || noopMetrics;
  const cache = deps.cache || createInMemoryCache();
  const rateLimiter = deps.rateLimiter || createInMemoryRateLimiter({ cache });
  const repository = deps.repository || createInMemoryOutboxRepository({ clock, idGenerator });

  const publisher = deps.publisher;
  const classifyError = deps.classifyError;

  const dispatcher = createDispatcher({ publisher, classifyError, logger, metrics, rateLimiter });
  const dlqReplayService = createDlqReplayService({ repository, logger, metrics, clock });

  const workerId = deps.workerId || `worker-${crypto.randomBytes(4).toString('hex')}`;
  const pollIntervalMs = deps.pollIntervalMs || 1000;
  const batchSize = deps.batchSize || 10;
  const leaseDurationMs = deps.leaseDurationMs || 30000;

  let isRunning = false;
  let timer = null;

  async function processIteration() {
    if (!isRunning) return;

    try {
      const reclaimedCount = await repository.reclaimStaleLeases(leaseDurationMs);
      if (reclaimedCount > 0) {
        logger.warn('Reclaimed stale event leases', { count: reclaimedCount });
        metrics.gauge('outbox.leases.reclaimed', reclaimedCount);
      }

      const batch = await repository.claimBatch(workerId, batchSize, clock.now(), leaseDurationMs);
      if (batch.length === 0) return;

      logger.debug('Claimed event batch for processing', { workerId, count: batch.length });

      for (const event of batch) {
        if (!isRunning) break;

        const result = await dispatcher.dispatch(event);

        if (result.success) {
          await repository.markCompleted(event.id);
        } else {
          if (result.classification === 'transient' && event.retryCount < event.maxRetries) {
            const delay = exponentialBackoffWithJitter(event.retryCount, deps.backoffOptions);
            const nextAttemptAt = new Date(clock.now().getTime() + delay);
            await repository.markFailedAndScheduleRetry(event.id, workerId, nextAttemptAt, {
              message: result.error.message,
              code: result.error.code || 'TRANSIENT_ERROR'
            });
            logger.info('Scheduled event retry with backoff', { eventId: event.id, retryCount: event.retryCount + 1, delayMs: delay });
          } else {
            await repository.moveToDlq(event.id, {
              message: result.error.message,
              code: result.error.code || 'EXHAUSTED_OR_PERMANENT'
            });
            metrics.increment('outbox.dlq.entered', { aggregateType: event.aggregateType });
            logger.error('Event moved to Dead Letter Queue (DLQ)', { eventId: event.id, retryCount: event.retryCount });
          }
        }
      }
    } catch (err) {
      logger.error('Error in outbox worker iteration', { error: err.message });
    }
  }

  function start() {
    if (isRunning) return;
    isRunning = true;
    logger.info('Starting Outbox Retry Worker Service', { workerId, pollIntervalMs });

    const loop = async () => {
      if (!isRunning) return;
      await processIteration();
      if (isRunning) {
        timer = setTimeout(loop, pollIntervalMs);
      }
    };
    loop();
  }

  function stop() {
    if (!isRunning) return;
    isRunning = false;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    logger.info('Stopped Outbox Retry Worker Service', { workerId });
  }

  return {
    start,
    stop,
    isRunning: () => isRunning,
    publish: (eventData) => repository.saveEventWithinTransaction(eventData),
    dlq: dlqReplayService,
    repository,
    workerId
  };
}

// ============================================================================
// §L Module Exports
// ============================================================================

module.exports = {
  createOutboxRetryWorkerService,
  createInMemoryOutboxRepository,
  createInMemoryRateLimiter,
  createDefaultLogger,
  createRedactor,
  exponentialBackoffWithJitter,
  OutboxErrors
};
