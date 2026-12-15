const crypto = require('crypto')

const UUID_V4_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const SENSITIVE_KEY_REGEX = /(password|token|secret|credit_card|pan|cvv|ssn|authorization)/i
const MAX_PAYLOAD_SIZE = 1024 * 1024

class ValidationError extends Error {
  constructor(message) {
    super(message)
    this.name = 'ValidationError'
    this.statusCode = 400
  }
}

class TamperingError extends Error {
  constructor(message) {
    super(message)
    this.name = 'TamperingError'
    this.statusCode = 409
  }
}

class ConflictError extends Error {
  constructor(message, statusCode = 409) {
    super(message)
    this.name = 'ConflictError'
    this.statusCode = statusCode
  }
}

class ServiceUnavailableError extends Error {
  constructor(message) {
    super(message)
    this.name = 'ServiceUnavailableError'
    this.statusCode = 503
  }
}

function sanitizePii(value, seen = new Set()) {
  if (value === null || typeof value !== 'object') {
    return value
  }

  if (value instanceof Error) {
    const errorProps = Object.getOwnPropertyNames(value).reduce((acc, key) => {
      acc[key] = value[key]
      return acc
    }, {})

    return {
      name: value.name,
      message: sanitizePii(value.message, seen),
      stack: value.stack,
      statusCode: value.statusCode,
      ...sanitizePii(errorProps, seen)
    }
  }

  if (seen.has(value)) {
    return '[Circular]'
  }
  seen.add(value)

  if (Array.isArray(value)) {
    return value.map(item => sanitizePii(item, seen))
  }

  const sanitized = {}
  for (const key of Object.keys(value)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue
    }

    if (SENSITIVE_KEY_REGEX.test(key)) {
      sanitized[key] = '[REDACTED]'
    } else {
      sanitized[key] = sanitizePii(value[key], seen)
    }
  }
  return sanitized
}

function computeHmac(payload, secret) {
  const buffer = Buffer.isBuffer(payload)
    ? payload
    : Buffer.from(typeof payload === 'string' ? payload : JSON.stringify(payload))
  return crypto.createHmac('sha256', secret).update(buffer).digest('hex')
}

function safeTimingCompare(storedHmac, computedHmac) {
  try {
    const bufA = Buffer.from(storedHmac, 'hex')
    const bufB = Buffer.from(computedHmac, 'hex')
    if (bufA.length !== bufB.length) {
      return false
    }
    return crypto.timingSafeEqual(bufA, bufB)
  } catch (err) {
    return false
  }
}

function getHeader(headers, name) {
  if (!headers || typeof headers !== 'object') {
    return undefined
  }
  const lowerName = name.toLowerCase()
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lowerName) {
      return headers[key]
    }
  }
  return undefined
}

function createIdempotencyOutboxService({ storageAdapter, cacheAdapter, brokerAdapter, logger, config = {} }) {
  const lockTtlMs = config.lockTtlMs || 30000
  const maxRetries = config.maxRetries || 5
  const baseBackoffMs = config.baseBackoffMs || 1000

  function getHmacSecret() {
    const secret = config.hmacSecret || process.env.IDEMPOTENCY_HMAC_SECRET
    if (!secret) {
      throw new Error('FATAL: IDEMPOTENCY_HMAC_SECRET environment variable or config option is required.')
    }
    return secret
  }

  async function executeWithIdempotency(reqContext, businessLogicFn) {
    const headers = reqContext.headers || {}
    const tenantId = reqContext.tenantId || getHeader(headers, 'x-tenant-id')
    if (!tenantId || typeof tenantId !== 'string') {
      throw new ValidationError('Missing or invalid tenant identifier in request context.')
    }

    const idempotencyKey = getHeader(headers, 'idempotency-key')
    if (!idempotencyKey || typeof idempotencyKey !== 'string' || !UUID_V4_REGEX.test(idempotencyKey)) {
      throw new ValidationError('Invalid or missing Idempotency-Key header. Must be a valid UUID v4.')
    }

    const rawBody = reqContext.rawBody !== undefined ? reqContext.rawBody : reqContext.body
    const bodyBuffer = Buffer.isBuffer(rawBody)
      ? rawBody
      : Buffer.from(typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody || {}))

    if (bodyBuffer.length > MAX_PAYLOAD_SIZE) {
      throw new ValidationError('Request payload exceeds maximum allowed size of 1MB.')
    }

    const secret = getHmacSecret()
    const requestHmac = computeHmac(bodyBuffer, secret)

    const scopedKey = `${tenantId}:${idempotencyKey}`
    const lockKey = `lock:idempotency:${scopedKey}`
    const cacheKey = `idempotency:response:${scopedKey}`

    let acquiredLock = false
    try {
      acquiredLock = await cacheAdapter.setNxPx(lockKey, 'PROCESSING', lockTtlMs)
    } catch (err) {
      logger.error({ err: sanitizePii(err), idempotencyKey, tenantId }, 'Cache adapter failure during lock acquisition')
      throw new ServiceUnavailableError('Service temporarily unavailable due to distributed cache failure.')
    }

    if (!acquiredLock) {
      try {
        const cachedRes = await cacheAdapter.get(cacheKey)
        if (cachedRes) {
          const parsed = JSON.parse(cachedRes)
          return {
            statusCode: parsed.statusCode,
            headers: parsed.headers,
            body: parsed.body,
            replayed: true
          }
        }
      } catch (cacheErr) {
        logger.warn({ err: sanitizePii(cacheErr), idempotencyKey, tenantId }, 'Failed to read cached idempotency response during lock collision')
      }
      throw new ConflictError('Concurrent request in flight for this Idempotency-Key.', 423)
    }

    let transactionContext
    try {
      transactionContext = await storageAdapter.beginTransaction()
    } catch (dbErr) {
      try {
        await cacheAdapter.del(lockKey)
      } catch (cleanupErr) {
        logger.warn({ err: sanitizePii(cleanupErr), idempotencyKey, tenantId }, 'Failed to clean up cache lock after DB transaction start failure')
      }
      logger.error({ err: sanitizePii(dbErr), idempotencyKey, tenantId }, 'Database transaction start failed')
      throw new ServiceUnavailableError('Service temporarily unavailable due to database failure.')
    }

    try {
      let existingRecord
      try {
        existingRecord = await storageAdapter.findIdempotencyRecord(transactionContext, tenantId, idempotencyKey)
      } catch (findErr) {
        throw new ServiceUnavailableError('Failed to verify idempotency record in database.')
      }

      if (existingRecord) {
        if (existingRecord.status === 'COMPLETED') {
          if (!safeTimingCompare(existingRecord.request_hmac, requestHmac)) {
            logger.warn({ idempotencyKey, tenantId }, 'Payload tampering detected for completed idempotency key')
            throw new TamperingError('Payload tampering detected. Request body does not match original execution.')
          }

          await storageAdapter.rollbackTransaction(transactionContext)
          try {
            await cacheAdapter.del(lockKey)
          } catch (cleanupErr) {
            logger.warn({ err: sanitizePii(cleanupErr), idempotencyKey, tenantId }, 'Failed to clean up cache lock after COMPLETED record match')
          }

          return {
            statusCode: existingRecord.response_status,
            headers: existingRecord.response_headers ? JSON.parse(existingRecord.response_headers) : {},
            body: existingRecord.response_body ? JSON.parse(existingRecord.response_body) : null,
            replayed: true
          }
        }

        if (existingRecord.status === 'PROCESSING') {
          await storageAdapter.rollbackTransaction(transactionContext)
          try {
            await cacheAdapter.del(lockKey)
          } catch (cleanupErr) {
            logger.warn({ err: sanitizePii(cleanupErr), idempotencyKey, tenantId }, 'Failed to clean up cache lock after PROCESSING record match')
          }
          throw new ConflictError('A request with this Idempotency-Key is currently processing.', 409)
        }
      }

      try {
        await storageAdapter.createIdempotencyRecord(transactionContext, {
          tenantId,
          idempotencyKey,
          requestHmac,
          status: 'PROCESSING'
        })
      } catch (insertErr) {
        await storageAdapter.rollbackTransaction(transactionContext)
        try {
          await cacheAdapter.del(lockKey)
        } catch (cleanupErr) {
          logger.warn({ err: sanitizePii(cleanupErr), idempotencyKey, tenantId }, 'Failed to clean up cache lock after insertion conflict')
        }
        throw new ConflictError('Concurrent execution conflict detected during insertion.', 409)
      }

      const businessResult = await businessLogicFn(transactionContext)
      const statusCode = businessResult.statusCode || 200
      const responseHeaders = businessResult.headers || { 'content-type': 'application/json' }
      const responseBody = businessResult.body !== undefined ? businessResult.body : businessResult

      await storageAdapter.updateIdempotencyRecord(transactionContext, {
        tenantId,
        idempotencyKey,
        status: 'COMPLETED',
        responseStatus: statusCode,
        responseHeaders: JSON.stringify(responseHeaders),
        responseBody: JSON.stringify(responseBody)
      })

      await storageAdapter.commitTransaction(transactionContext)

      try {
        await cacheAdapter.set(cacheKey, JSON.stringify({
          statusCode,
          headers: responseHeaders,
          body: responseBody
        }), 86400)
      } catch (cacheSetErr) {
        logger.warn({ err: sanitizePii(cacheSetErr), idempotencyKey, tenantId }, 'Failed to write completed response to distributed cache')
      }

      try {
        await cacheAdapter.del(lockKey)
      } catch (cleanupErr) {
        logger.warn({ err: sanitizePii(cleanupErr), idempotencyKey, tenantId }, 'Failed to clean up cache lock after successful execution')
      }

      return {
        statusCode,
        headers: responseHeaders,
        body: responseBody,
        replayed: false
      }
    } catch (bizErr) {
      try {
        await storageAdapter.rollbackTransaction(transactionContext)
      } catch (rbErr) {
        logger.error({ err: sanitizePii(rbErr), idempotencyKey, tenantId }, 'Failed to roll back database transaction')
      }

      try {
        await cacheAdapter.del(lockKey)
      } catch (cleanupErr) {
        logger.warn({ err: sanitizePii(cleanupErr), idempotencyKey, tenantId }, 'Failed to clean up cache lock in catch block')
      }

      if (
        bizErr instanceof ValidationError ||
        bizErr instanceof TamperingError ||
        bizErr instanceof ConflictError ||
        bizErr instanceof ServiceUnavailableError
      ) {
        throw bizErr
      }

      logger.error({ err: sanitizePii(bizErr), idempotencyKey, tenantId }, 'Business logic execution failed')
      throw bizErr
    }
  }

  async function dispatchOutboxBatch(batchSize = 50) {
    let events = []
    try {
      events = await storageAdapter.fetchUnprocessedOutboxEvents(batchSize)
    } catch (err) {
      logger.error({ err: sanitizePii(err) }, 'Failed to fetch unprocessed outbox events')
      return { processedCount: 0, failedCount: 0 }
    }

    let processedCount = 0
    let failedCount = 0

    for (const event of events) {
      try {
        await brokerAdapter.publish(event.topic || 'domain-events', {
          eventId: event.id,
          tenantId: event.tenant_id,
          eventType: event.event_type,
          payload: JSON.parse(event.payload),
          timestamp: event.created_at
        })

        await storageAdapter.markOutboxEventCompleted(event.id)
        processedCount++
      } catch (publishErr) {
        failedCount++
        const nextAttempts = (event.attempts || 0) + 1

        if (nextAttempts >= maxRetries) {
          logger.error(
            { eventId: event.id, eventType: event.event_type, attempts: nextAttempts, err: sanitizePii(publishErr) },
            'Outbox max retries exceeded. Moving event to DEAD_LETTER queue.'
          )
          try {
            await storageAdapter.markOutboxEventDeadLetter(event.id, publishErr.message)
          } catch (dlqErr) {
            logger.error({ eventId: event.id, err: sanitizePii(dlqErr) }, 'Failed to transition outbox event to DEAD_LETTER state')
          }
        } else {
          const backoffMs = baseBackoffMs * Math.pow(2, nextAttempts - 1) + Math.floor(Math.random() * 1000)
          logger.warn(
            { eventId: event.id, eventType: event.event_type, attempts: nextAttempts, backoffMs, err: sanitizePii(publishErr) },
            'Outbox dispatch failed. Scheduling retry.'
          )
          try {
            await storageAdapter.incrementOutboxRetry(event.id, nextAttempts, new Date(Date.now() + backoffMs))
          } catch (retryErr) {
            logger.error({ eventId: event.id, err: sanitizePii(retryErr) }, 'Failed to update outbox retry state')
          }
        }
      }
    }

    return { processedCount, failedCount }
  }

  return {
    executeWithIdempotency,
    dispatchOutboxBatch
  }
}

module.exports = {
  createIdempotencyOutboxService,
  ValidationError,
  TamperingError,
  ConflictError,
  ServiceUnavailableError,
  sanitizePii,
  computeHmac,
  safeTimingCompare,
  getHeader
}
