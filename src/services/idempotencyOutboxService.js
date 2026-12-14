const crypto = require('crypto')

const IDEMPOTENCY_KEY_REGEX = /^[a-zA-Z0-9\-_]{1,255}$/
const DEFAULT_PiiMaskFields = ['password', 'token', 'credit_card', 'cvv', 'ssn', 'authorization', 'secret']

function sanitizePayload(input, maskFields = DEFAULT_PiiMaskFields) {
  if (input === null || typeof input !== 'object') {
    return input
  }

  if (Array.isArray(input)) {
    return input.map(item => sanitizePayload(item, maskFields))
  }

  const sanitized = {}
  for (const [key, value] of Object.entries(input)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue
    }

    const isMatched = maskFields.some(pattern => new RegExp(pattern, 'i').test(key))
    if (isMatched) {
      sanitized[key] = '[REDACTED]'
    } else {
      sanitized[key] = sanitizePayload(value, maskFields)
    }
  }

  return sanitized
}

function sortObjectKeys(input) {
  if (input === null || typeof input !== 'object') {
    return input
  }

  if (Array.isArray(input)) {
    return input.map(sortObjectKeys)
  }

  const sorted = {}
  const keys = Object.keys(input).sort()
  for (const key of keys) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue
    }
    sorted[key] = sortObjectKeys(input[key])
  }
  return sorted
}

function computePayloadHash(body, maskFields) {
  const sanitized = sanitizePayload(body, maskFields)
  const sorted = sortObjectKeys(sanitized)
  const jsonString = JSON.stringify(sorted || {})
  return crypto.createHash('sha256').update(jsonString).digest('hex')
}

function createInMemoryStorageAdapter() {
  const records = new Map()
  const outbox = []
  let lockQueue = Promise.resolve()

  async function withMutex(fn) {
    let release
    const nextLock = new Promise((resolve) => {
      release = resolve
    })
    const prevLock = lockQueue
    lockQueue = nextLock
    await prevLock
    try {
      return await fn()
    } finally {
      release()
    }
  }

  return {
    async transaction(fn) {
      return await withMutex(async () => {
        const client = { id: crypto.randomUUID() }
        return await fn(client)
      })
    },
    async acquireLock(keyHash) {
      return records.get(keyHash) || null
    },
    async getExecution(keyHash) {
      return records.get(keyHash) || null
    },
    async saveExecution(record) {
      records.set(record.keyHash, JSON.parse(JSON.stringify(record)))
    },
    async enqueueOutbox(event) {
      outbox.push({
        id: event.id || crypto.randomUUID(),
        status: 'PENDING',
        payload: JSON.parse(JSON.stringify(event.payload)),
        createdAt: new Date().toISOString(),
        attempts: 0
      })
    },
    async claimOutboxBatch(batchSize) {
      return await withMutex(async () => {
        const batch = []
        for (const item of outbox) {
          if (item.status === 'PENDING') {
            item.status = 'PROCESSING'
            batch.push(JSON.parse(JSON.stringify(item)))
            if (batch.length >= batchSize) break
          }
        }
        return batch
      })
    },
    async markOutboxProcessed(eventIds, status) {
      return await withMutex(async () => {
        for (const item of outbox) {
          if (eventIds.includes(item.id)) {
            item.status = status
          }
        }
      })
    }
  }
}

function createInMemoryCacheAdapter() {
  const store = new Map()
  return {
    async setnx(key, val, ttlSeconds) {
      if (store.has(key)) return false
      store.set(key, val)
      if (ttlSeconds) {
        setTimeout(() => store.delete(key), ttlSeconds * 1000).unref()
      }
      return true
    },
    async get(key) {
      return store.get(key) || null
    },
    async del(key) {
      store.delete(key)
    }
  }
}

function createDefaultLogger() {
  return {
    info: (meta, msg) => console.log(JSON.stringify({ level: 'INFO', timestamp: new Date().toISOString(), msg, ...meta })),
    warn: (meta, msg) => console.warn(JSON.stringify({ level: 'WARN', timestamp: new Date().toISOString(), msg, ...meta })),
    error: (meta, msg) => console.error(JSON.stringify({ level: 'ERROR', timestamp: new Date().toISOString(), msg, ...meta }))
  }
}

function createIdempotencyOutboxService(storage, cache, logger, options = {}) {
  const activeStorage = storage || createInMemoryStorageAdapter()
  const activeCache = cache || createInMemoryCacheAdapter()
  const activeLogger = logger || createDefaultLogger()
  
  const config = {
    ttlSeconds: options.ttlSeconds || 86400,
    maxRetries: options.maxRetries || 3,
    piiMaskFields: options.piiMaskFields || DEFAULT_PiiMaskFields
  }

  return {
    middleware: (businessLogicHandler) => async (req, res, next) => {
      const idempotencyKey = req.headers['idempotency-key']

      if (!idempotencyKey || typeof idempotencyKey !== 'string' || !IDEMPOTENCY_KEY_REGEX.test(idempotencyKey)) {
        activeLogger.warn({ key: idempotencyKey }, 'Malformed or missing idempotency header')
        if (res.headersSent) {
          return next(new Error('Malformed or missing idempotency header'))
        }
        return res.status(400).json({
          error: 'ERR_INVALID_IDEMPOTENCY_KEY',
          message: 'Idempotency-Key header is missing, malformed, or exceeds 255 characters.'
        })
      }

      let payloadHash
      try {
        payloadHash = computePayloadHash(req.body, config.piiMaskFields)
      } catch (err) {
        activeLogger.error({ errMessage: err.message }, 'Failed to compute request payload hash')
        if (res.headersSent) {
          return next(err)
        }
        return res.status(400).json({
          error: 'ERR_INVALID_PAYLOAD',
          message: 'Request payload could not be parsed or normalized.'
        })
      }

      const cacheKey = `idempotency:${idempotencyKey}`

      try {
        const cachedState = await activeCache.get(cacheKey)
        if (cachedState) {
          const parsed = JSON.parse(cachedState)
          if (parsed.status === 'COMPLETED') {
            if (res.headersSent) return next()
            return res.status(parsed.statusCode).set(parsed.headers || {}).json(parsed.body)
          }
          if (parsed.status === 'PROCESSING' || parsed.status === 'PENDING') {
            if (res.headersSent) return next()
            return res.status(425).json({
              error: 'ERR_CONCURRENT_EXECUTION',
              message: 'Request with this idempotency key is currently being processed.'
            })
          }
        }
      } catch (cacheErr) {
        activeLogger.warn({ errMessage: cacheErr.message }, 'Cache lookup failed, proceeding to database layer')
      }

      try {
        const result = await activeStorage.transaction(async (client) => {
          const existing = await activeStorage.getExecution(idempotencyKey, client)

          if (existing) {
            if (existing.payloadHash !== payloadHash) {
              const err = new Error('Payload mismatch for existing idempotency key')
              err.code = 'ERR_PAYLOAD_MISMATCH'
              throw err
            }

            if (existing.status === 'COMPLETED') {
              return { action: 'RETURN_CACHED', record: existing }
            }

            if (existing.status === 'PROCESSING' || existing.status === 'PENDING') {
              return { action: 'CONFLICT', record: existing }
            }

            if (existing.status === 'FAILED') {
              if (existing.attempts >= config.maxRetries) {
                const err = new Error('Max retries exceeded for idempotency key')
                err.code = 'ERR_MAX_RETRIES_EXCEEDED'
                throw err
              }
            }
          }

          const record = {
            keyHash: idempotencyKey,
            payloadHash,
            status: 'PROCESSING',
            attempts: existing ? existing.attempts : 0,
            responseStatusCode: null,
            responseHeaders: null,
            responseBody: null,
            createdAt: existing ? existing.createdAt : new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }

          await activeStorage.saveExecution(record, client)
          return { action: 'EXECUTE', record }
        })

        if (result.action === 'RETURN_CACHED') {
          if (res.headersSent) return next()
          return res.status(result.record.responseStatusCode).set(result.record.responseHeaders || {}).json(result.record.responseBody)
        }

        if (result.action === 'CONFLICT') {
          if (res.headersSent) return next()
          return res.status(425).json({
            error: 'ERR_CONCURRENT_EXECUTION',
            message: 'Concurrent request execution detected.'
          })
        }

        let capturedStatus = 200
        let capturedHeaders = {}
        let capturedBody = null

        const originalJson = res.json.bind(res)
        const originalSend = res.send.bind(res)
        const originalStatus = res.status.bind(res)
        const originalSetHeader = res.setHeader.bind(res)

        res.status = function (code) {
          capturedStatus = code
          return originalStatus(code)
        }

        res.setHeader = function (name, value) {
          if (name) {
            capturedHeaders[name.toLowerCase()] = value
          }
          return originalSetHeader(name, value)
        }

        res.json = function (body) {
          capturedBody = body
          return originalJson(body)
        }

        res.send = function (body) {
          try {
            capturedBody = typeof body === 'string' ? JSON.parse(body) : body
          } catch {
            capturedBody = { raw: body }
          }
          return originalSend(body)
        }

        try {
          await businessLogicHandler(req, res, next)

          if (res.headersSent) {
            return
          }

          const finalAttempts = result.record.attempts + 1

          await activeStorage.transaction(async (client) => {
            const completedRecord = {
              keyHash: idempotencyKey,
              payloadHash,
              status: 'COMPLETED',
              attempts: finalAttempts,
              responseStatusCode: capturedStatus,
              responseHeaders: capturedHeaders,
              responseBody: capturedBody,
              createdAt: result.record.createdAt,
              updatedAt: new Date().toISOString()
            }
            await activeStorage.saveExecution(completedRecord, client)
            await activeStorage.enqueueOutbox({
              id: crypto.randomUUID(),
              payload: {
                idempotencyKey,
                action: 'TRANSACTION_SUCCESS',
                responseBody: capturedBody,
                timestamp: new Date().toISOString()
              }
            }, client)
          })

          await activeCache.setnx(cacheKey, JSON.stringify({
            status: 'COMPLETED',
            statusCode: capturedStatus,
            headers: capturedHeaders,
            body: capturedBody
          }), config.ttlSeconds).catch((err) => {
            activeLogger.warn({ errMessage: err.message }, 'Failed to update idempotency cache')
          })

        } catch (bizErr) {
          const finalAttempts = result.record.attempts + 1
          const terminal = finalAttempts >= config.maxRetries

          await activeStorage.transaction(async (client) => {
            const failedRecord = {
              keyHash: idempotencyKey,
              payloadHash,
              status: terminal ? 'FAILED_TERMINAL' : 'FAILED',
              attempts: finalAttempts,
              responseStatusCode: 500,
              responseHeaders: {},
              responseBody: { error: 'ERR_INTERNAL_SERVER_ERROR', message: 'An internal error occurred.' },
              createdAt: result.record.createdAt,
              updatedAt: new Date().toISOString()
            }
            await activeStorage.saveExecution(failedRecord, client)
          }).catch(txErr => {
            activeLogger.error({ errMessage: txErr.message }, 'Failed to persist failure state in transaction')
          })

          activeLogger.error({ errMessage: bizErr.message, key: idempotencyKey }, 'Business logic handler execution faulted')

          if (res.headersSent) {
            return next(bizErr)
          }

          return res.status(500).json({
            error: 'ERR_INTERNAL_SERVER_ERROR',
            message: 'An internal error occurred while processing the transaction.'
          })
        }

      } catch (err) {
        if (err.code === 'ERR_PAYLOAD_MISMATCH') {
          activeLogger.warn({ key: idempotencyKey }, 'Payload tampering detected for idempotency key')
          if (res.headersSent) return next(err)
          return res.status(422).json({
            error: 'ERR_PAYLOAD_MISMATCH',
            message: 'Idempotency key reused with a different request payload.'
          })
        }

        if (err.code === 'ERR_MAX_RETRIES_EXCEEDED') {
          activeLogger.warn({ key: idempotencyKey }, 'Max retries exceeded for idempotency key')
          if (res.headersSent) return next(err)
          return res.status(429).json({
            error: 'ERR_MAX_RETRIES_EXCEEDED',
            message: 'Maximum retry limit exceeded for this idempotency key.'
          })
        }

        activeLogger.error({ errMessage: err.message }, 'Database connection or transactional fault')
        if (res.headersSent) return next(err)
        return res.status(503).json({
          error: 'ERR_SERVICE_UNAVAILABLE',
          message: 'Service is temporarily unavailable or experiencing lock contention.'
        })
      }
    },

    async dispatchOutboxBatch(batchSize, publisherFn) {
      if (typeof publisherFn !== 'function') {
        throw new Error('publisherFn must be a valid asynchronous function')
      }

      const batch = await activeStorage.claimOutboxBatch(batchSize)
      if (!batch || batch.length === 0) {
        return 0
      }

      const successIds = []
      const failedIds = []

      for (const event of batch) {
        try {
          await publisherFn(event)
          successIds.push(event.id)
        } catch (pubErr) {
          activeLogger.error({ eventId: event.id, errMessage: pubErr.message }, 'Failed to publish outbox event')
          failedIds.push(event.id)
        }
      }

      if (successIds.length > 0) {
        await activeStorage.markOutboxProcessed(successIds, 'PUBLISHED')
      }
      if (failedIds.length > 0) {
        await activeStorage.markOutboxProcessed(failedIds, 'FAILED')
      }

      return successIds.length
    },

    async cleanupExpiredKeys() {
      activeLogger.info({}, 'Maintenance hook cleanupExpiredKeys invoked')
      return true
    }
  }
}

module.exports = {
  createIdempotencyOutboxService,
  sanitizePayload,
  sortObjectKeys,
  computePayloadHash,
  createInMemoryStorageAdapter,
  createInMemoryCacheAdapter,
  createDefaultLogger
}
```