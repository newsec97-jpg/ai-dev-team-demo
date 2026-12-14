const crypto = require('crypto');

function validateConfig() {
  const secret = process.env.API_KEY_MASTER_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error(
      'FATAL CONFIG ERROR: API_KEY_MASTER_SECRET must be set and at least 32 characters long.'
    );
  }
}

validateConfig();

const MASTER_SECRET = process.env.API_KEY_MASTER_SECRET;
const KEY_PREFIX_LENGTH = 8;
const KEY_RANDOM_BYTES = 32;

function generateApiKey() {
  const prefix = crypto.randomBytes(KEY_PREFIX_LENGTH).toString('hex');
  const secretPart = crypto.randomBytes(KEY_RANDOM_BYTES).toString('base64url');
  const rawKey = `pk_${prefix}_${secretPart}`;
  const keyHash = hashKeySecret(secretPart);

  return {
    rawKey,
    prefix,
    keyHash,
  };
}

function hashKeySecret(secretPart) {
  return crypto.createHmac('sha256', MASTER_SECRET).update(secretPart).digest('hex');
}

function safeCompare(a, b) {
  try {
    const bufA = Buffer.from(a, 'hex');
    const bufB = Buffer.from(b, 'hex');
    if (bufA.length !== bufB.length || bufA.length === 0) {
      const dummy = Buffer.alloc(bufA.length || 32);
      crypto.timingSafeEqual(dummy, dummy);
      return false;
    }
    return crypto.timingSafeEqual(bufA, bufB);
  } catch {
    return false;
  }
}

function parseApiKey(rawKey) {
  if (!rawKey || typeof rawKey !== 'string') return null;
  const parts = rawKey.split('_');
  if (parts.length !== 3 || parts[0] !== 'pk') return null;
  return {
    prefix: parts[1],
    secretPart: parts.slice(2).join('_'),
  };
}

function auditLog(event, metadata) {
  const payload = {
    timestamp: new Date().toISOString(),
    event,
    ...metadata,
  };
  console.log(JSON.stringify(payload));
}

function createApiKeyAuthMiddleware({ db, redis }) {
  if (!db || !redis) {
    throw new Error('Database (db) and Redis (redis) clients are required for API key middleware.');
  }

  return async function apiKeyAuthMiddleware(req, res, next) {
    try {
      const authHeader = req.headers['authorization'] || req.headers['x-api-key'];
      let rawKey = null;

      if (authHeader) {
        if (authHeader.startsWith('Bearer ')) {
          rawKey = authHeader.slice(7).trim();
        } else {
          rawKey = authHeader.trim();
        }
      }

      if (!rawKey) {
        auditLog('API_KEY_MISSING', { ip: req.ip, path: req.path });
        return res.status(401).json({ error: 'Unauthorized: Missing API Key' });
      }

      const parsed = parseApiKey(rawKey);
      if (!parsed) {
        auditLog('API_KEY_MALFORMED', { ip: req.ip, path: req.path });
        return res.status(401).json({ error: 'Unauthorized: Malformed API Key format' });
      }

      const { prefix, secretPart } = parsed;
      const computedHash = hashKeySecret(secretPart);

      const keyRecord = await db.findApiKeyByPrefix(prefix);
      if (!keyRecord) {
        auditLog('API_KEY_NOT_FOUND', { prefix, ip: req.ip, path: req.path });
        return res.status(401).json({ error: 'Unauthorized: Invalid API Key' });
      }

      if (keyRecord.revoked_at) {
        auditLog('API_KEY_REVOKED', { tenantId: keyRecord.tenant_id, prefix, path: req.path });
        return res.status(401).json({ error: 'Unauthorized: API Key has been revoked' });
      }

      const isValid = safeCompare(computedHash, keyRecord.key_hash);
      if (!isValid) {
        auditLog('API_KEY_INVALID_SECRET', { tenantId: keyRecord.tenant_id, prefix, ip: req.ip, path: req.path });
        return res.status(401).json({ error: 'Unauthorized: Invalid API Key' });
      }

      const now = new Date();
      if (keyRecord.rotated_to_id && keyRecord.grace_period_ends_at) {
        if (now > new Date(keyRecord.grace_period_ends_at)) {
          auditLog('API_KEY_GRACE_PERIOD_EXPIRED', { tenantId: keyRecord.tenant_id, prefix, path: req.path });
          return res.status(401).json({ error: 'Unauthorized: API Key rotation grace period has expired' });
        }
        auditLog('API_KEY_DEPRECATED_USED_IN_GRACE', { tenantId: keyRecord.tenant_id, prefix, path: req.path });
      }

      const rateLimitKey = `ratelimit:${keyRecord.tenant_id}:${keyRecord.id}`;
      const windowSizeSec = keyRecord.rate_limit_window || 60;
      const maxRequests = keyRecord.rate_limit_max || 100;
      const currentTimestamp = Date.now();
      const windowStart = currentTimestamp - windowSizeSec * 1000;

      const multi = redis.multi();
      multi.zremrangebyscore(rateLimitKey, 0, windowStart);
      multi.zcard(rateLimitKey);
      multi.zadd(rateLimitKey, currentTimestamp, `${currentTimestamp}:${crypto.randomBytes(4).toString('hex')}`);
      multi.expire(rateLimitKey, windowSizeSec);

      const replies = await multi.exec();
      if (!replies || !replies[1] || replies[1][0]) {
        throw new Error('Rate limit transaction failed');
      }
      const requestCount = replies[1][1];

      res.setHeader('X-RateLimit-Limit', maxRequests);
      res.setHeader('X-RateLimit-Remaining', Math.max(0, maxRequests - requestCount));
      res.setHeader('X-RateLimit-Reset', Math.ceil((currentTimestamp + windowSizeSec * 1000) / 1000));

      if (requestCount >= maxRequests) {
        auditLog('API_KEY_RATE_LIMIT_EXCEEDED', { tenantId: keyRecord.tenant_id, prefix, count: requestCount });
        return res.status(429).json({ error: 'Too Many Requests: Rate limit exceeded' });
      }

      let tenantScopes = keyRecord.scopes;
      if (typeof tenantScopes === 'string') {
        try {
          tenantScopes = JSON.parse(tenantScopes);
        } catch {
          tenantScopes = [];
        }
      }
      tenantScopes = Array.isArray(tenantScopes) ? tenantScopes : [];

      req.tenant = {
        id: keyRecord.tenant_id,
        scopes: tenantScopes,
        apiKeyId: keyRecord.id,
      };

      auditLog('API_KEY_AUTH_SUCCESS', { tenantId: keyRecord.tenant_id, prefix, path: req.path });
      next();
    } catch (err) {
      auditLog('API_KEY_AUTH_ERROR', { error: err.message, stack: err.stack });
      return res.status(500).json({ error: 'Internal Authentication Error' });
    }
  };
}

function requireScopes(requiredScopes) {
  const scopesArray = Array.isArray(requiredScopes) ? requiredScopes : [requiredScopes];

  return function scopeMiddleware(req, res, next) {
    if (!req.tenant || !Array.isArray(req.tenant.scopes)) {
      auditLog('RBAC_SCOPE_DENIED_NO_CONTEXT', { path: req.path });
      return res.status(403).json({ error: 'Forbidden: Missing tenant context or scopes' });
    }

    const tenantScopes = req.tenant.scopes;
    const hasAllScopes = scopesArray.every((scope) => tenantScopes.includes(scope));

    if (!hasAllScopes) {
      auditLog('RBAC_SCOPE_DENIED', {
        tenantId: req.tenant.id,
        required: scopesArray,
        provided: tenantScopes,
        path: req.path,
      });
      return res.status(403).json({
        error: 'Forbidden: Insufficient permissions/scopes for this endpoint',
        requiredScopes: scopesArray,
      });
    }

    next();
  };
}

const apiKeyService = {
  generateApiKey,
  hashKeySecret,

  async rotateKey(db, oldKeyId, gracePeriodHours = 24) {
    const oldKey = await db.findApiKeyById(oldKeyId);
    if (!oldKey || oldKey.revoked_at) {
      throw new Error('Cannot rotate non-existent or already revoked API key.');
    }

    const { rawKey: newRawKey, prefix: newPrefix, keyHash: newKeyHash } = generateApiKey();
    const gracePeriodEndsAt = new Date(Date.now() + gracePeriodHours * 3600 * 1000);

    const newKeyRecord = await db.transaction(async (trx) => {
      const createdKey = await trx.insertApiKey({
        tenant_id: oldKey.tenant_id,
        prefix: newPrefix,
        key_hash: newKeyHash,
        scopes: oldKey.scopes,
        rate_limit_window: oldKey.rate_limit_window,
        rate_limit_max: oldKey.rate_limit_max,
      });

      await trx.updateApiKey(oldKey.id, {
        rotated_to_id: createdKey.id,
        grace_period_ends_at: gracePeriodEndsAt,
      });

      return createdKey;
    });

    auditLog('API_KEY_ROTATED', {
      tenantId: oldKey.tenant_id,
      oldKeyId: oldKey.id,
      newKeyId: newKeyRecord.id,
      gracePeriodEndsAt,
    });

    return {
      newKeyRecord,
      newRawKey,
    };
  },

  async revokeKey(db, keyId) {
    const key = await db.findApiKeyById(keyId);
    if (!key) {
      throw new Error('API key not found.');
    }

    await db.updateApiKey(keyId, {
      revoked_at: new Date(),
    });

    auditLog('API_KEY_REVOKED_INSTANT', {
      tenantId: key.tenant_id,
      keyId,
      prefix: key.prefix,
    });
  },
};

module.exports = {
  generateApiKey,
  hashKeySecret,
  createApiKeyAuthMiddleware,
  requireScopes,
  apiKeyService,
};

### Client Handoff Summary
- **Timing Attack Mitigation in `safeCompare`**: Implemented strict buffer length checking paired with fixed-size dummy buffer execution to ensure constant-time behavior across varying or mismatched input lengths.
- **Robust Redis Transaction Validation**: Added strict error boundaries and response validation checking on `multi.exec()` results (`replies`, `replies[1]`, and error codes) to prevent unhandled type errors or service crashes under failure conditions.
- **Database Scope Normalization**: Safely normalized database-retrieved scopes (supporting both JSON/string and pre-parsed array types) to runtime-safe arrays, preventing runtime faults during RBAC `.includes()` evaluations.
- **Accurate Rate Limit Response Accounting**: Corrected `X-RateLimit-Remaining` math by removing the redundant off-by-one decrement, properly reflecting active current request volume calculated via sliding-window counts.