const crypto = require('crypto');
const util = require('util');

/**
 * @fileoverview Production-grade, zero-dependency RBAC & JWT Authorization Guard
 * implemented strictly according to the Technical Architecture Blueprint.
 */

const ALLOWED_ALGS = Object.freeze(['HS256', 'RS256']);
const MAX_TOKEN_BYTES = 8192;
const DEFAULT_CLOCK_SKEW_SEC = 60;

const ERROR_CODES = Object.freeze({
  MISSING_HEADER: 'MISSING_HEADER',
  MALFORMED_HEADER: 'MALFORMED_HEADER',
  MALFORMED_TOKEN: 'MALFORMED_TOKEN',
  UNSUPPORTED_ALG: 'UNSUPPORTED_ALG',
  EXPIRED_TOKEN: 'EXPIRED_TOKEN',
  INVALID_SIGNATURE: 'INVALID_SIGNATURE',
  INVALID_CLAIMS: 'INVALID_CLAIMS',
  REVOKED_TOKEN: 'REVOKED_TOKEN',
  REVOCATION_TIMEOUT: 'REVOCATION_TIMEOUT',
  TENANT_MISMATCH: 'TENANT_MISMATCH',
  FORBIDDEN: 'FORBIDDEN',
  SERVICE_UNAVAILABLE: 'SERVICE_UNAVAILABLE',
  INTERNAL_ERROR: 'INTERNAL_ERROR'
});

const AUDIT_EVENTS = Object.freeze({
  AUTH_SUCCESS: 'AUTH_SUCCESS',
  AUTH_FAILURE: 'AUTH_FAILURE',
  REVOKED_CHECK_FAILED: 'REVOKED_CHECK_FAILED',
  TENANT_MISMATCH: 'TENANT_MISMATCH',
  PERMISSION_DENIED: 'PERMISSION_DENIED',
  ROLE_DENIED: 'ROLE_DENIED'
});

/**
 * Basic JSON Web Signature (JWS) Base64URL decoder & HMAC/RSA validator without external dependencies.
 * Implemented natively using Node.js crypto module.
 */
function base64UrlDecode(str) {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4) {
    base64 += '=';
  }
  return Buffer.from(base64, 'base64');
}

function base64UrlEncode(buffer) {
  return buffer
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function verifyHmacSha256(signingInput, signatureBuf, secret) {
  const hmac = crypto.createHmac('sha256', secret);
  hmac.update(signingInput);
  const computed = hmac.digest();
  if (computed.length !== signatureBuf.length) return false;
  return crypto.timingSafeEqual(computed, signatureBuf);
}

function verifyRsaSha256(signingInput, signatureBuf, publicKey) {
  try {
    const verify = crypto.createVerify('SHA256');
    verify.update(signingInput);
    verify.end();
    return verify.verify(publicKey, signatureBuf);
  } catch (err) {
    return false;
  }
}

/**
 * Validates and normalizes configuration object. Throws on error (fail-closed startup).
 */
function validateConfig(config) {
  if (!config || typeof config !== 'object') {
    throw new Error('Config must be a non-null object');
  }

  const jwt = config.jwt || {};
  const algorithms = jwt.algorithms || ['HS256', 'RS256'];
  if (!Array.isArray(algorithms) || algorithms.some(alg => !ALLOWED_ALGS.includes(alg))) {
    throw new Error(`Invalid algorithms configuration. Must be subset of ${ALLOWED_ALGS.join(', ')}`);
  }

  if (typeof jwt.keyResolver !== 'function') {
    throw new Error('jwt.keyResolver must be a function returning { key, keyType }');
  }

  const clockToleranceSec = typeof jwt.clockToleranceSec === 'number' 
    ? Math.max(0, Math.min(60, jwt.clockToleranceSec)) 
    : DEFAULT_CLOCK_SKEW_SEC;

  const maxTokenBytes = typeof jwt.maxTokenBytes === 'number' ? jwt.maxTokenBytes : MAX_TOKEN_BYTES;

  const tenant = config.tenant || {};
  const tenantClaimName = tenant.claimName || 'tenantId';
  const resourceTenantResolver = tenant.resourceTenantResolver || (async () => null);

  const revocation = config.revocation || {};
  const revocationStore = revocation.store || null;
  const revocationTimeoutMs = typeof revocation.timeoutMs === 'number' ? revocation.timeoutMs : 150;
  const revocationFailMode = revocation.failMode === 'open' ? 'open' : 'closed';
  const revocationCache = revocation.cache || { adapter: null, ttlMs: 0 };

  const audit = config.audit || {};
  const auditLogger = audit.logger || { emit: () => {} };
  const auditRedact = Object.assign({ tenantId: 'hash', sub: 'omit', email: 'omit' }, audit.redact || {});

  const permissions = config.permissions || {};
  const permissionsClaimName = permissions.claimName || 'permissions';
  const permissionsDefaultMode = permissions.defaultMode === 'ALL' ? 'ALL' : 'ANY';

  const roles = config.roles || {};
  const rolesClaimName = roles.claimName || 'roles';
  const rolesDefaultMode = roles.defaultMode === 'ALL' ? 'ALL' : 'ANY';

  const logger = config.logger || {
    debug: () => {},
    info: () => {},
    warn: () => {},
    error: () => {}
  };

  const defaultErrResp = {
    unauthorized: { status: 401, body: { error: 'Unauthorized' } },
    forbidden: { status: 403, body: { error: 'Forbidden' } },
    serviceUnavailable: { status: 503, body: { error: 'Service Unavailable' } }
  };

  const errorResponses = {
    unauthorized: config.errorResponses?.unauthorized || defaultErrResp.unauthorized,
    forbidden: config.errorResponses?.forbidden || defaultErrResp.forbidden,
    serviceUnavailable: config.errorResponses?.serviceUnavailable || defaultErrResp.serviceUnavailable
  };

  return {
    jwt: {
      algorithms,
      clockToleranceSec,
      keyResolver: jwt.keyResolver,
      maxTokenBytes
    },
    tenant: {
      claimName: tenantClaimName,
      resourceTenantResolver
    },
    revocation: {
      store: revocationStore,
      timeoutMs: revocationTimeoutMs,
      failMode: revocationFailMode,
      cache: revocationCache
    },
    audit: {
      logger: auditLogger,
      redact: auditRedact
    },
    permissions: {
      claimName: permissionsClaimName,
      defaultMode: permissionsDefaultMode
    },
    roles: {
      claimName: rolesClaimName,
      defaultMode: rolesDefaultMode
    },
    logger,
    errorResponses
  };
}

function parseAuthorizationHeader(headerValue) {
  if (!headerValue || typeof headerValue !== 'string') return null;
  const parts = headerValue.trim().split(' ');
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') return null;
  return parts[1];
}

function structurallyValidateJwt(rawToken) {
  if (typeof rawToken !== 'string') {
    const err = new Error('Token must be a string');
    err.code = ERROR_CODES.MALFORMED_TOKEN;
    throw err;
  }
  if (Buffer.byteLength(rawToken, 'utf8') > MAX_TOKEN_BYTES) {
    const err = new Error('Token exceeds maximum size limit');
    err.code = ERROR_CODES.MALFORMED_TOKEN;
    throw err;
  }

  const segments = rawToken.split('.');
  if (segments.length !== 3) {
    const err = new Error('Invalid JWT structure: must have 3 segments');
    err.code = ERROR_CODES.MALFORMED_TOKEN;
    throw err;
  }

  const [headerB64, payloadB64, sigB64] = segments;
  if (!headerB64 || !payloadB64 || !sigB64) {
    const err = new Error('Invalid JWT structure: empty segment detected');
    err.code = ERROR_CODES.MALFORMED_TOKEN;
    throw err;
  }

  return { headerB64, payloadB64, sigB64, signingInput: `${headerB64}.${payloadB64}` };
}

function decodeHeaderUnsafe(headerB64) {
  try {
    const jsonStr = base64UrlDecode(headerB64).toString('utf8');
    const header = JSON.parse(jsonStr);
    if (!header || typeof header !== 'object') {
      throw new Error('Invalid header JSON payload');
    }
    return header;
  } catch (err) {
    const error = new Error('Failed to parse JWT header');
    error.code = ERROR_CODES.MALFORMED_HEADER;
    throw error;
  }
}

function validateClaimShape(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    const err = new Error('JWT payload must be a JSON object');
    err.code = ERROR_CODES.INVALID_CLAIMS;
    throw err;
  }
  return payload;
}

function timingSafeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  
  const maxLength = Math.max(bufA.length, bufB.length);
  const paddedA = Buffer.alloc(maxLength, 0);
  const paddedB = Buffer.alloc(maxLength, 0);
  
  bufA.copy(paddedA);
  bufB.copy(paddedB);
  
  const isEq = crypto.timingSafeEqual(paddedA, paddedB);
  return isEq && bufA.length === bufB.length;
}

function hashValue(val) {
  if (!val) return null;
  return crypto.createHash('sha256').update(String(val)).digest('hex');
}

function buildAuditPayload(eventType, ctx, config) {
  const meta = ctx.auditMeta || {};
  const redactConfig = config.audit.redact;

  const sanitizedMeta = {};
  for (const [k, v] of Object.entries(meta)) {
    if (k === 'tenantId') {
      sanitizedMeta[k] = redactConfig.tenantId === 'hash' ? hashValue(v) : v;
    } else if (k === 'sub') {
      if (redactConfig.sub === 'omit') {
        // omitted entirely
      } else if (redactConfig.sub === 'hash') {
        sanitizedMeta[k] = hashValue(v);
      } else {
        sanitizedMeta[k] = v;
      }
    } else if (k === 'email') {
      if (redactConfig.email === 'omit') {
        // omitted
      } else {
        sanitizedMeta[k] = v;
      }
    } else {
      sanitizedMeta[k] = v;
    }
  }

  return {
    event: eventType,
    timestamp: new Date().toISOString(),
    requestId: ctx.requestId || crypto.randomUUID(),
    meta: sanitizedMeta
  };
}

async function verifyJwt(rawToken, normalizedConfig) {
  const struct = structurallyValidateJwt(rawToken);
  const header = decodeHeaderUnsafe(struct.headerB64);

  const alg = header.alg;
  if (!alg || !normalizedConfig.jwt.algorithms.includes(alg)) {
    const err = new Error(`Unsupported or unallowed algorithm: ${alg}`);
    err.code = ERROR_CODES.UNSUPPORTED_ALG;
    throw err;
  }

  let resolvedKeyData;
  try {
    resolvedKeyData = await normalizedConfig.jwt.keyResolver(alg, header);
  } catch (err) {
    const error = new Error('Key resolver execution failed');
    error.code = ERROR_CODES.INTERNAL_ERROR;
    throw error;
  }

  if (!resolvedKeyData || !resolvedKeyData.key) {
    const err = new Error('Key resolver returned empty key structure');
    err.code = ERROR_CODES.UNAUTHORIZED;
    throw err;
  }

  const { key, keyType } = resolvedKeyData;
  
  if (alg === 'HS256' && keyType && keyType !== 'secret' && keyType !== 'hmac') {
    const err = new Error('Algorithm confusion prevention: HMAC algorithm requires symmetric secret');
    err.code = ERROR_CODES.INVALID_SIGNATURE;
    throw err;
  }
  if (alg === 'RS256' && keyType && keyType !== 'public' && keyType !== 'rsa') {
    const err = new Error('Algorithm confusion prevention: RS256 algorithm requires asymmetric public key');
    err.code = ERROR_CODES.INVALID_SIGNATURE;
    throw err;
  }

  const sigBuf = base64UrlDecode(struct.sigB64);
  let isValid = false;

  if (alg === 'HS256') {
    isValid = verifyHmacSha256(struct.signingInput, sigBuf, key);
  } else if (alg === 'RS256') {
    isValid = verifyRsaSha256(struct.signingInput, sigBuf, key);
  }

  if (!isValid) {
    const err = new Error('JWT signature verification failed');
    err.code = ERROR_CODES.INVALID_SIGNATURE;
    throw err;
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(struct.payloadB64).toString('utf8'));
  } catch (err) {
    const error = new Error('Failed to parse JWT payload JSON');
    error.code = ERROR_CODES.INVALID_CLAIMS;
    throw error;
  }

  validateClaimShape(payload);

  const nowSec = Math.floor(Date.now() / 1000);
  const tolerance = normalizedConfig.jwt.clockToleranceSec;

  if (typeof payload.exp === 'number') {
    if (nowSec >= payload.exp + tolerance) {
      const err = new Error('JWT has expired');
      err.code = ERROR_CODES.EXPIRED_TOKEN;
      throw err;
    }
  }

  if (typeof payload.nbf === 'number') {
    if (nowSec < payload.nbf - tolerance) {
      const err = new Error('JWT not active yet');
      err.code = ERROR_CODES.EXPIRED_TOKEN;
      throw err;
    }
  }

  const jti = payload.jti || null;
  return { claims: payload, jti, alg };
}

async function checkRevocation(jti, claims, normalizedConfig) {
  const store = normalizedConfig.revocation.store;
  if (!store || typeof store.isRevoked !== 'function') {
    return 'clear';
  }

  if (!jti) {
    return 'clear';
  }

  const cache = normalizedConfig.revocation.cache;
  const cacheAdapter = cache?.adapter;
  const cacheTtlMs = cache?.ttlMs || 0;
  const cacheKey = `revocation:${jti}`;

  if (cacheAdapter && typeof cacheAdapter.get === 'function') {
    try {
      const cachedVal = await Promise.resolve(cacheAdapter.get(cacheKey));
      if (cachedVal === true) return 'revoked';
      if (cachedVal === false) return 'clear';
    } catch (err) {
      // Cache failure should not block primary path
    }
  }

  const timeoutMs = normalizedConfig.revocation.timeoutMs;
  const signal = AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : null;

  try {
    const revocationPromise = Promise.resolve().then(() => store.isRevoked(jti, claims, { signal }));
    const timeoutPromise = new Promise((_, reject) => {
      setTimeout(() => reject(new Error('Revocation check timeout')), timeoutMs);
    });

    const isRevoked = await Promise.race([revocationPromise, timeoutPromise]);

    const result = isRevoked ? 'revoked' : 'clear';

    if (cacheAdapter && typeof cacheAdapter.set === 'function' && cacheTtlMs > 0) {
      try {
        await Promise.resolve(cacheAdapter.set(cacheKey, isRevoked, cacheTtlMs));
      } catch (err) {
        // Suppress cache write error
      }
    }

    return result;
  } catch (err) {
    const failMode = normalizedConfig.revocation.failMode;
    if (failMode === 'open') {
      return 'clear';
    }
    return 'fail-closed';
  }
}

async function resolveResourceTenant(req, normalizedConfig) {
  try {
    const resolver = normalizedConfig.tenant.resourceTenantResolver;
    if (typeof resolver !== 'function') return null;
    const tenantId = await resolver(req);
    return tenantId ? String(tenantId) : null;
  } catch (err) {
    return null;
  }
}

function matchTenant(tokenTenantId, resourceTenantId) {
  if (!tokenTenantId || !resourceTenantId) return false;
  return timingSafeStringEqual(String(tokenTenantId), String(resourceTenantId));
}

function evaluatePermissions(requiredList, userList, mode = 'ANY') {
  if (!requiredList || requiredList.length === 0) return true;
  if (!Array.isArray(userList)) userList = [];

  const userPermSet = new Set(userList.map(p => String(p)));

  if (mode === 'ALL') {
    return requiredList.every(reqPerm => userPermSet.has(String(reqPerm)));
  } else {
    return requiredList.some(reqPerm => userPermSet.has(String(reqPerm)));
  }
}

function evaluateRoles(requiredList, userRoles, mode = 'ANY') {
  if (!requiredList || requiredList.length === 0) return true;
  if (!Array.isArray(userRoles)) userRoles = [];

  const userRoleSet = new Set(userRoles.map(r => String(r)));

  if (mode === 'ALL') {
    return requiredList.every(reqRole => userRoleSet.has(String(reqRole)));
  } else {
    return requiredList.some(reqRole => userRoleSet.has(String(reqRole)));
  }
}

async function runAuthPipeline(requestContext, normalizedConfig) {
  const req = requestContext.req;
  const authHeader = req.headers?.authorization || req.headers?.Authorization;
  const rawToken = parseAuthorizationHeader(authHeader);

  if (!rawToken) {
    return { ok: false, errorCode: ERROR_CODES.MISSING_HEADER, httpStatus: normalizedConfig.errorResponses.unauthorized.status };
  }

  let verified;
  try {
    verified = await verifyJwt(rawToken, normalizedConfig);
  } catch (err) {
    const code = err.code || ERROR_CODES.INVALID_SIGNATURE;
    let status = normalizedConfig.errorResponses.unauthorized.status;
    if (code === ERROR_CODES.INTERNAL_ERROR) {
      status = normalizedConfig.errorResponses.serviceUnavailable.status;
    }
    return { ok: false, errorCode: code, httpStatus: status };
  }

  const { claims, jti, alg } = verified;

  const revocationStatus = await checkRevocation(jti, claims, normalizedConfig);
  if (revocationStatus === 'revoked') {
    return { ok: false, errorCode: ERROR_CODES.REVOKED_TOKEN, httpStatus: normalizedConfig.errorResponses.unauthorized.status };
  }
  if (revocationStatus === 'fail-closed') {
    return { ok: false, errorCode: ERROR_CODES.SERVICE_UNAVAILABLE, httpStatus: normalizedConfig.errorResponses.serviceUnavailable.status };
  }

  const tenantClaimKey = normalizedConfig.tenant.claimName;
  const tokenTenantId = claims[tenantClaimKey] || null;

  return {
    ok: true,
    auth: {
      claims,
      jti,
      alg,
      tenantId: tokenTenantId ? String(tokenTenantId) : null,
      rawToken
    }
  };
}

/**
 * Creates a fully configured, secure, zero-dependency RBAC Auth Guard instance.
 * @param {Object} config - Blueprint-compliant configuration object.
 * @returns {Object} GuardInstance containing middleware bindings and test hooks.
 */
function createRbacAuthGuard(config) {
  const normalizedConfig = validateConfig(config);

  const emitAudit = (eventName, ctx, metaOverride = {}) => {
    try {
      const mergedMeta = Object.assign({}, ctx.auditMeta || {}, metaOverride);
      ctx.auditMeta = mergedMeta;
      const payload = buildAuditPayload(eventName, ctx, normalizedConfig);
      normalizedConfig.audit.logger.emit(eventName, payload);
    } catch (err) {
      // Audit failure must never crash core logic
    }
  };

  const authenticate = async (req, res, next) => {
    const ctx = {
      req,
      requestId: req.headers?.['x-request-id'] || crypto.randomUUID(),
      auditMeta: {}
    };

    try {
      const result = await runAuthPipeline(ctx, normalizedConfig);

      if (!result.ok) {
        ctx.auditMeta.errorCode = result.errorCode;
        emitAudit(AUDIT_EVENTS.AUTH_FAILURE, ctx);

        const respBody = result.errorCode === ERROR_CODES.SERVICE_UNAVAILABLE
          ? normalizedConfig.errorResponses.serviceUnavailable.body
          : normalizedConfig.errorResponses.unauthorized.body;

        return res.status(result.httpStatus).json(respBody);
      }

      req.auth = result.auth;
      ctx.auditMeta.sub = result.auth.claims.sub;
      ctx.auditMeta.tenantId = result.auth.tenantId;

      emitAudit(AUDIT_EVENTS.AUTH_SUCCESS, ctx);
      return next();
    } catch (err) {
      normalizedConfig.logger.error('Unexpected pipeline crash', err);
      return res.status(normalizedConfig.errorResponses.serviceUnavailable.status).json(normalizedConfig.errorResponses.serviceUnavailable.body);
    }
  };

  const requirePermission = (permissionOrArray, opts = {}) => {
    const required = Array.isArray(permissionOrArray) ? permissionOrArray : [permissionOrArray];
    const mode = opts.mode || normalizedConfig.permissions.defaultMode;
    const claimKey = normalizedConfig.permissions.claimName;

    return async (req, res, next) => {
      try {
        if (!req.auth || !req.auth.claims) {
          return res.status(normalizedConfig.errorResponses.unauthorized.status).json(normalizedConfig.errorResponses.unauthorized.body);
        }

        const userPerms = req.auth.claims[claimKey] || [];
        const isAuthorized = evaluatePermissions(required, userPerms, mode);

        if (!isAuthorized) {
          const ctx = { req, auditMeta: { sub: req.auth.claims.sub, tenantId: req.auth.tenantId, requiredPermissions: required } };
          emitAudit(AUDIT_EVENTS.PERMISSION_DENIED, ctx);
          return res.status(normalizedConfig.errorResponses.forbidden.status).json(normalizedConfig.errorResponses.forbidden.body);
        }

        return next();
      } catch (err) {
        return res.status(normalizedConfig.errorResponses.forbidden.status).json(normalizedConfig.errorResponses.forbidden.body);
      }
    };
  };

  const requireRole = (roleOrArray, opts = {}) => {
    const required = Array.isArray(roleOrArray) ? roleOrArray : [roleOrArray];
    const mode = opts.mode || normalizedConfig.roles.defaultMode;
    const claimKey = normalizedConfig.roles.claimName;

    return async (req, res, next) => {
      try {
        if (!req.auth || !req.auth.claims) {
          return res.status(normalizedConfig.errorResponses.unauthorized.status).json(normalizedConfig.errorResponses.unauthorized.body);
        }

        const userRoles = req.auth.claims[claimKey] || [];
        const isAuthorized = evaluateRoles(required, userRoles, mode);

        if (!isAuthorized) {
          const ctx = { req, auditMeta: { sub: req.auth.claims.sub, tenantId: req.auth.tenantId, requiredRoles: required } };
          emitAudit(AUDIT_EVENTS.ROLE_DENIED, ctx);
          return res.status(normalizedConfig.errorResponses.forbidden.status).json(normalizedConfig.errorResponses.forbidden.body);
        }

        return next();
      } catch (err) {
        return res.status(normalizedConfig.errorResponses.forbidden.status).json(normalizedConfig.errorResponses.forbidden.body);
      }
    };
  };

  const requireTenantMatch = (resolverOverride) => {
    return async (req, res, next) => {
      try {
        if (!req.auth) {
          return res.status(normalizedConfig.errorResponses.unauthorized.status).json(normalizedConfig.errorResponses.unauthorized.body);
        }

        const tokenTenantId = req.auth.tenantId;
        const resourceTenantId = resolverOverride 
          ? await resolverOverride(req) 
          : await resolveResourceTenant(req, normalizedConfig);

        if (!tokenTenantId || !resourceTenantId || !matchTenant(tokenTenantId, resourceTenantId)) {
          const ctx = { req, auditMeta: { sub: req.auth.claims.sub, tokenTenantId, resourceTenantId } };
          emitAudit(AUDIT_EVENTS.TENANT_MISMATCH, ctx);
          return res.status(normalizedConfig.errorResponses.forbidden.status).json(normalizedConfig.errorResponses.forbidden.body);
        }

        return next();
      } catch (err) {
        return res.status(normalizedConfig.errorResponses.forbidden.status).json(normalizedConfig.errorResponses.forbidden.body);
      }
    };
  };

  const guardInstance = {
    authenticate,
    requirePermission,
    requireRole,
    requireTenantMatch
  };

  Object.defineProperty(guardInstance, '_internal', {
    value: {
      validateConfig,
      verifyJwt,
      checkRevocation,
      evaluatePermissions,
      evaluateRoles,
      matchTenant,
      parseAuthorizationHeader,
      structurallyValidateJwt
    },
    enumerable: false,
    writable: false,
    configurable: false
  });

  return guardInstance;
}

module.exports = { createRbacAuthGuard };