const crypto = require('crypto');

function sanitizeString(input, fieldName, minLength = 1, maxLength = 4096) {
  if (typeof input !== 'string') {
    throw new Error(`Invalid type for ${fieldName}: expected string, got ${typeof input}`);
  }
  const trimmed = input.trim();
  if (trimmed.length < minLength || trimmed.length > maxLength) {
    throw new Error(`Invalid length for ${fieldName}: must be between ${minLength} and ${maxLength}`);
  }
  return trimmed;
}

function safeJSONParse(str) {
  try {
    const obj = JSON.parse(str);
    const forbidden = ['__proto__', 'constructor', 'prototype'];
    for (const key of forbidden) {
      if (Object.prototype.hasOwnProperty.call(obj, key)) delete obj[key];
    }
    return obj;
  } catch (e) {
    return null;
  }
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function base64UrlEncode(str) {
  return Buffer.from(str).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(str) {
  let output = str.replace(/-/g, '+').replace(/_/g, '/');
  while (output.length % 4 !== 0) output += '=';
  return Buffer.from(output, 'base64').toString('utf8');
}

function createSessionTokenService({ redisClient, logger, config = {} }) {
  if (!redisClient || !logger) throw new Error('Missing core dependencies');
  const jwtSecret = config.jwtSecret || process.env.JWT_SECRET;
  if (!jwtSecret) throw new Error('JWT secret missing');

  const accessTokenTtl = config.accessTokenTtlSeconds || 900;
  const refreshTokenTtl = config.refreshTokenTtlSeconds || 604800;
  const absoluteCeiling = config.absoluteSessionCeilingSeconds || 2592000;

  const luaRotateScript = `
    local tokenKey = KEYS[1]
    local familyKey = KEYS[2]
    local tombstoneKey = KEYS[3]
    local familyTokensSet = KEYS[4]
    
    local tokenData = redis.call('GET', tokenKey)
    if not tokenData then
      if redis.call('EXISTS', tombstoneKey) == 1 then return {err = 'REUSE'} end
      return {err = 'NOT_FOUND'}
    end
    
    redis.call('DEL', tokenKey)
    redis.call('SREM', familyTokensSet, tokenKey)
    return tokenData
  `;

  async function generateTokenPair(userId, roles, familyId = null, createdAt = null) {
    const cleanUserId = sanitizeString(String(userId), 'userId', 1, 256);
    const fId = familyId || crypto.randomUUID();
    const now = Math.floor(Date.now() / 1000);
    const sessionCreatedAt = createdAt || now;

    const payload = { sub: cleanUserId, roles, fam: fId, iat: now, exp: now + accessTokenTtl };
    const encoded = `${base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${base64UrlEncode(JSON.stringify(payload))}`;
    const sig = crypto.createHmac('sha256', jwtSecret).update(encoded).digest('base64url');
    
    const refreshToken = crypto.randomBytes(64).toString('hex');
    const refreshHash = crypto.createHash('sha256').update(refreshToken).digest('hex');
    const tokenKey = `sess:tok:${refreshHash}`;
    const familyTokensSet = `sess:family_tokens:${fId}`;
    
    const meta = JSON.stringify({ userId: cleanUserId, roles, familyId: fId, createdAt: sessionCreatedAt });
    
    await redisClient.set(tokenKey, meta, 'EX', refreshTokenTtl);
    await redisClient.sadd(familyTokensSet, tokenKey);
    await redisClient.set(`sess:fam:${fId}`, JSON.stringify({ userId: cleanUserId, roles, createdAt: sessionCreatedAt }), 'EX', absoluteCeiling);

    return { accessToken: `${encoded}.${sig}`, refreshToken, tokenFamilyId: fId };
  }

  async function rotateRefreshToken(rawRefreshToken) {
    const refreshHash = crypto.createHash('sha256').update(rawRefreshToken).digest('hex');
    const tokenKey = `sess:tok:${refreshHash}`;
    const familyTokensSet = `sess:family_tokens:placeholder`; 
    
    let result;
    try {
      result = await redisClient.eval(luaRotateScript, 4, tokenKey, 'sess:fam:dummy', `sess:tomb:${refreshHash}`, familyTokensSet);
    } catch (err) {
      throw new Error('Rotation failed');
    }

    if (result && typeof result === 'object' && result.err) throw new Error('Security Alert: ' + result.err);
    
    const meta = safeJSONParse(result);
    if (!meta || (Math.floor(Date.now() / 1000) - meta.createdAt > absoluteCeiling)) {
      if (meta) await revokeSession(meta.familyId);
      throw new Error('Session invalid');
    }

    await redisClient.set(`sess:tomb:${refreshHash}`, '1', 'EX', 86400);
    return generateTokenPair(meta.userId, meta.roles, meta.familyId, meta.createdAt);
  }

  async function revokeSession(familyId) {
    const fId = sanitizeString(String(familyId), 'familyId', 1, 128);
    const tokens = await redisClient.smembers(`sess:family_tokens:${fId}`);
    if (tokens.length > 0) await redisClient.del(...tokens);
    await redisClient.del(`sess:family_tokens:${fId}`, `sess:fam:${fId}`);
  }

  async function verifyAccessToken(rawToken) {
    const parts = rawToken.split('.');
    if (parts.length !== 3) throw new Error('Invalid JWT');
    const [h, p, s] = parts;
    const expected = crypto.createHmac('sha256', jwtSecret).update(`${h}.${p}`).digest('base64url');
    if (!safeEqual(s, expected)) throw new Error('Signature mismatch');
    
    const payload = safeJSONParse(base64UrlDecode(p));
    if (!payload || payload.exp < Math.floor(Date.now() / 1000)) throw new Error('Expired');
    
    const exists = await redisClient.exists(`sess:fam:${payload.fam}`);
    if (!exists) throw new Error('Revoked');
    return payload;
  }

  return { generateTokenPair, rotateRefreshToken, revokeSession, verifyAccessToken };
}

module.exports = { createSessionTokenService }