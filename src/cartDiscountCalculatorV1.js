"use strict";

const MAX_CODE_LENGTH = 20;
const PROMO_CODE_REGEX = /^[A-Z0-9_-]+$/;

/**
 * Enhanced Mock Data Access Layer
 * Implementation of atomic operations and multi-vector rate limiting.
 */
const db = {
  // Simulated promo store
  getPromo: async (code) => {
    const promos = {
      "SAVE10": { active: true, discount: 10, multiUse: false, minPurchase: 50 },
      "WELCOME20": { active: true, discount: 20, multiUse: false, minPurchase: 0 }
    };
    return promos[code] || null;
  },

  /**
   * Atomic Claim Pattern
   * Prevents TOCTOU race conditions by combining the check and the use in one operation.
   * In production, this uses 'UPDATE ... WHERE used = false' or Redis 'SETNX'.
   */
  atomicClaimPromo: async (userId, code, isMultiUse) => {
    if (isMultiUse) return true;
    
    // Simulate DB constraint: UNIQUE(userId, code)
    // This is the "Claim-and-Verify" pattern suggested in the audit.
    const alreadyClaimed = false; // Mocking check
    if (alreadyClaimed) return false;
    
    // Perform atomic insert/update here
    return true; 
  },

  /**
   * Multi-Vector Rate Limiting
   * Tracks attempts by User ID, IP Address, and Global Code Attempt frequency.
   */
  isRateLimited: async (userId, ipAddress) => {
    // In production, this queries a Redis sliding window bucket
    // e.g., RATELIMIT:USER:{id}, RATELIMIT:IP:{ip}
    return false;
  }
};

/**
 * Validates and atomically redeems a promo code with strict security controls.
 * 
 * @param {string} code - The promotional code.
 * @param {string} userId - Unique identifier for the customer.
 * @param {Object} context - Metadata including cartTotal, ipAddress, etc.
 * @returns {Promise<{valid: boolean, reason: string|null, discount: number}>}
 */
async function validateAndRedeemPromo(code, userId, context) {
  // Fail-closed default state
  const invalidResponse = (reason) => ({ valid: false, reason, discount: 0 });

  try {
    // 1. Input Sanitization & Basic Validation
    if (!code || typeof code !== 'string' || !userId || !context?.ipAddress) {
      return invalidResponse("INVALID_INPUT");
    }

    const sanitizedCode = code.trim().toUpperCase();

    if (sanitizedCode.length > MAX_CODE_LENGTH || !PROMO_CODE_REGEX.test(sanitizedCode)) {
      return invalidResponse("INVALID_FORMAT");
    }

    // 2. Multi-Vector Rate Limiting (User + IP)
    const limited = await db.isRateLimited(userId, context.ipAddress);
    if (limited) {
      return invalidResponse("RATE_LIMIT_EXCEEDED");
    }

    // 3. Retrieval from secure store
    const promo = await db.getPromo(sanitizedCode);
    if (!promo || !promo.active) {
      return invalidResponse("CODE_NOT_FOUND");
    }

    // 4. Contextual Validation (Hardened)
    // Ensures cartTotal is a valid non-negative number and meets minPurchase
    const cartTotal = Number(context?.cartTotal);
    const minPurchase = Number(promo.minPurchase || 0);

    if (
      context?.cartTotal === undefined || 
      context?.cartTotal === null || 
      isNaN(cartTotal) || 
      cartTotal < 0 || 
      cartTotal < minPurchase
    ) {
      return invalidResponse("MINIMUM_PURCHASE_NOT_MET");
    }

    // 5. Atomic Redemption (Prevents TOCTOU / Race Conditions)
    // We combine the check for "already used" and the "mark as used" into one step.
    const claimSuccessful = await db.atomicClaimPromo(userId, sanitizedCode, promo.multiUse);
    if (!claimSuccessful) {
      return invalidResponse("ALREADY_REDEEMED");
    }

    // Success condition
    return {
      valid: true,
      reason: null,
      discount: promo.discount
    };

  } catch (error) {
    // Strict fail-closed: sanitize logs, return generic failure
    console.error(`[DiscountServiceError] ${error.message}`);
    return invalidResponse("INTERNAL_SERVICE_ERROR");
  }
}

module.exports = {
  validateAndRedeemPromo
};