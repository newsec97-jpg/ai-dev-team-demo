"use strict";

const MAX_CODE_LENGTH = 20;
const PROMO_CODE_REGEX = /^[A-Z0-9_-]+$/;

/**
 * Enhanced Mock Data Access Layer
 */
const db = {
  getPromo: async (code) => {
    const promos = {
      "SAVE10": { active: true, discount: 10, multiUse: false, minPurchase: 50 },
      "WELCOME20": { active: true, discount: 20, multiUse: false, minPurchase: 0 }
    };
    return promos[code] || null;
  },

  /**
   * Atomic Claim Pattern
   * Returns a unique redemptionId on success to facilitate compensation/rollbacks.
   */
  atomicClaimPromo: async (userId, code, isMultiUse) => {
    if (isMultiUse) return { success: true, claimId: `multi-${Date.now()}` };
    
    // Simulate DB constraint: INSERT INTO redemptions ... ON CONFLICT DO NOTHING
    const claimId = `claim_${Math.random().toString(36).substr(2, 9)}`;
    const success = true; // Mocking successful atomic write
    
    return success ? { success: true, claimId } : { success: false };
  },

  /**
   * Multi-Vector Rate Limiting
   * Uses Promise.all to minimize latency when checking multiple vectors (User + IP).
   */
  isRateLimited: async (userId, ipAddress) => {
    const checks = [
      // Mocking Redis sliding window checks
      Promise.resolve(false), // User check
      Promise.resolve(false)  // IP check
    ];
    const results = await Promise.all(checks);
    return results.some(limited => limited === true);
  }
};

/**
 * Validates and optionally redeems a promo code.
 * 
 * @param {string} code - The promotional code.
 * @param {string} userId - Unique identifier for the customer.
 * @param {Object} context - Metadata: { cartTotal, ipAddress }.
 * @param {Object} options - { commit: boolean } - If true, permanently burns the code.
 * @returns {Promise<{valid: boolean, reason: string|null, discount: number, claimId: string|null}>}
 */
async function validateAndRedeemPromo(code, userId, context, options = { commit: false }) {
  const invalidResponse = (reason) => ({ 
    valid: false, 
    reason, 
    discount: 0, 
    claimId: null 
  });

  try {
    // 1. Input Sanitization & Basic Validation
    if (!code || typeof code !== 'string' || !userId || !context?.ipAddress) {
      return invalidResponse("INVALID_INPUT");
    }

    const sanitizedCode = code.trim().toUpperCase();

    if (sanitizedCode.length > MAX_CODE_LENGTH || !PROMO_CODE_REGEX.test(sanitizedCode)) {
      return invalidResponse("INVALID_FORMAT");
    }

    // 2. Multi-Vector Rate Limiting (Performance optimized with Promise.all)
    const limited = await db.isRateLimited(userId, context.ipAddress);
    if (limited) {
      return invalidResponse("RATE_LIMIT_EXCEEDED");
    }

    // 3. Retrieval
    const promo = await db.getPromo(sanitizedCode);
    if (!promo || !promo.active) {
      return invalidResponse("CODE_NOT_FOUND");
    }

    // 4. Contextual Validation (Hardened)
    const cartTotal = Number(context?.cartTotal);
    const minPurchase = Number(promo.minPurchase || 0);

    if (isNaN(cartTotal) || cartTotal < 0 || cartTotal < minPurchase) {
      return invalidResponse("MINIMUM_PURCHASE_NOT_MET");
    }

    // 5. Conditional Atomic Redemption (Prevents Code Burning)
    let claimId = null;
    if (options.commit) {
      const result = await db.atomicClaimPromo(userId, sanitizedCode, promo.multiUse);
      if (!result.success) {
        return invalidResponse("ALREADY_REDEEMED");
      }
      claimId = result.claimId;
    }

    return {
      valid: true,
      reason: null,
      discount: promo.discount,
      claimId // Returned for compensation logic if checkout fails later
    };

  } catch (error) {
    // Non-PII Logging: Log internal trace but hide details from client
    console.error(`[DiscountService] Operation failed. Type: ${error.name}`); 
    return invalidResponse("INTERNAL_SERVICE_ERROR");
  }
}

module.exports = {
  validateAndRedeemPromo
};
