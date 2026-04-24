// backend/services/sslChecker.js
// Checks the SSL/TLS certificate of a given hostname

const sslChecker = require("ssl-checker");

/**
 * Checks the SSL certificate for a hostname.
 *
 * @param {string} hostname - e.g. "google.com"
 * @returns {Promise<object>} SSL check result
 */
async function checkSSL(hostname) {
  try {
    const result = await sslChecker(hostname, {
      method: "GET",
      port: 443,
      rejectUnauthorized: false, // Still collect info even if invalid
    });

    const daysRemaining = result.daysRemaining ?? 0;
    const valid = result.valid === true;

    return {
      valid,
      host: hostname,
      validFrom: result.validFrom || null,
      validTo: result.validTo || null,
      daysRemaining,
      issuer: result.issuer || "Unknown",
      isExpired: daysRemaining <= 0,
      isExpiringSoon: daysRemaining > 0 && daysRemaining <= 30,
      status: valid ? "valid" : "invalid",
      message: valid
        ? daysRemaining <= 30
          ? `Certificate expiring in ${daysRemaining} day(s)`
          : `Certificate is valid (${daysRemaining} days remaining)`
        : "SSL certificate is invalid or missing",
    };
  } catch (err) {
    return {
      valid: false,
      host: hostname,
      error: err.message || "Could not retrieve SSL certificate",
      status: "error",
      message: "Failed to fetch SSL certificate — site may not support HTTPS",
    };
  }
}

module.exports = { checkSSL };