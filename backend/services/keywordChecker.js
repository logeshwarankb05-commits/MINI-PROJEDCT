// backend/services/keywordChecker.js
// Scans the URL string for suspicious keywords commonly associated with phishing/malware

// Categorized suspicious patterns
const SUSPICIOUS_PATTERNS = [
  // Phishing indicators
  { pattern: /login[-_.]?verify/i,    category: "phishing", severity: "high",   reason: "Login verification phishing pattern" },
  { pattern: /account[-_.]?suspend/i, category: "phishing", severity: "high",   reason: "Account suspension scare tactic" },
  { pattern: /verify[-_.]?account/i,  category: "phishing", severity: "high",   reason: "Account verification phishing" },
  { pattern: /confirm[-_.]?identity/i,category: "phishing", severity: "high",   reason: "Identity confirmation phishing" },
  { pattern: /secure[-_.]?update/i,   category: "phishing", severity: "medium", reason: "Fake security update" },
  { pattern: /bank[-_.]?alert/i,      category: "phishing", severity: "high",   reason: "Banking phishing pattern" },
  { pattern: /paypal[-_.]?login/i,    category: "phishing", severity: "critical","reason": "PayPal credential harvesting" },
  { pattern: /apple[-_.]?id/i,        category: "phishing", severity: "high",   reason: "Apple ID phishing pattern" },

  // Free / fake reward scams
  { pattern: /free[-_.]?gift/i,       category: "scam",     severity: "medium", reason: "Free gift scam pattern" },
  { pattern: /you[-_.]?won/i,         category: "scam",     severity: "medium", reason: "Lottery scam pattern" },
  { pattern: /claim[-_.]?prize/i,     category: "scam",     severity: "high",   reason: "Prize claim scam" },
  { pattern: /limited[-_.]?offer/i,   category: "scam",     severity: "low",    reason: "Urgency manipulation tactic" },

  // Malware / exploit indicators
  { pattern: /\.exe$/i,               category: "malware",  severity: "critical","reason": "Executable file in URL" },
  { pattern: /\.bat$/i,               category: "malware",  severity: "critical","reason": "Batch script in URL" },
  { pattern: /\.vbs$/i,               category: "malware",  severity: "critical","reason": "VBScript file in URL" },
  { pattern: /download[-_.]?malware/i,category: "malware",  severity: "critical","reason": "Explicit malware keyword" },
  { pattern: /exploit/i,              category: "malware",  severity: "high",   reason: "Exploit keyword in URL" },

  // Obfuscation / suspicious structure
  { pattern: /@/,                     category: "obfuscation", severity: "high", reason: "@ symbol used to obfuscate real domain" },
  { pattern: /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/, category: "obfuscation", severity: "high", reason: "IP address used instead of domain name" },
  { pattern: /xn--/i,                 category: "obfuscation", severity: "medium", reason: "Punycode domain (possible IDN homograph attack)" },
  { pattern: /-{3,}/,                 category: "obfuscation", severity: "low",    reason: "Excessive hyphens in domain" },

  // Credential harvesting
  { pattern: /passwd|password/i,      category: "credential", severity: "high",   reason: "Password-related URL parameter" },
  { pattern: /admin[-_.]?login/i,     category: "credential", severity: "medium", reason: "Admin login path exposed" },
  { pattern: /wp-admin/i,             category: "credential", severity: "low",    reason: "WordPress admin path exposed" },
];

/**
 * Scans a URL for suspicious keywords and patterns.
 *
 * @param {string} url - Full URL string to check
 * @returns {object}
 */
function checkKeywords(url) {
  try {
    const found = [];

    for (const item of SUSPICIOUS_PATTERNS) {
      if (item.pattern.test(url)) {
        found.push({
          match: url.match(item.pattern)?.[0] || "pattern match",
          category: item.category,
          severity: item.severity,
          reason: item.reason,
        });
      }
    }

    // Count by severity
    const critical = found.filter((f) => f.severity === "critical").length;
    const high     = found.filter((f) => f.severity === "high").length;
    const medium   = found.filter((f) => f.severity === "medium").length;
    const low      = found.filter((f) => f.severity === "low").length;

    const hasCritical = critical > 0;
    const hasHigh = high > 0;

    return {
      suspiciousFound: found,
      count: found.length,
      severityCounts: { critical, high, medium, low },
      hasCritical,
      hasHighSeverity: hasHigh,
      status: hasCritical ? "critical" : hasHigh ? "warning" : found.length > 0 ? "caution" : "ok",
      message:
        found.length === 0
          ? "No suspicious keywords detected in URL"
          : `${found.length} suspicious pattern(s) found in URL`,
    };
  } catch (err) {
    return {
      suspiciousFound: [],
      count: 0,
      error: err.message,
      status: "error",
      message: "Keyword check failed",
    };
  }
}

module.exports = { checkKeywords };