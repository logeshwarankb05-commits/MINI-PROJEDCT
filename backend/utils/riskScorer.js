// backend/utils/riskScorer.js
// Aggregates all check results into a single risk score (0–100)

const config = require("../../config/config");

/**
 * Calculates a weighted risk score from all check results.
 *
 * Weights (total = 100):
 *   - Google Safe Browsing : 25
 *   - VirusTotal           : 25
 *   - SSL Certificate      : 20
 *   - HTTPS Missing        : 10
 *   - Domain Age           : 10
 *   - Open Ports           : 5
 *   - Suspicious Keywords  : 5
 *
 * @param {object} results - The aggregated check results object
 * @returns {{ score: number, level: string, label: string, color: string }}
 */
function calculateRiskScore(results) {
  let score = 0;

  // ── Google Safe Browsing (25 pts) ──────────────────────────
  if (results.googleSafeBrowsing?.isThreat) {
    score += 25;
  }

  // ── VirusTotal (25 pts) ────────────────────────────────────
  if (results.virusTotal?.positives > 0) {
    const vtRatio =
      results.virusTotal.positives / (results.virusTotal.total || 1);
    score += Math.min(25, Math.round(vtRatio * 25));
  }

  // ── SSL Certificate (20 pts) ───────────────────────────────
  if (!results.ssl?.valid) {
    score += 20;
  } else if (results.ssl?.daysRemaining < 15) {
    score += 10; // Expiring very soon
  } else if (results.ssl?.daysRemaining < 30) {
    score += 5;  // Expiring soon
  }

  // ── HTTPS Missing (10 pts) ─────────────────────────────────
  if (!results.https?.isHttps) {
    score += 10;
  }

  // ── Domain Age (10 pts) ────────────────────────────────────
  if (results.domainAge?.isNew) {
    score += 10;
  } else if (results.domainAge?.error) {
    score += 5; // Can't verify = slight risk
  }

  // ── Open Ports (5 pts) ────────────────────────────────────
  const dangerousPorts = [21, 22, 23, 25, 3306, 5432, 9200];
  const openDangerous = (results.ports?.openPorts || []).filter((p) =>
    dangerousPorts.includes(p)
  );
  if (openDangerous.length > 0) {
    score += Math.min(5, openDangerous.length * 2);
  }

  // ── Suspicious Keywords (5 pts) ───────────────────────────
  if (results.keywords?.suspiciousFound?.length > 0) {
    score += Math.min(5, results.keywords.suspiciousFound.length * 2);
  }

  // Cap at 100
  score = Math.min(100, score);

  // Determine level
  const levels = config.riskLevels;
  let level, label, color;

  if (score <= levels.safe.max) {
    level = "safe";
    label = levels.safe.label;
    color = levels.safe.color;
  } else if (score <= levels.moderate.max) {
    level = "moderate";
    label = levels.moderate.label;
    color = levels.moderate.color;
  } else if (score <= levels.high.max) {
    level = "high";
    label = levels.high.label;
    color = levels.high.color;
  } else {
    level = "dangerous";
    label = levels.dangerous.label;
    color = levels.dangerous.color;
  }

  return { score, level, label, color };
}

module.exports = { calculateRiskScore };