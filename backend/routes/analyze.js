// backend/routes/analyze.js
const express = require("express");
const router  = express.Router();

const { parseUrl }                = require("../utils/urlParser");
const { calculateRiskScore }      = require("../utils/riskScorer");
const { checkDomainExists }       = require("../services/domainExists");
const { checkSSL }                = require("../services/sslChecker");
const { scanPorts }               = require("../services/portScanner");
const { checkDomainAge }          = require("../services/domainAge");
const { checkKeywords }           = require("../services/keywordChecker");
const { checkGoogleSafeBrowsing } = require("../services/googleSafeBrowsing");
const { checkVirusTotal }         = require("../services/virusTotal");

router.post("/analyze", async (req, res) => {
  const { url: rawUrl } = req.body;

  // ── 1. Parse & validate URL format ──────────────────────────
  const parsed = parseUrl(rawUrl);
  if (!parsed.isValid) {
    return res.status(400).json({ success: false, error: parsed.error });
  }

  const { url, hostname, isHttps } = parsed;

  // ── 2. Check if domain actually exists (DNS lookup) ─────────
  const domainCheck = await checkDomainExists(hostname);
  if (!domainCheck.exists) {
    return res.status(400).json({
      success: false,
      error: `The domain "${hostname}" does not exist. Please enter a real, registered website URL.`,
    });
  }

  try {
    // ── 3. Run all checks in parallel ───────────────────────────
    const [
      sslResult,
      portResult,
      domainAgeResult,
      keywordResult,
      googleResult,
      vtResult,
    ] = await Promise.all([
      checkSSL(hostname),
      scanPorts(hostname),
      checkDomainAge(hostname),
      Promise.resolve(checkKeywords(url)),
      checkGoogleSafeBrowsing(url),
      checkVirusTotal(url),
    ]);

    // ── 4. HTTPS check ──────────────────────────────────────────
    const httpsResult = {
      isHttps,
      status:  isHttps ? "ok" : "warning",
      message: isHttps
        ? "URL uses HTTPS (encrypted connection)"
        : "URL uses HTTP — connection is NOT encrypted",
    };

    // ── 5. Aggregate results ────────────────────────────────────
    const checks = {
      ssl:                sslResult,
      ports:              portResult,
      domainAge:          domainAgeResult,
      keywords:           keywordResult,
      https:              httpsResult,
      googleSafeBrowsing: googleResult,
      virusTotal:         vtResult,
    };

    // ── 6. Calculate risk score ─────────────────────────────────
    const risk = calculateRiskScore(checks);

    return res.json({
      success: true,
      analyzedUrl: url,
      hostname,
      ipAddress: domainCheck.ipAddresses[0] || null,
      analyzedAt: new Date().toISOString(),
      risk,
      checks,
    });
  } catch (err) {
    console.error("[analyze] Unexpected error:", err);
    return res.status(500).json({
      success: false,
      error: "An internal error occurred during analysis. Please try again.",
    });
  }
});

module.exports = router;