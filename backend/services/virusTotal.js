// backend/services/virusTotal.js
// Scans a URL using the VirusTotal API v3

const axios = require("axios");
const config = require("../../config/config");

/**
 * Submits a URL to VirusTotal for scanning and retrieves the analysis report.
 *
 * VirusTotal API v3 flow:
 *   1. POST /urls  → submit URL, get analysis ID
 *   2. GET  /analyses/{id} → poll for results
 *   3. If cached result exists, GET /urls/{base64(url)} directly
 *
 * @param {string} url - Full URL to scan
 * @returns {Promise<object>}
 */
async function checkVirusTotal(url) {
const apiKey = (config.apis.virusTotal.key || "").trim();

if (!apiKey || apiKey.length < 10) {
  return {
    checked: false,
    positives: 0,
    total: 0,
    status: "skipped",
    message: "VirusTotal API key not configured — check .env file",
  };
}





  const headers = {
    "x-apikey": apiKey,
    "Content-Type": "application/x-www-form-urlencoded",
  };

  try {
    // Step 1: Try to get cached result first using URL ID
    const urlId = Buffer.from(url).toString("base64").replace(/=+$/, "");

    let analysisData = null;

    try {
      const cachedRes = await axios.get(
        `${config.apis.virusTotal.endpoint}/${urlId}`,
        { headers: { "x-apikey": apiKey }, timeout: config.requestTimeout }
      );
      analysisData = cachedRes.data?.data?.attributes?.last_analysis_stats;
    } catch {
      // No cached result — submit for fresh scan
    }

    // Step 2: If no cached result, submit URL
    if (!analysisData) {
      const submitRes = await axios.post(
        config.apis.virusTotal.endpoint,
        `url=${encodeURIComponent(url)}`,
        { headers, timeout: config.requestTimeout }
      );

      const analysisId = submitRes.data?.data?.id;
      if (!analysisId) throw new Error("No analysis ID returned from VirusTotal");

      // Step 3: Poll for result (wait up to 15s)
      for (let i = 0; i < 3; i++) {
        await new Promise((r) => setTimeout(r, 5000));
        try {
          const pollRes = await axios.get(
            `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
            { headers: { "x-apikey": apiKey }, timeout: config.requestTimeout }
          );
          const status = pollRes.data?.data?.attributes?.status;
          if (status === "completed") {
            analysisData = pollRes.data.data.attributes.stats;
            break;
          }
        } catch {
          // Continue polling
        }
      }
    }

    if (!analysisData) {
      return {
        checked: true,
        positives: 0,
        total: 0,
        status: "pending",
        message: "VirusTotal scan submitted but results not yet available — try again shortly",
      };
    }

    const malicious  = analysisData.malicious  || 0;
    const suspicious = analysisData.suspicious || 0;
    const harmless   = analysisData.harmless   || 0;
    const undetected = analysisData.undetected || 0;
    const total = malicious + suspicious + harmless + undetected;
    const positives = malicious + suspicious;

    return {
      checked: true,
      positives,
      malicious,
      suspicious,
      harmless,
      undetected,
      total,
      detectionRate: total > 0 ? `${positives}/${total}` : "0/0",
      status: malicious > 0 ? "malicious" : suspicious > 0 ? "suspicious" : "clean",
      message:
        positives === 0
          ? `Clean — 0/${total} engines flagged this URL`
          : `Flagged by ${positives}/${total} antivirus engines (${malicious} malicious, ${suspicious} suspicious)`,
    };
  } catch (err) {
    const status = err.response?.status;
    const errorMsg =
      status === 401
        ? "Invalid VirusTotal API key"
        : status === 429
        ? "VirusTotal rate limit exceeded (free tier: 4 req/min)"
        : err.message || "VirusTotal request failed";

    return {
      checked: false,
      positives: 0,
      total: 0,
      error: errorMsg,
      status: "error",
      message: `VirusTotal check failed: ${errorMsg}`,
    };
  }
}

module.exports = { checkVirusTotal };