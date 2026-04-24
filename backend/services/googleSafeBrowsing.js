const axios  = require("axios");
const config = require("../../config/config");

const THREAT_TYPE_LABELS = {
  MALWARE:                         "Malware",
  SOCIAL_ENGINEERING:              "Phishing / Social Engineering",
  UNWANTED_SOFTWARE:               "Unwanted Software",
  POTENTIALLY_HARMFUL_APPLICATION: "Potentially Harmful App",
  THREAT_TYPE_UNSPECIFIED:         "Unspecified Threat",
};

async function checkGoogleSafeBrowsing(url) {
  const apiKey = (process.env.GOOGLE_SAFE_BROWSING_API_KEY || "").trim();

  console.log("[GSB] API Key length:", apiKey.length);

  if (!apiKey || apiKey.length < 10) {
    return {
      checked: false,
      isThreat: false,
      status: "skipped",
      message: "Google Safe Browsing API key not configured",
    };
  }

  try {
    const requestBody = {
      client: { clientId: "url-safety-checker", clientVersion: "1.0.0" },
      threatInfo: {
        threatTypes: ["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }],
      },
    };

    const response = await axios.post(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`,
      requestBody,
      { timeout: 10000 }
    );

    const matches = response.data?.matches || [];

    if (matches.length === 0) {
      return {
        checked: true,
        isThreat: false,
        threats: [],
        status: "clean",
        message: "URL not found in Google Safe Browsing threat database",
      };
    }

    const threats = matches.map((m) => ({
      type: THREAT_TYPE_LABELS[m.threatType] || m.threatType,
      platform: m.platformType,
      entry: m.threatEntryType,
    }));

    return {
      checked: true,
      isThreat: true,
      threats,
      status: "threat",
      message: `Google Safe Browsing flagged: ${threats.map((t) => t.type).join(", ")}`,
    };
  } catch (err) {
    const status = err.response?.status;
    const errorMsg =
      status === 400 ? "Invalid API request" :
      status === 403 ? "API key unauthorized or quota exceeded" :
      err.message || "Request failed";
    return {
      checked: false,
      isThreat: false,
      error: errorMsg,
      status: "error",
      message: `Google Safe Browsing check failed: ${errorMsg}`,
    };
  }
}

module.exports = { checkGoogleSafeBrowsing };