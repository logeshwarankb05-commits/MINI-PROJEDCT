// backend/services/domainAge.js
// Retrieves domain creation date via WHOIS lookup

const whois = require("whois-json");
const config = require("../../config/config");

/**
 * Looks up the WHOIS record for a domain and evaluates its age.
 *
 * @param {string} hostname - e.g. "example.com"
 * @returns {Promise<object>}
 */
async function checkDomainAge(hostname) {
  try {
    // Strip www. prefix for WHOIS lookup
    const domain = hostname.replace(/^www\./, "");

    const data = await whois(domain, { timeout: 8000 });

    // WHOIS fields vary by registrar — try common field names
    const rawDate =
      data.creationDate ||
      data.created ||
      data.registrationDate ||
      data["Creation Date"] ||
      data["Created On"] ||
      data["Domain Registration Date"] ||
      null;

    if (!rawDate) {
      return {
        domain,
        creationDate: null,
        ageInDays: null,
        isNew: false,
        error: "Creation date not available in WHOIS record",
        status: "unknown",
        message: "Could not determine domain age — WHOIS record incomplete",
      };
    }

    // Handle arrays (some registrars return multiple dates)
    const dateStr = Array.isArray(rawDate) ? rawDate[0] : rawDate;
    const creationDate = new Date(dateStr);

    if (isNaN(creationDate.getTime())) {
      return {
        domain,
        creationDate: null,
        ageInDays: null,
        isNew: false,
        error: "Invalid creation date format in WHOIS",
        status: "unknown",
        message: "Could not parse domain creation date",
      };
    }

    const ageInDays = Math.floor(
      (Date.now() - creationDate.getTime()) / (1000 * 60 * 60 * 24)
    );

    const threshold = config.newDomainThresholdDays;
    const isNew = ageInDays < threshold;

    return {
      domain,
      creationDate: creationDate.toISOString().split("T")[0],
      ageInDays,
      ageInYears: (ageInDays / 365).toFixed(1),
      isNew,
      threshold,
      status: isNew ? "warning" : "ok",
      message: isNew
        ? `Domain is only ${ageInDays} day(s) old — newly registered domains are higher risk`
        : `Domain has been active for ${ageInDays} days (${(ageInDays / 365).toFixed(1)} years)`,
    };
  } catch (err) {
    return {
      domain: hostname,
      creationDate: null,
      ageInDays: null,
      isNew: false,
      error: err.message || "WHOIS lookup failed",
      status: "error",
      message: "WHOIS lookup failed — unable to determine domain age",
    };
  }
}

module.exports = { checkDomainAge };