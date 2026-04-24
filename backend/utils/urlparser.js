// backend/utils/urlParser.js

function parseUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { isValid: false, error: "No URL provided." };
  }

  let trimmed = rawUrl.trim();

  // Remove leading/trailing quotes if any
  trimmed = trimmed.replace(/^["']|["']$/g, "");

  // Prepend https:// if no protocol present
  if (!/^https?:\/\//i.test(trimmed)) {
    trimmed = "https://" + trimmed;
  }

  try {
    const parsed = new URL(trimmed);

    // Block private/local addresses
    const blocked = ["localhost", "127.0.0.1", "0.0.0.0", "::1"];
    if (blocked.includes(parsed.hostname)) {
      return { isValid: false, error: "Local/private addresses are not allowed." };
    }

    // Must have at least one dot in hostname (e.g., google.com)
    // OR be a valid IP address
    const isIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname);
    if (!parsed.hostname.includes(".") && !isIP) {
      return {
        isValid: false,
        error: `"${parsed.hostname}" is not a valid domain. Did you mean "${parsed.hostname}.com"?`,
      };
    }

    return {
      isValid: true,
      url: parsed.href,
      hostname: parsed.hostname,
      protocol: parsed.protocol,
      isHttps: parsed.protocol === "https:",
    };
  } catch {
    return { isValid: false, error: "Malformed URL — could not parse. Try adding .com or .org" };
  }
}

module.exports = { parseUrl };