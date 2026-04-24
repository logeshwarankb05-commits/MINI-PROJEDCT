// backend/services/domainExists.js
const dns = require("dns").promises;

async function checkDomainExists(hostname) {
  // Remove www. for cleaner lookup
  const domain = hostname.replace(/^www\./, "");
  
  try {
    // Try A record (IPv4)
    const addresses = await dns.resolve(domain, "A");
    if (addresses && addresses.length > 0) {
      return { exists: true, ipAddresses: addresses, message: `Resolved to ${addresses[0]}` };
    }
  } catch (e1) {
    try {
      // Try ANY record
      const addresses = await dns.lookup(domain);
      if (addresses && addresses.address) {
        return { exists: true, ipAddresses: [addresses.address], message: `Resolved to ${addresses.address}` };
      }
    } catch (e2) {
      try {
        // Try MX record (some domains only have mail)
        const mx = await dns.resolve(domain, "MX");
        if (mx && mx.length > 0) {
          return { exists: true, ipAddresses: [], message: "Domain exists (MX record found)" };
        }
      } catch (e3) {
        return {
          exists: false,
          ipAddresses: [],
          message: `Domain "${hostname}" does not exist or could not be reached`,
        };
      }
    }
  }

  return {
    exists: false,
    ipAddresses: [],
    message: `Domain "${hostname}" does not exist`,
  };
}

module.exports = { checkDomainExists };