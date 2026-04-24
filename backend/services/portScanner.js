// backend/services/portScanner.js
// Scans a set of common ports on the target hostname

const net = require("net");
const config = require("../../config/config");

const PORT_INFO = {
  21:   { service: "FTP",          risk: "high",   reason: "FTP allows unencrypted file transfer" },
  22:   { service: "SSH",          risk: "medium",  reason: "SSH can be brute-forced if misconfigured" },
  23:   { service: "Telnet",       risk: "high",    reason: "Telnet is unencrypted and obsolete" },
  25:   { service: "SMTP",         risk: "medium",  reason: "Open SMTP may enable spam/relay" },
  80:   { service: "HTTP",         risk: "low",     reason: "Standard HTTP web port" },
  443:  { service: "HTTPS",        risk: "low",     reason: "Standard HTTPS web port" },
  3306: { service: "MySQL",        risk: "critical", reason: "Exposed MySQL database port" },
  5432: { service: "PostgreSQL",   risk: "critical", reason: "Exposed PostgreSQL database port" },
  8080: { service: "HTTP-Alt",     risk: "low",     reason: "Alternate HTTP port" },
  8443: { service: "HTTPS-Alt",    risk: "low",     reason: "Alternate HTTPS port" },
  8888: { service: "HTTP-Dev",     risk: "medium",  reason: "Development server port exposed" },
  9200: { service: "Elasticsearch",risk: "critical", reason: "Exposed Elasticsearch — often publicly writable" },
};

/**
 * Checks if a single port is open on a host.
 *
 * @param {string} host
 * @param {number} port
 * @param {number} timeout - ms
 * @returns {Promise<boolean>}
 */
function isPortOpen(host, port, timeout = 3000) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let resolved = false;

    const done = (result) => {
      if (!resolved) {
        resolved = true;
        socket.destroy();
        resolve(result);
      }
    };

    socket.setTimeout(timeout);
    socket.connect(port, host, () => done(true));
    socket.on("error", () => done(false));
    socket.on("timeout", () => done(false));
  });
}

/**
 * Scans the configured list of ports on the given hostname.
 *
 * @param {string} hostname
 * @returns {Promise<object>}
 */
async function scanPorts(hostname) {
  try {
    const portsToScan = config.portsToScan;

    // Run all port checks in parallel
    const results = await Promise.all(
      portsToScan.map(async (port) => ({
        port,
        open: await isPortOpen(hostname, port),
      }))
    );

    const openPorts = results.filter((r) => r.open).map((r) => r.port);
    const openPortDetails = openPorts.map((port) => ({
      port,
      ...(PORT_INFO[port] || { service: "Unknown", risk: "unknown", reason: "Unknown service" }),
    }));

    const hasCritical = openPortDetails.some((p) => p.risk === "critical");
    const hasHigh = openPortDetails.some((p) => p.risk === "high");

    return {
      scanned: portsToScan,
      openPorts,
      openPortDetails,
      openCount: openPorts.length,
      hasCriticalPorts: hasCritical,
      hasHighRiskPorts: hasHigh,
      status: hasCritical ? "critical" : hasHigh ? "warning" : "ok",
      message:
        openPorts.length === 0
          ? "No risky open ports detected"
          : `${openPorts.length} open port(s) found: ${openPorts.join(", ")}`,
    };
  } catch (err) {
    return {
      error: err.message,
      openPorts: [],
      openPortDetails: [],
      openCount: 0,
      status: "error",
      message: "Port scan failed",
    };
  }
}

module.exports = { scanPorts };