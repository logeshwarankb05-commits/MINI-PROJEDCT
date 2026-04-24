// config/config.js
require("dotenv").config();

const config = {
  server: {
    port: parseInt(process.env.PORT, 10) || 3000,
    env: process.env.NODE_ENV || "development",
  },

  apis: {
    googleSafeBrowsing: {
      get key() { return (process.env.GOOGLE_SAFE_BROWSING_API_KEY || "").trim(); },
      endpoint: "https://safebrowsing.googleapis.com/v4/threatMatches:find",
    },
    virusTotal: {
      get key() { return (process.env.VIRUSTOTAL_API_KEY || "").trim(); },
      endpoint: "https://www.virustotal.com/api/v3/urls",
    },
  },

  portsToScan: [21, 22, 23, 25, 80, 443, 3306, 5432, 8080, 8443, 8888, 9200],

  newDomainThresholdDays: 180,

  riskLevels: {
    safe:      { max: 30,  label: "Safe",         color: "#22c55e" },
    moderate:  { max: 60,  label: "Moderate Risk", color: "#f59e0b" },
    high:      { max: 80,  label: "High Risk",      color: "#f97316" },
    dangerous: { max: 100, label: "Dangerous",      color: "#ef4444" },
  },

  requestTimeout: 10000,
};

module.exports = config;