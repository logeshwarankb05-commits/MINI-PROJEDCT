// server.js
// Entry point — sets up Express, middleware, and routes

require("dotenv").config();

const express    = require("express");
const cors       = require("cors");
const helmet     = require("helmet");
const rateLimit  = require("express-rate-limit");
const path       = require("path");
const config     = require("./config/config");
const analyzeRouter = require("./backend/routes/analyze");

const app = express();

// ── Security Middleware ──────────────────────────────────────
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:", "https:"],
        connectSrc: ["'self'"],
      },
    },
  })
);

// ── CORS ─────────────────────────────────────────────────────
app.use(cors({ origin: "*", methods: ["GET", "POST"] }));

// ── Body Parser ──────────────────────────────────────────────
app.use(express.json({ limit: "10kb" }));
app.use(express.urlencoded({ extended: true, limit: "10kb" }));

// ── Rate Limiting ────────────────────────────────────────────
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 30,                   // 30 requests per window per IP
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: "Too many requests — please wait 15 minutes before trying again.",
  },
});
app.use("/api/", limiter);

// ── Static Frontend ──────────────────────────────────────────
app.use(
  express.static(path.join(__dirname, "frontend"), {
    maxAge: "1d",
    etag: true,
  })
);

// ── API Routes ───────────────────────────────────────────────
app.use("/api", analyzeRouter);

// ── Health Check ─────────────────────────────────────────────
app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    timestamp: new Date().toISOString(),
    environment: config.server.env,
    apiKeys: {
      googleSafeBrowsing: !!process.env.GOOGLE_SAFE_BROWSING_API_KEY &&
        process.env.GOOGLE_SAFE_BROWSING_API_KEY !== "your_google_safe_browsing_api_key_here",
      virusTotal: !!process.env.VIRUSTOTAL_API_KEY &&
        process.env.VIRUSTOTAL_API_KEY !== "your_virustotal_api_key_here",
    },
  });
});

// ── SPA Fallback ─────────────────────────────────────────────
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "frontend", "index.html"));
});

// ── Error Handler ────────────────────────────────────────────
app.use((err, req, res, _next) => {
  console.error("[server] Unhandled error:", err);
  res.status(500).json({ success: false, error: "Internal server error" });
});

// ── Start Server ─────────────────────────────────────────────
const PORT = config.server.port;
app.listen(PORT, () => {
  console.log(`\n🔐 URL Safety Checker`);
  console.log(`━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━`);
  console.log(`🌐 Server running at: http://localhost:${PORT}`);
  console.log(`🛡️  Environment:       ${config.server.env}`);
  console.log(
    `🔑 Google Safe Browsing: ${
      process.env.GOOGLE_SAFE_BROWSING_API_KEY &&
      process.env.GOOGLE_SAFE_BROWSING_API_KEY !== "your_google_safe_browsing_api_key_here"
        ? "✅ Configured"
        : "⚠️  Not configured"
    }`
  );
  console.log(
    `🦠 VirusTotal API:       ${
      process.env.VIRUSTOTAL_API_KEY &&
      process.env.VIRUSTOTAL_API_KEY !== "your_virustotal_api_key_here"
        ? "✅ Configured"
        : "⚠️  Not configured"
    }`
  );
  console.log(`━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`);
});

module.exports = app;