require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const morgan = require('morgan');

const app = express();
app.set('trust proxy', 1);
app.use(express.json());

// --- Logging ---
const logsDir = path.resolve('logs');
if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir, { recursive: true });

const accessLogPath = path.join(logsDir, 'access.log');
const appLogPath = path.join(logsDir, 'app.log');
const accessLogStream = fs.createWriteStream(accessLogPath, { flags: 'a' });
app.use(morgan('combined', { stream: accessLogStream }));

// --- CORS ---
const allowed = (process.env.CORS_ORIGINS || '')
  .split(',').map(s => s.trim()).filter(Boolean);
const corsOptions = {
  origin: function (origin, cb) {
    if (!origin) return cb(null, true); // allow REST tools/no origin
    if (allowed.includes(origin)) return cb(null, true);
    return cb(new Error('Not allowed by CORS'));
  },
  methods: 'GET,POST,PUT,DELETE,OPTIONS',
  credentials: true
};
app.use(cors(corsOptions));

// --- Security Headers ---
app.use(helmet());
app.use(helmet.contentSecurityPolicy({
  useDefaults: true,
  directives: {
    "default-src": ["'self'"],
    "object-src": ["'none'"],
    "base-uri": ["'self'"],
    "frame-ancestors": ["'none'"],
    "upgrade-insecure-requests": []
  }
}));

if (process.env.ENABLE_HSTS === 'true') {
  app.use(helmet.hsts({
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  }));
}

// --- Rate Limiting ---
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api', generalLimiter);

const loginLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 5,
  message: { error: 'Too many login attempts. Try again later.' },
  standardHeaders: true,
  legacyHeaders: false
});

// --- API Key Auth ---
const validKeys = new Set(
  (process.env.API_KEYS || '')
    .split(',')
    .map(k => k.trim())
    .filter(Boolean)
);
function requireApiKey(req, res, next) {
  const key = req.header('x-api-key');
  if (!key || !validKeys.has(key)) {
    return res.status(401).json({ error: 'Unauthorized (invalid API key)' });
  }
  next();
}

// --- Routes ---
app.get('/public', (req, res) => {
  res.json({ ok: true, message: 'Public endpoint' });
});

app.post('/login', loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  const ok = (username === 'demo' && password === 'secret123');
  if (!ok) {
    const line = `[${new Date().toISOString()}] LOGIN FAIL from ${req.ip} user="${username || ''}"\n`;
    fs.appendFileSync(appLogPath, line);
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  res.json({ ok: true, token: 'fake-jwt' });
});

app.get('/api/secure-data', requireApiKey, (req, res) => {
  res.json({ secret: 'only for valid API keys' });
});

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`Server running at http://localhost:${port}`);
  console.log(`Logs: ${accessLogPath}, ${appLogPath}`);
});
