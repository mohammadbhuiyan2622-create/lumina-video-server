const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { Pool } = require('pg');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');

const app = express();
app.set('trust proxy', 1);

// =========================================================================
// Environment Configuration (Never hardcode secrets)
// =========================================================================
const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL || '';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const EMAIL_SERVICE_API_KEY = process.env.EMAIL_SERVICE_API_KEY || '';
const EMAIL_FROM = process.env.EMAIL_FROM || 'Rumila Stock <onboarding@resend.dev>';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

const IS_PROD = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER);
const SESSION_COOKIE = 'rs_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const OTP_TTL_MS = 5 * 60 * 1000; // 5 minutes
const OTP_COOLDOWN_MS = 60 * 1000; // 60 seconds
const OTP_MAX_ATTEMPTS = 5;

// =========================================================================
// Middleware: CORS (with credentials for HttpOnly cookie across Netlify/Render)
// =========================================================================
app.use(cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    if (ALLOWED_ORIGINS.length === 0 || ALLOWED_ORIGINS.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error('Not allowed by CORS'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'X-CSRF-Token', 'X-Idempotency-Key']
}));

app.use(cookieParser());
app.use(express.json({ limit: '10mb' }));

// =========================================================================
// Database Connection (PostgreSQL) & Safe Migrations
// =========================================================================
let pool = null;

if (DATABASE_URL) {
  pool = new Pool({
    connectionString: DATABASE_URL,
    ssl: IS_PROD ? { rejectUnauthorized: false } : false
  });
}

async function initDatabase() {
  if (!pool) {
    console.warn('DATABASE_URL is not set. Article persistence and secure admin sessions require PostgreSQL.');
    return;
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS articles (
      id TEXT PRIMARY KEY,
      prof TEXT NOT NULL DEFAULT 'doctor',
      lang TEXT NOT NULL DEFAULT 'bn',
      status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('published', 'draft')),
      date TEXT NOT NULL,
      title TEXT NOT NULL,
      sub TEXT DEFAULT '',
      body TEXT DEFAULT '',
      ref TEXT DEFAULT '',
      banner TEXT DEFAULT '',
      person JSONB DEFAULT '{}'::jsonb,
      client_request_id TEXT UNIQUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS otp_challenges (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      otp_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      used BOOLEAN NOT NULL DEFAULT FALSE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS admin_sessions (
      token_hash TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'owner',
      csrf_token TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  console.log('Database tables verified/ready.');
}

// =========================================================================
// Crypto & Email Helpers
// =========================================================================
function hashSecret(value) {
  return crypto
    .createHmac('sha256', SESSION_SECRET || 'fallback-dev-only-key')
    .update(String(value))
    .digest('hex');
}

function safeEqualHex(a, b) {
  try {
    const ba = Buffer.from(String(a), 'hex');
    const bb = Buffer.from(String(b), 'hex');
    if (ba.length !== bb.length) return false;
    return crypto.timingSafeEqual(ba, bb);
  } catch {
    return false;
  }
}

function generateSixDigitOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

async function sendOtpEmail(toEmail, otpCode) {
  if (!EMAIL_SERVICE_API_KEY) {
    throw new Error('EMAIL_SERVICE_API_KEY is not configured on the server.');
  }

  const resp = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${EMAIL_SERVICE_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: EMAIL_FROM,
      to: [toEmail],
      subject: 'Rumila Stock — Admin Login OTP Code',
      html: `
        <div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:24px;border:1px solid #e5e7eb;border-radius:12px;">
          <h2 style="margin:0 0 12px;color:#111827;">Rumila Stock Admin Verification</h2>
          <p style="color:#374151;font-size:15px;">Your one-time verification code (OTP) is:</p>
          <div style="font-size:32px;font-weight:800;letter-spacing:8px;padding:14px;background:#f3f4f6;border-radius:8px;text-align:center;color:#111827;margin:16px 0;">
            ${otpCode}
          </div>
          <p style="color:#6b7280;font-size:13px;">This code expires in <strong>5 minutes</strong> and can only be used once. If you did not attempt to log in, please ignore this email and change your admin password.</p>
        </div>
      `
    })
  });

  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    console.error('Email provider error status:', resp.status, errText);
    throw new Error('Failed to send OTP email.');
  }
}

function setSessionCookie(res, rawToken) {
  res.cookie(SESSION_COOKIE, rawToken, {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: IS_PROD ? 'none' : 'lax',
    maxAge: SESSION_TTL_MS,
    path: '/'
  });
}

function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: IS_PROD ? 'none' : 'lax',
    path: '/'
  });
}

function requireDb(req, res, next) {
  if (!pool) {
    return res.status(503).json({ error: 'Database is not configured on the server.' });
  }
  next();
}

function mapArticleRow(row) {
  return {
    id: row.id,
    prof: row.prof,
    lang: row.lang,
    status: row.status,
    date: row.date,
    t: row.title,
    sub: row.sub || '',
    x: row.body || '',
    ref: row.ref || '',
    banner: row.banner || '',
    person: row.person || {}
  };
}

// =========================================================================
// Rate Limiters
// =========================================================================
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again later.' }
});

const otpVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many OTP verification attempts. Please try again later.' }
});

// =========================================================================
// Auth Middleware (Strict Owner-Only + CSRF)
// =========================================================================
async function requireOwner(req, res, next) {
  try {
    if (!pool) return res.status(503).json({ error: 'Database is not configured.' });

    const rawToken = req.cookies?.[SESSION_COOKIE];
    if (!rawToken) return res.status(401).json({ error: 'Authentication required.' });

    const tokenHash = hashSecret(rawToken);
    const { rows } = await pool.query(
      'SELECT email, role, csrf_token, expires_at FROM admin_sessions WHERE token_hash = $1',
      [tokenHash]
    );

    if (!rows.length) {
      clearSessionCookie(res);
      return res.status(401).json({ error: 'Invalid or expired session.' });
    }

    const sess = rows[0];
    if (new Date(sess.expires_at).getTime() <= Date.now()) {
      await pool.query('DELETE FROM admin_sessions WHERE token_hash = $1', [tokenHash]);
      clearSessionCookie(res);
      return res.status(401).json({ error: 'Session expired. Please log in again.' });
    }

    if (sess.role !== 'owner' || !ADMIN_EMAIL || sess.email.toLowerCase() !== ADMIN_EMAIL) {
      return res.status(403).json({ error: 'Owner authorization required.' });
    }

    // Verify CSRF token for state-changing requests
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const csrfHeader = req.get('X-CSRF-Token') || '';
      if (!csrfHeader || csrfHeader !== sess.csrf_token) {
        return res.status(403).json({ error: 'Invalid CSRF token.' });
      }
    }

    req.adminSession = { ...sess, tokenHash };
    next();
  } catch (err) {
    console.error('Auth middleware error:', err);
    return res.status(500).json({ error: 'Authentication check failed.' });
  }
}

// =========================================================================
// Health Check
// =========================================================================
app.get('/', (req, res) => {
  res.json({
    service: 'Rumila Stock / Lumina Video Server',
    status: 'running',
    databaseConnected: Boolean(pool),
    authConfigured: Boolean(ADMIN_EMAIL && ADMIN_PASSWORD_HASH && SESSION_SECRET)
  });
});

// =========================================================================
// Authentication Endpoints (Step 1: Password -> Step 2: Email OTP)
// =========================================================================
app.post('/api/auth/login', loginLimiter, requireDb, async (req, res) => {
  try {
    if (!ADMIN_EMAIL || !ADMIN_PASSWORD_HASH || !SESSION_SECRET) {
      return res.status(500).json({ error: 'Admin authentication environment variables are missing.' });
    }

    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    // Always verify password even if email doesn't match to avoid timing leaks
    const emailMatches = email === ADMIN_EMAIL;
    const passwordMatches = await bcrypt.compare(password, ADMIN_PASSWORD_HASH);

    if (!emailMatches || !passwordMatches) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    // Check 60-second resend cooldown
    const recent = await pool.query(
      'SELECT created_at FROM otp_challenges WHERE email = $1 ORDER BY created_at DESC LIMIT 1',
      [ADMIN_EMAIL]
    );
    if (recent.rows.length) {
      const elapsed = Date.now() - new Date(recent.rows[0].created_at).getTime();
      if (elapsed < OTP_COOLDOWN_MS) {
        const waitSec = Math.ceil((OTP_COOLDOWN_MS - elapsed) / 1000);
        return res.status(429).json({
          error: `Please wait ${waitSec} seconds before requesting a new OTP.`,
          retryAfter: waitSec
        });
      }
    }

    // Invalidate all previous OTPs for this owner
    await pool.query('UPDATE otp_challenges SET used = TRUE WHERE email = $1 AND used = FALSE', [ADMIN_EMAIL]);

    const challengeId = crypto.randomBytes(24).toString('hex');
    const otpCode = generateSixDigitOtp();
    const otpHash = hashSecret(`${challengeId}:${otpCode}`);
    const expiresAt = new Date(Date.now() + OTP_TTL_MS);

    await pool.query(
      'INSERT INTO otp_challenges (id, email, otp_hash, expires_at) VALUES ($1, $2, $3, $4)',
      [challengeId, ADMIN_EMAIL, otpHash, expiresAt]
    );

    await sendOtpEmail(ADMIN_EMAIL, otpCode);

    return res.json({
      otpRequired: true,
      challengeId,
      cooldownSeconds: 60,
      message: 'Verification OTP sent to the owner email.'
    });
  } catch (err) {
    console.error('Login error:', err.message);
    return res.status(500).json({ error: 'Could not complete login step.' });
  }
});

app.post('/api/auth/verify-otp', otpVerifyLimiter, requireDb, async (req, res) => {
  try {
    const challengeId = String(req.body?.challengeId || '').trim();
    const otp = String(req.body?.otp || '').trim();

    if (!challengeId || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ error: 'Valid challenge ID and 6-digit OTP are required.' });
    }

    const { rows } = await pool.query(
      'SELECT * FROM otp_challenges WHERE id = $1',
      [challengeId]
    );

    if (!rows.length) {
      return res.status(400).json({ error: 'Invalid or expired OTP challenge.' });
    }

    const challenge = rows[0];
    if (challenge.used) {
      return res.status(400).json({ error: 'This OTP has already been used.' });
    }
    if (new Date(challenge.expires_at).getTime() <= Date.now()) {
      await pool.query('UPDATE otp_challenges SET used = TRUE WHERE id = $1', [challengeId]);
      return res.status(400).json({ error: 'OTP has expired. Please log in again.' });
    }
    if (challenge.attempts >= OTP_MAX_ATTEMPTS) {
      await pool.query('UPDATE otp_challenges SET used = TRUE WHERE id = $1', [challengeId]);
      return res.status(429).json({ error: 'Maximum OTP attempts exceeded. Please request a new OTP.' });
    }

    const candidateHash = hashSecret(`${challengeId}:${otp}`);
    const ok = safeEqualHex(candidateHash, challenge.otp_hash);

    if (!ok) {
      const nextAttempts = challenge.attempts + 1;
      await pool.query(
        'UPDATE otp_challenges SET attempts = $1, used = $2 WHERE id = $3',
        [nextAttempts, nextAttempts >= OTP_MAX_ATTEMPTS, challengeId]
      );
      const remaining = Math.max(0, OTP_MAX_ATTEMPTS - nextAttempts);
      return res.status(401).json({
        error: remaining > 0
          ? `Incorrect OTP. ${remaining} attempt(s) remaining.`
          : 'Maximum OTP attempts exceeded. Please log in again.'
      });
    }

    // Mark OTP as used (single-use)
    await pool.query('UPDATE otp_challenges SET used = TRUE WHERE id = $1', [challengeId]);

    // Create fresh server-side session (prevents session fixation)
    const rawSessionToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashSecret(rawSessionToken);
    const csrfToken = crypto.randomBytes(24).toString('hex');
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

    await pool.query(
      'INSERT INTO admin_sessions (token_hash, email, role, csrf_token, expires_at) VALUES ($1, $2, $3, $4, $5)',
      [tokenHash, ADMIN_EMAIL, 'owner', csrfToken, expiresAt]
    );

    setSessionCookie(res, rawSessionToken);

    return res.json({
      authenticated: true,
      role: 'owner',
      email: ADMIN_EMAIL,
      csrfToken
    });
  } catch (err) {
    console.error('OTP verify error:', err.message);
    return res.status(500).json({ error: 'OTP verification failed.' });
  }
});

app.get('/api/auth/me', requireDb, async (req, res) => {
  try {
    const rawToken = req.cookies?.[SESSION_COOKIE];
    if (!rawToken) return res.json({ authenticated: false });

    const tokenHash = hashSecret(rawToken);
    const { rows } = await pool.query(
      'SELECT email, role, csrf_token, expires_at FROM admin_sessions WHERE token_hash = $1',
      [tokenHash]
    );

    if (!rows.length || new Date(rows[0].expires_at).getTime() <= Date.now()) {
      clearSessionCookie(res);
      return res.json({ authenticated: false });
    }

    return res.json({
      authenticated: true,
      role: rows[0].role,
      email: rows[0].email,
      csrfToken: rows[0].csrf_token
    });
  } catch {
    return res.json({ authenticated: false });
  }
});

app.post('/api/auth/logout', requireDb, async (req, res) => {
  try {
    const rawToken = req.cookies?.[SESSION_COOKIE];
    if (rawToken) {
      await pool.query('DELETE FROM admin_sessions WHERE token_hash = $1', [hashSecret(rawToken)]);
    }
  } catch (err) {
    console.error('Logout error:', err.message);
  }
  clearSessionCookie(res);
  return res.json({ loggedOut: true });
});

// =========================================================================
// Permanent Article Persistence APIs
// =========================================================================

// Public: fetch only published articles
app.get('/api/articles', requireDb, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT * FROM articles WHERE status = 'published' ORDER BY created_at DESC`
    );
    return res.json({ articles: rows.map(mapArticleRow) });
  } catch (err) {
    console.error('Fetch articles error:', err.message);
    return res.status(500).json({ error: 'Failed to load articles from database.' });
  }
});

// Owner-only: fetch both published articles and private drafts
app.get('/api/admin/articles', requireOwner, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT * FROM articles ORDER BY created_at DESC`
    );
    return res.json({ articles: rows.map(mapArticleRow) });
  } catch (err) {
    console.error('Admin fetch articles error:', err.message);
    return res.status(500).json({ error: 'Failed to load admin articles.' });
  }
});

// Owner-only: create article or draft (with duplicate prevention)
app.post('/api/articles', requireOwner, async (req, res) => {
  try {
    const body = req.body || {};
    const title = String(body.t || '').trim();
    if (!title) return res.status(400).json({ error: 'Article title is required.' });

    const id = body.id ? String(body.id) : String(Date.now());
    const prof = String(body.prof || 'doctor');
    const lang = String(body.lang || 'bn');
    const status = body.status === 'published' ? 'published' : 'draft';
    const date = String(body.date || new Date().toISOString().slice(0, 10));
    const sub = String(body.sub || '');
    const text = String(body.x || '');
    const ref = String(body.ref || '');
    const banner = String(body.banner || '');
    const person = body.person && typeof body.person === 'object' ? body.person : {};
    const clientRequestId = String(req.get('X-Idempotency-Key') || body.clientRequestId || '').trim() || null;

    if (clientRequestId) {
      const existing = await pool.query(
        'SELECT * FROM articles WHERE client_request_id = $1',
        [clientRequestId]
      );
      if (existing.rows.length) {
        return res.status(200).json({ article: mapArticleRow(existing.rows[0]), duplicatePrevented: true });
      }
    }

    const { rows } = await pool.query(
      `INSERT INTO articles (id, prof, lang, status, date, title, sub, body, ref, banner, person, client_request_id)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       RETURNING *`,
      [id, prof, lang, status, date, title, sub, text, ref, banner, JSON.stringify(person), clientRequestId]
    );

    return res.status(201).json({ article: mapArticleRow(rows[0]) });
  } catch (err) {
    console.error('Create article error:', err.message);
    return res.status(500).json({ error: 'Failed to save article to database.' });
  }
});

// Owner-only: update existing article or draft
app.put('/api/articles/:id', requireOwner, async (req, res) => {
  try {
    const id = String(req.params.id);
    const body = req.body || {};
    const title = String(body.t || '').trim();
    if (!title) return res.status(400).json({ error: 'Article title is required.' });

    const prof = String(body.prof || 'doctor');
    const lang = String(body.lang || 'bn');
    const status = body.status === 'published' ? 'published' : 'draft';
    const date = String(body.date || new Date().toISOString().slice(0, 10));
    const sub = String(body.sub || '');
    const text = String(body.x || '');
    const ref = String(body.ref || '');
    const banner = String(body.banner || '');
    const person = body.person && typeof body.person === 'object' ? body.person : {};

    const { rows } = await pool.query(
      `UPDATE articles
       SET prof=$1, lang=$2, status=$3, date=$4, title=$5, sub=$6, body=$7, ref=$8, banner=$9, person=$10, updated_at=NOW()
       WHERE id=$11
       RETURNING *`,
      [prof, lang, status, date, title, sub, text, ref, banner, JSON.stringify(person), id]
    );

    if (!rows.length) {
      return res.status(404).json({ error: 'Article not found.' });
    }

    return res.json({ article: mapArticleRow(rows[0]) });
  } catch (err) {
    console.error('Update article error:', err.message);
    return res.status(500).json({ error: 'Failed to update article in database.' });
  }
});

// Owner-only: delete article or draft
app.delete('/api/articles/:id', requireOwner, async (req, res) => {
  try {
    const id = String(req.params.id);
    const { rowCount } = await pool.query('DELETE FROM articles WHERE id = $1', [id]);
    if (!rowCount) {
      return res.status(404).json({ error: 'Article not found.' });
    }
    return res.json({ deleted: true, id });
  } catch (err) {
    console.error('Delete article error:', err.message);
    return res.status(500).json({ error: 'Failed to delete article from database.' });
  }
});

// =========================================================================
// Existing YouTube Downloader Endpoint (Preserved Unchanged)
// =========================================================================
app.get('/api/download', async (req, res) => {
  const { url, format = 'mp4', quality = '720' } = req.query;

  if (!url) return res.status(400).send('URL is required');

  let videoUrl;
  try {
    videoUrl = new URL(url);
    const host = videoUrl.hostname.toLowerCase();
    const allowed =
      host === 'youtube.com' ||
      host.endsWith('.youtube.com') ||
      host === 'youtu.be';

    if (videoUrl.protocol !== 'https:' || !allowed) {
      return res.status(400).send('Invalid YouTube URL');
    }
  } catch {
    return res.status(400).send('Invalid URL');
  }

  const isAudio = format === 'mp3' || quality === 'audio';
  if (format !== 'mp3' && format !== 'mp4') {
    return res.status(400).send('Unsupported format');
  }

  const allowedQualities = ['360', '480', '720', '1080'];
  const selectedQuality = allowedQualities.includes(String(quality)) ? String(quality) : '720';

  let tempDir;
  let yt;

  try {
    tempDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'lumina-'));
    const cookieSource = '/etc/secrets/cookies.txt';
    const cookiePath = path.join(tempDir, 'cookies.txt');

    const args = [
      '--no-playlist',
      '--no-warnings',
      '--no-progress',
      '--no-part',
      '--no-cache-dir',
      '--js-runtimes', 'deno',
      '--remote-components', 'ejs:github',
      '-P', tempDir,
      '-o', '%(id)s.%(ext)s'
    ];

    if (fs.existsSync(cookieSource)) {
      await fs.promises.copyFile(cookieSource, cookiePath);
      args.push('--cookies', cookiePath);
    }

    if (isAudio) {
      args.push('-f', 'bestaudio/best', '--extract-audio', '--audio-format', 'mp3');
    } else {
      args.push(
        '-f',
        `bv*[height<=${selectedQuality}][ext=mp4]+ba[ext=m4a]/b[height<=${selectedQuality}][ext=mp4]/b[height<=${selectedQuality}]`,
        '--merge-output-format', 'mp4'
      );
    }

    args.push('--', videoUrl.href);

    yt = spawn('yt-dlp', args, { stdio: ['ignore', 'ignore', 'pipe'] });
    let errorOutput = '';
    yt.stderr.on('data', (data) => {
      errorOutput += data.toString();
      if (errorOutput.length > 12000) errorOutput = errorOutput.slice(-12000);
    });

    res.on('close', () => {
      if (!res.writableEnded && yt && !yt.killed) yt.kill('SIGTERM');
    });

    const exitCode = await new Promise((resolve, reject) => {
      yt.on('error', reject);
      yt.on('close', resolve);
    });

    if (exitCode !== 0) {
      if (!res.headersSent && !res.destroyed) {
        res.status(500).send('Download failed: ' + (errorOutput.slice(-2500) || 'Unknown error'));
      }
      return;
    }

    const files = await fs.promises.readdir(tempDir);
    const extensions = isAudio ? ['.mp3'] : ['.mp4', '.webm', '.mkv', '.mov'];
    const outputFile = files
      .filter(file => extensions.includes(path.extname(file).toLowerCase()))
      .map(file => path.join(tempDir, file))[0];

    if (!outputFile) throw new Error('Downloaded file was not found');

    const filename = `LuminaStock_${Date.now()}${path.extname(outputFile)}`;
    await new Promise((resolve) => {
      res.download(outputFile, filename, (err) => {
        if (err && !res.headersSent && !res.destroyed) {
          res.status(500).send('File delivery failed');
        }
        resolve();
      });
    });
  } catch (err) {
    if (!res.headersSent && !res.destroyed) {
      res.status(500).send('Server error: ' + err.message);
    }
  } finally {
    if (yt && !yt.killed && yt.exitCode === null) yt.kill('SIGTERM');
    if (tempDir) {
      try {
        await fs.promises.rm(tempDir, { recursive: true, force: true });
      } catch {}
    }
  }
});

initDatabase()
  .catch((err) => console.error('Database init warning:', err.message))
  .finally(() => {
    app.listen(PORT, () => {
      console.log(`Rumila / Lumina server running on port ${PORT}`);
    });
  });
