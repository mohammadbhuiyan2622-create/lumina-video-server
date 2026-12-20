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
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin').trim().toLowerCase();
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

const IS_PROD = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER);
const SESSION_COOKIE = 'rs_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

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

    CREATE TABLE IF NOT EXISTS admin_credentials (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      username TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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

  // Seed default credentials from Environment Variables only if table is empty
  if (ADMIN_PASSWORD_HASH) {
    await pool.query(
      `INSERT INTO admin_credentials (id, username, password_hash)
       VALUES (1, $1, $2)
       ON CONFLICT (id) DO NOTHING`,
      [ADMIN_EMAIL, ADMIN_PASSWORD_HASH]
    );
  }

  console.log('Database tables verified/ready.');
}

async function getAdminCredentials() {
  if (!pool) return null;
  const { rows } = await pool.query('SELECT username, password_hash FROM admin_credentials WHERE id = 1');
  if (rows.length) {
    return {
      username: String(rows[0].username).trim().toLowerCase(),
      passwordHash: String(rows[0].password_hash)
    };
  }
  if (ADMIN_PASSWORD_HASH) {
    return {
      username: ADMIN_EMAIL,
      passwordHash: ADMIN_PASSWORD_HASH
    };
  }
  return null;
}

// =========================================================================
// Crypto & Cookie Helpers
// =========================================================================
function hashSecret(value) {
  return crypto
    .createHmac('sha256', SESSION_SECRET || 'fallback-dev-only-key')
    .update(String(value))
    .digest('hex');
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
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again later.' }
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

    if (sess.role !== 'owner') {
      return res.status(403).json({ error: 'Owner authorization required.' });
    }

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
    authMode: 'username_password_db',
    authConfigured: Boolean(SESSION_SECRET && (ADMIN_PASSWORD_HASH || pool))
  });
});

// =========================================================================
// Authentication Endpoints (Direct User ID / Username + Password)
// =========================================================================
app.post('/api/auth/login', loginLimiter, requireDb, async (req, res) => {
  try {
    if (!SESSION_SECRET) {
      return res.status(500).json({ error: 'SESSION_SECRET environment variable is missing.' });
    }

    const creds = await getAdminCredentials();
    if (!creds) {
      return res.status(500).json({ error: 'Admin credentials are not configured.' });
    }

    const username = String(req.body?.username || req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!username || !password) {
      return res.status(400).json({ error: 'User ID and password are required.' });
    }

    const userMatches = username === creds.username;
    const passwordMatches = await bcrypt.compare(password, creds.passwordHash);

    if (!userMatches || !passwordMatches) {
      return res.status(401).json({ error: 'Invalid User ID or password.' });
    }

    const rawSessionToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashSecret(rawSessionToken);
    const csrfToken = crypto.randomBytes(24).toString('hex');
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

    await pool.query(
      'INSERT INTO admin_sessions (token_hash, email, role, csrf_token, expires_at) VALUES ($1, $2, $3, $4, $5)',
      [tokenHash, creds.username, 'owner', csrfToken, expiresAt]
    );

    setSessionCookie(res, rawSessionToken);

    return res.json({
      authenticated: true,
      role: 'owner',
      username: creds.username,
      csrfToken
    });
  } catch (err) {
    console.error('Login error:', err.message);
    return res.status(500).json({ error: 'Could not complete login.' });
  }
});

// Change User ID & Password from inside Admin Panel (Saved permanently in PostgreSQL)
app.put('/api/auth/credentials', requireOwner, async (req, res) => {
  try {
    const currentPassword = String(req.body?.currentPassword || '');
    const newUsername = String(req.body?.newUsername || '').trim().toLowerCase();
    const newPassword = String(req.body?.newPassword || '');

    if (!currentPassword) {
      return res.status(400).json({ error: 'Current password is required.' });
    }

    const creds = await getAdminCredentials();
    if (!creds) {
      return res.status(500).json({ error: 'Admin credentials not found.' });
    }

    const ok = await bcrypt.compare(currentPassword, creds.passwordHash);
    if (!ok) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }

    const finalUsername = newUsername || creds.username;
    if (finalUsername.length < 3) {
      return res.status(400).json({ error: 'User ID must be at least 3 characters.' });
    }

    let finalHash = creds.passwordHash;
    if (newPassword) {
      if (newPassword.length < 6) {
        return res.status(400).json({ error: 'New password must be at least 6 characters.' });
      }
      finalHash = await bcrypt.hash(newPassword, 12);
    }

    await pool.query(
      `INSERT INTO admin_credentials (id, username, password_hash, updated_at)
       VALUES (1, $1, $2, NOW())
       ON CONFLICT (id)
       DO UPDATE SET username = EXCLUDED.username, password_hash = EXCLUDED.password_hash, updated_at = NOW()`,
      [finalUsername, finalHash]
    );

    // Update current session username
    await pool.query(
      'UPDATE admin_sessions SET email = $1 WHERE token_hash = $2',
      [finalUsername, req.adminSession.tokenHash]
    );

    return res.json({
      updated: true,
      username: finalUsername,
      message: 'User ID and password updated permanently in database!'
    });
  } catch (err) {
    console.error('Update credentials error:', err.message);
    return res.status(500).json({ error: 'Failed to update credentials.' });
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
      username: rows[0].email,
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
