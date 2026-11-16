require('dotenv').config();

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { RedisStore } = require('rate-limit-redis');
const { createClient } = require('redis');
const sharp = require('sharp');

const app = express();
const publicDir = path.join(__dirname, 'public');
const portfolioDir = path.join(__dirname, 'uploads', 'portfolio');
const allowedRoles = new Set(['Müşteri', 'Dükkan Sahibi']);
const isProduction = process.env.NODE_ENV === 'production';
const sessionCookieName = isProduction ? '__Host-usta_session' : 'usta_session';
const adminCookieName = isProduction ? '__Host-usta_admin' : 'usta_admin';
const adminJwtSecret = process.env.ADMIN_JWT_SECRET || process.env.JWT_SECRET;
const adminTotpSecret = process.env.ADMIN_TOTP_SECRET || '';
const googleClientId = process.env.GOOGLE_CLIENT_ID
  || '498799229102-rdue5leuljhkcu6lj9r6iqlk792en8hh.apps.googleusercontent.com';

const requiredEnvironment = ['DB_HOST', 'DB_USER', 'DB_PASSWORD', 'DB_NAME', 'JWT_SECRET', 'ADMIN_PASSWORD'];
const missingEnvironment = requiredEnvironment.filter((key) => !process.env[key]);
if (missingEnvironment.length) {
  throw new Error(`Eksik ortam değişkenleri: ${missingEnvironment.join(', ')}`);
}
if (Buffer.byteLength(process.env.JWT_SECRET, 'utf8') < 32) {
  throw new Error('JWT_SECRET en az 32 karakter olmalıdır.');
}
if (Buffer.byteLength(process.env.ADMIN_PASSWORD, 'utf8') < 16 || Buffer.byteLength(process.env.ADMIN_PASSWORD, 'utf8') > 128) {
  throw new Error('ADMIN_PASSWORD 16 ile 128 bayt arasında olmalıdır.');
}
if (process.env.NODE_ENV === 'production') {
  if (!process.env.APP_ORIGIN) throw new Error('Üretim ortamında APP_ORIGIN tanımlanmalıdır.');
  const appOriginUrl = new URL(process.env.APP_ORIGIN);
  if (appOriginUrl.protocol !== 'https:') throw new Error('Üretim ortamında APP_ORIGIN HTTPS olmalıdır.');
  if (appOriginUrl.pathname !== '/' || appOriginUrl.search || appOriginUrl.hash) throw new Error('APP_ORIGIN yalnızca HTTPS kök adresi olmalıdır.');
  if (process.env.DB_SSL !== 'true') throw new Error('Üretim ortamında veritabanı TLS bağlantısı için DB_SSL=true olmalıdır.');
  if (Buffer.byteLength(process.env.JWT_SECRET, 'utf8') < 64) throw new Error('Üretimde JWT_SECRET en az 64 baytlık rastgele bir sır olmalıdır.');
  if (!process.env.ADMIN_JWT_SECRET || Buffer.byteLength(process.env.ADMIN_JWT_SECRET, 'utf8') < 64) throw new Error('Üretimde bağımsız, en az 64 baytlık ADMIN_JWT_SECRET tanımlanmalıdır.');
  if (Buffer.byteLength(process.env.ADMIN_PASSWORD, 'utf8') < 24) throw new Error('Üretimde ADMIN_PASSWORD en az 24 bayt olmalıdır.');
  if (!adminTotpSecret) throw new Error('Üretimde superadmin için ADMIN_TOTP_SECRET zorunludur.');
  if (process.env.RATE_LIMIT_REDIS_REQUIRED !== 'true' || !process.env.REDIS_URL) throw new Error('Üretimde dağıtık hız sınırı için RATE_LIMIT_REDIS_REQUIRED=true ve REDIS_URL zorunludur.');
  if (!process.env.REDIS_URL.startsWith('rediss://')) throw new Error('Üretimde Redis bağlantısı TLS kullanmalı (rediss://).');
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM) throw new Error('Üretim ortamında e-posta doğrulama ve parola yenileme için RESEND_API_KEY ve EMAIL_FROM tanımlanmalıdır.');
}
if (process.env.DB_SSL && !['true', 'false'].includes(process.env.DB_SSL)) throw new Error('DB_SSL true veya false olmalıdır.');
if (process.env.RATE_LIMIT_REDIS_REQUIRED && !['true', 'false'].includes(process.env.RATE_LIMIT_REDIS_REQUIRED)) throw new Error('RATE_LIMIT_REDIS_REQUIRED true veya false olmalıdır.');
const connectionLimit = Number.parseInt(process.env.DB_CONNECTION_LIMIT || '10', 10);
if (!Number.isInteger(connectionLimit) || connectionLimit < 1 || connectionLimit > 100) {
  throw new Error('DB_CONNECTION_LIMIT 1 ile 100 arasında bir sayı olmalıdır.');
}
const trustProxyHops = Number.parseInt(process.env.TRUST_PROXY_HOPS || '0', 10);
if (!Number.isInteger(trustProxyHops) || trustProxyHops < 0 || trustProxyHops > 5) {
  throw new Error('TRUST_PROXY_HOPS 0 ile 5 arasında tam sayı olmalıdır.');
}
app.set('trust proxy', trustProxyHops);

if (adminTotpSecret && decodeBase32Secret(adminTotpSecret).length < 20) {
  throw new Error('ADMIN_TOTP_SECRET en az 20 baytlık Base32 sır olmalıdır.');
}

const db = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit,
  queueLimit: 0,
  charset: 'utf8mb4',
  dateStrings: false,
  ssl: process.env.DB_SSL === 'true'
    ? { rejectUnauthorized: true, ...(process.env.DB_SSL_CA ? { ca: fs.readFileSync(path.resolve(process.env.DB_SSL_CA)) } : {}) }
    : undefined
}).promise();
const dummyPasswordHash = bcrypt.hashSync(crypto.randomBytes(32).toString('hex'), 12);
const redisClient = process.env.REDIS_URL ? createClient({ url: process.env.REDIS_URL }) : null;
if (redisClient) redisClient.on('error', (error) => console.error('Redis bağlantı hatası:', error?.code || error?.name || 'unknown-error'));

function rateLimitStore(prefix) {
  if (!redisClient) return undefined;
  return new RedisStore({
    prefix,
    sendCommand: (...args) => redisClient.sendCommand(args)
  });
}
const rateLimitStoreOption = (prefix) => redisClient ? { store: rateLimitStore(prefix) } : {};

app.disable('x-powered-by');
app.use((req, res, next) => {
  res.locals.cspNonce = crypto.randomBytes(18).toString('base64');
  next();
});
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", (req, res) => `'nonce-${res.locals.cspNonce}'`, 'https://accounts.google.com', 'https://www.gstatic.com'],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
      imgSrc: ["'self'", 'data:', 'blob:', 'https://*.googleusercontent.com'],
      connectSrc: ["'self'", 'https://accounts.google.com', 'https://oauth2.googleapis.com'],
      frameSrc: ["'self'", 'https://accounts.google.com'],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      upgradeInsecureRequests: process.env.NODE_ENV === 'production' ? [] : null
    }
  },
  crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' }
}));
app.use(express.json({ limit: '10kb' }));

function cookieOku(req, name) {
  const cookies = String(req.headers.cookie || '').split(';');
  const entry = cookies.map((item) => item.trim()).find((item) => item.startsWith(`${name}=`));
  if (!entry) return '';
  try { return decodeURIComponent(entry.slice(name.length + 1)); } catch { return ''; }
}

function decodeBase32Secret(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const input = String(secret).replace(/[\s=-]/g, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const character of input) {
    const digit = alphabet.indexOf(character);
    if (digit < 0) throw new Error('ADMIN_TOTP_SECRET geçerli Base32 olmalıdır.');
    value = (value << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
      value &= (1 << bits) - 1;
    }
  }
  return Buffer.from(bytes);
}

function totpEslestirilenAdim(code, key, now = Date.now()) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
  const currentStep = Math.floor(now / 30_000);
  for (const step of [currentStep, currentStep - 1, currentStep + 1]) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const digest = crypto.createHmac('sha1', key).update(counter).digest();
    const offset = digest[digest.length - 1] & 0x0f;
    const binary = (((digest[offset] & 0x7f) << 24)
      | ((digest[offset + 1] & 0xff) << 16)
      | ((digest[offset + 2] & 0xff) << 8)
      | (digest[offset + 3] & 0xff)) >>> 0;
    const expected = Buffer.from(String(binary % 1_000_000).padStart(6, '0'));
    const supplied = Buffer.from(code);
    if (crypto.timingSafeEqual(expected, supplied)) return step;
  }
  return null;
}

async function adminTotpDogrula(code) {
  if (!adminTotpSecret) return !isProduction;
  const step = totpEslestirilenAdim(code, decodeBase32Secret(adminTotpSecret));
  if (step === null) return false;
  if (!redisClient?.isOpen) return !isProduction;
  const replayGuard = await redisClient.set(`sec:admin:totp:${step}`, '1', { EX: 120, NX: true });
  return replayGuard === 'OK';
}

function sessionCookieAyar() {
  return { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/', maxAge: 24 * 60 * 60 * 1000 };
}

function sessionCookieYaz(res, user) {
  res.cookie(sessionCookieName, createToken(user), sessionCookieAyar());
  if (isProduction) res.clearCookie('usta_session', { path: '/' });
}

function sessionCookieSil(res) {
  const options = sessionCookieAyar();
  delete options.maxAge;
  res.clearCookie(sessionCookieName, options);
  if (isProduction) res.clearCookie('usta_session', { path: '/' });
}

function adminCookieSil(res) {
  const options = { httpOnly: true, secure: isProduction, sameSite: 'strict', path: '/' };
  res.clearCookie(adminCookieName, options);
  if (isProduction) res.clearCookie('usta_admin', { path: '/' });
}

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 120,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { hata: 'Çok fazla istek gönderildi. Lütfen biraz sonra tekrar deneyin.' },
  ...rateLimitStoreOption('lim:api:')
});
let authLimiterIndex = 0;
const authLimiter = () => rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { hata: 'Bu işlem için çok fazla deneme yapıldı. 15 dakika sonra tekrar deneyin.' },
  ...(redisClient ? { store: rateLimitStore(`lim:auth:${++authLimiterIndex}:`) } : {})
});
const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 120,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { hata: 'Çok fazla yönetici isteği gönderildi. Bir süre sonra tekrar deneyin.' },
  ...rateLimitStoreOption('lim:admin:')
});
const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { hata: 'Çok fazla yönetici girişi denendi. 15 dakika sonra tekrar deneyin.' },
  ...rateLimitStoreOption('lim:admin-login:')
});
const passwordResetLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 3,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { hata: 'Çok fazla parola yenileme isteği gönderildi. Daha sonra tekrar deneyin.' },
  ...rateLimitStoreOption('lim:password-reset:')
});
const mediaLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { hata: 'Çok fazla görsel işlemi yapıldı. Daha sonra tekrar deneyin.' },
  ...rateLimitStoreOption('lim:portfolio:')
});
const reviewLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { hata: 'Çok fazla değerlendirme denemesi yapıldı. Daha sonra tekrar deneyin.' },
  ...rateLimitStoreOption('lim:reviews:')
});
app.use('/api', apiLimiter);
// Each endpoint gets its own counter so registration does not consume the user's
// separate email-verification or login attempt allowance.
app.use('/api/kayit', authLimiter());
app.use('/api/giris', authLimiter());
app.use('/api/giris-google', authLimiter());
app.use('/api/hesap-turu-degistir', authLimiter());
app.use('/api/sifremi-unuttum', passwordResetLimiter);
app.use('/api/sifre-sifirla', authLimiter());
app.use('/api/email-dogrula', authLimiter());
app.use('/api/admin', adminLimiter);
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  const origin = req.get('origin');
  if (!origin) {
    if (isProduction) return res.status(403).json({ hata: 'İstek kaynağı doğrulanamadı.' });
    return next();
  }
  let originUrl;
  try { originUrl = new URL(origin); } catch { return res.status(403).json({ hata: 'İstek kaynağı kabul edilmedi.' }); }
  const expectedOrigin = process.env.APP_ORIGIN;
  if (expectedOrigin) {
    if (originUrl.origin !== new URL(expectedOrigin).origin) return res.status(403).json({ hata: 'İstek kaynağı kabul edilmedi.' });
  } else if (originUrl.host !== req.get('host')) {
    return res.status(403).json({ hata: 'İstek kaynağı kabul edilmedi.' });
  }
  if (req.get('sec-fetch-site') === 'cross-site') return res.status(403).json({ hata: 'Siteler arası istek kabul edilmedi.' });
  return next();
});

const cleanText = (value, maxLength) => typeof value === 'string' ? value.trim().slice(0, maxLength) : '';
const isEmail = (value) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value) && value.length <= 254;
const parseId = (value) => {
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
};
const validRole = (role) => allowedRoles.has(role);
const escapeEmailHtml = (value) => String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
const developmentMailCaptureEnabled = process.env.NODE_ENV !== 'production' && process.env.DEV_EMAIL_CAPTURE === 'true';
const developmentMailbox = [];
const emailServisiHazir = () => developmentMailCaptureEnabled || Boolean(process.env.RESEND_API_KEY && process.env.EMAIL_FROM && process.env.APP_ORIGIN);
async function emailGonder({ to, subject, text, html }) {
  if (developmentMailCaptureEnabled) {
    developmentMailbox.unshift({ to, subject, text, createdAt: new Date().toISOString() });
    if (developmentMailbox.length > 25) developmentMailbox.length = 25;
    return true;
  }
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM || !process.env.APP_ORIGIN) return false;
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: process.env.EMAIL_FROM, to: [to], subject, text, html }),
    signal: AbortSignal.timeout(8000)
  });
  return response.ok;
}

async function dogrulamaEpostasiGonder(user) {
  const [recent] = await db.query(
    'SELECT id FROM eposta_dogrulama_tokenlari WHERE eposta = ? AND olusturulma > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE) LIMIT 1',
    [user.eposta]
  );
  if (recent.length && !developmentMailCaptureEnabled) return true;
  await db.query('DELETE FROM eposta_dogrulama_tokenlari WHERE sona_erme <= UTC_TIMESTAMP()');
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  await db.query('DELETE FROM eposta_dogrulama_tokenlari WHERE eposta = ?', [user.eposta]);
  await db.query(
    `INSERT INTO eposta_dogrulama_tokenlari (eposta, token_hash, sona_erme, olusturulma)
     VALUES (?, ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 MINUTE), UTC_TIMESTAMP())`,
    [user.eposta, tokenHash]
  );
  const verificationUrl = new URL('/email-dogrula.html', process.env.APP_ORIGIN);
  verificationUrl.searchParams.set('token', rawToken);
  const safeName = escapeEmailHtml(user.ad_soyad || '');
  const sent = await emailGonder({
    to: user.eposta,
    subject: 'Ustaarı e-posta adresinizi doğrulayın',
    text: `Merhaba ${user.ad_soyad || ''}, hesabınızı etkinleştirmek için bağlantıyı 30 dakika içinde açın: ${verificationUrl.href}`,
    html: `<p>Merhaba ${safeName},</p><p>Ustaarı hesabınızı etkinleştirmek için e-posta adresinizi doğrulayın:</p><p><a href="${escapeEmailHtml(verificationUrl.href)}">E-posta adresimi doğrula</a></p><p>Bağlantı 30 dakika sonra geçersiz olur.</p>`
  });
  if (!sent) await db.query('DELETE FROM eposta_dogrulama_tokenlari WHERE token_hash = ?', [tokenHash]);
  return sent;
}
const createToken = (user) => jwt.sign(
  { id: user.id, rol: user.rol, sv: Number(user.session_version || 0) },
  process.env.JWT_SECRET,
  { algorithm: 'HS256', expiresIn: '24h', issuer: 'ustaari-api', audience: 'ustaari-web' }
);
const publicUser = (user) => ({
  id: user.id,
  ad_soyad: user.ad_soyad,
  eposta: user.eposta,
  rol: user.rol,
  telefon: user.telefon || null,
  bolge: user.bolge || null,
  adres: user.adres || null
});
const sendDatabaseError = (res, error, message) => {
  if (error?.code === 'ER_DUP_ENTRY') {
    return res.status(409).json({ hata: 'Bu e-posta adresi zaten kullanılıyor.' });
  }
  if (['ER_BAD_FIELD_ERROR', 'ER_NO_SUCH_TABLE'].includes(error?.code)) {
    console.error(message, error.code);
    return res.status(503).json({ hata: 'Veritabanı güncellemesi eksik. migrations/001-security-and-password-reset.sql dosyasını veritabanınıza bir kez uygulayın.' });
  }
  console.error(message, error?.code || error?.name || 'unknown-error');
  return res.status(500).json({ hata: message });
};

function yetkiKontrol(req, res, next) {
  const token = cookieOku(req, sessionCookieName);
  if (!token) {
    return res.status(401).json({ hata: 'Giriş yapmanız gerekiyor.' });
  }
  try {
    const claims = jwt.verify(token, process.env.JWT_SECRET, {
      algorithms: ['HS256'],
      issuer: 'ustaari-api',
      audience: 'ustaari-web'
    });
    db.query('SELECT id, rol, session_version FROM kullanicilar WHERE id = ? LIMIT 1', [claims.id])
      .then(([users]) => {
        const user = users[0];
        if (!user || Number(user.session_version || 0) !== Number(claims.sv || 0) || user.rol !== claims.rol) {
          sessionCookieSil(res);
          return res.status(401).json({ hata: 'Oturum geçersiz veya sona ermiş.' });
        }
        req.kullanici = { id: user.id, rol: user.rol };
        return next();
      })
      .catch((error) => {
        console.error('Oturum doğrulanırken veritabanı hatası:', error?.code || 'unknown-error');
        return res.status(503).json({ hata: 'Oturum doğrulanamadı. Lütfen tekrar deneyin.' });
      });
  } catch {
    return res.status(401).json({ hata: 'Oturum geçersiz veya süresi dolmuş.' });
  }
}

function rolKontrol(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.kullanici?.rol)) {
      return res.status(403).json({ hata: 'Bu işlem için yetkiniz yok.' });
    }
    return next();
  };
}

function adminKontrol(req, res, next) {
  const token = cookieOku(req, adminCookieName);
  if (!token) return res.status(401).json({ hata: 'Yönetici girişi gerekli.' });
  try {
    req.admin = jwt.verify(token, adminJwtSecret, { algorithms: ['HS256'], issuer: 'ustaari-admin', audience: 'ustaari-admin-web' });
    const currentPasswordVersion = crypto.createHash('sha256').update(process.env.ADMIN_PASSWORD).digest('hex');
    if (req.admin.scope !== 'admin' || req.admin.apv !== currentPasswordVersion) throw new Error('Admin credentials changed');
    return next();
  } catch {
    return res.status(401).json({ hata: 'Yönetici oturumu geçersiz veya süresi dolmuş.' });
  }
}

app.get('/', (req, res) => res.redirect(302, '/hizmetler.html'));
// Keep the storefront as the public landing page; the account form has its own URL.
app.get('/index.html', (req, res) => res.redirect(302, '/hizmetler.html'));
app.get('/sw.js', (req, res) => {
  res.sendFile(path.join(__dirname, 'sw.js'), {
    headers: { 'Service-Worker-Allowed': '/', 'Cache-Control': 'no-cache' }
  });
});
app.get('/app.py', (req, res) => res.sendStatus(404));
app.get(/\.html$/, async (req, res, next) => {
  let requestedPath;
  try { requestedPath = decodeURIComponent(req.path.slice(1)); } catch { return res.sendStatus(400); }
  if (requestedPath === 'giris.html') requestedPath = 'index.html';
  const htmlPath = path.resolve(publicDir, requestedPath);
  if (!htmlPath.startsWith(`${publicDir}${path.sep}`) || path.extname(htmlPath).toLowerCase() !== '.html') return res.sendStatus(404);
  try {
    let html = await require('node:fs/promises').readFile(htmlPath, 'utf8');
    const nonce = res.locals.cspNonce;
    html = html.replace(/<script\b/gi, `<script nonce="${nonce}"`);
    res.set('Content-Type', 'text/html; charset=utf-8');
    // Each page gets a fresh CSP nonce. Never cache HTML responses or nonce reuse defeats CSP.
    res.set('Cache-Control', 'no-store');
    return res.send(html);
  } catch (error) {
    if (error?.code === 'ENOENT') return next();
    return next(error);
  }
});
app.use(express.static(publicDir, { extensions: ['html'], index: 'index.html' }));

app.post('/api/admin/giris', adminLoginLimiter, async (req, res) => {
  const supplied = typeof req.body?.password === 'string' ? req.body.password : '';
  const expectedBuffer = Buffer.from(process.env.ADMIN_PASSWORD);
  const suppliedBuffer = Buffer.from(supplied);
  const passwordMatches = suppliedBuffer.length === expectedBuffer.length && crypto.timingSafeEqual(suppliedBuffer, expectedBuffer);
  const codeMatches = await adminTotpDogrula(typeof req.body?.code === 'string' ? req.body.code : '');
  if (!passwordMatches || !codeMatches) return res.status(401).json({ hata: 'Yönetici parolası veya doğrulama kodu hatalı.' });
  const adminToken = jwt.sign({ scope: 'admin', apv: crypto.createHash('sha256').update(process.env.ADMIN_PASSWORD).digest('hex') }, adminJwtSecret, {
    algorithm: 'HS256', expiresIn: '8h', issuer: 'ustaari-admin', audience: 'ustaari-admin-web'
  });
  if (isProduction) res.clearCookie('usta_admin', { path: '/' });
  res.cookie(adminCookieName, adminToken, { httpOnly: true, secure: isProduction, sameSite: 'strict', path: '/', maxAge: 8 * 60 * 60 * 1000 });
  return res.json({ mesaj: 'Yönetici girişi başarılı.' });
});

app.post('/api/cikis', (req, res) => {
  sessionCookieSil(res);
  adminCookieSil(res);
  return res.json({ mesaj: 'Oturum kapatıldı.' });
});

app.get('/api/oturum', yetkiKontrol, async (req, res) => {
  try {
    const [users] = await db.query(
      'SELECT id, ad_soyad, eposta, rol, telefon, bolge, adres FROM kullanicilar WHERE id = ? LIMIT 1',
      [req.kullanici.id]
    );
    if (!users.length) { sessionCookieSil(res); return res.status(401).json({ hata: 'Oturum sahibi bulunamadı.' }); }
    return res.json({ kullanici: publicUser(users[0]) });
  } catch (error) {
    return sendDatabaseError(res, error, 'Oturum doğrulanırken hata oluştu.');
  }
});

app.get('/api/saglik', async (req, res) => {
  try {
    await db.query('SELECT 1');
    res.json({ durum: 'ok' });
  } catch (error) {
    console.error('Sağlık kontrolünde veritabanı hatası:', error?.code || 'unknown-error');
    res.status(503).json({ durum: 'veritabanı-bağlantısı-yok' });
  }
});

function gelistirmeKutusuYerelIstek(req) {
  return developmentMailCaptureEnabled && ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);
}
app.get('/api/dev-mailbox', (req, res) => {
  if (!gelistirmeKutusuYerelIstek(req)) return res.sendStatus(404);
  res.set('Cache-Control', 'no-store');
  return res.json({ messages: developmentMailbox });
});
app.delete('/api/dev-mailbox', (req, res) => {
  if (!gelistirmeKutusuYerelIstek(req)) return res.sendStatus(404);
  developmentMailbox.length = 0;
  return res.json({ mesaj: 'Yerel test gelen kutusu temizlendi.' });
});

app.post('/api/kayit', async (req, res) => {
  const adSoyad = cleanText(req.body?.ad_soyad, 120);
  const eposta = cleanText(req.body?.eposta, 254).toLowerCase();
  const sifre = typeof req.body?.sifre === 'string' ? req.body.sifre : '';
  const rol = req.body?.rol || 'Müşteri';

  if (adSoyad.length < 2 || !isEmail(eposta) || sifre.length < 15 || Buffer.byteLength(sifre, 'utf8') > 72 || !validRole(rol)) {
    return res.status(400).json({ hata: 'Ad soyad, geçerli e-posta ve en az 15 karakterli (en fazla 72 bayt) parola girin.' });
  }
  try {
    const [existingUsers] = await db.query('SELECT id, ad_soyad, eposta, eposta_dogrulandi FROM kullanicilar WHERE eposta = ? LIMIT 1', [eposta]);
    if (existingUsers.length && Number(existingUsers[0].eposta_dogrulandi) !== 1) {
      if (!emailServisiHazir()) return res.status(503).json({ hata: 'Doğrulama e-postası için e-posta hizmeti yapılandırılmalıdır.' });
      try {
        const sent = await dogrulamaEpostasiGonder(existingUsers[0]);
        return sent
          ? res.status(202).json({ mesaj: developmentMailCaptureEnabled ? 'Doğrulama bağlantısı yerel test gelen kutusuna eklendi: /dev-mailbox.html' : 'Doğrulama bağlantısı e-posta adresinize gönderildi veya son 10 dakika içinde gönderilen bağlantı hâlâ geçerlidir.' })
          : res.status(503).json({ hata: 'Doğrulama e-postası gönderilemedi. Daha sonra tekrar deneyin.' });
      } catch {
        return res.status(503).json({ hata: 'Doğrulama e-postası gönderilemedi. Daha sonra tekrar deneyin.' });
      }
    }
    if (existingUsers.length) return res.status(409).json({ hata: 'Bu e-posta adresi zaten kullanılıyor.' });
    if (!emailServisiHazir()) return res.status(503).json({ hata: 'Yeni hesap açmak için e-posta doğrulama hizmeti yapılandırılmalıdır. Google ile giriş yapabilirsiniz.' });
    const hash = await bcrypt.hash(sifre, 12);
    const [result] = await db.query(
      'INSERT INTO kullanicilar (ad_soyad, eposta, sifre_hash, rol, eposta_dogrulandi) VALUES (?, ?, ?, ?, 0)',
      [adSoyad, eposta, hash, rol]
    );
    const sent = await dogrulamaEpostasiGonder({ ad_soyad: adSoyad, eposta });
    if (!sent) {
      await db.query('DELETE FROM eposta_dogrulama_tokenlari WHERE eposta = ?', [eposta]);
      await db.query('DELETE FROM kullanicilar WHERE id = ? AND eposta_dogrulandi = 0', [result.insertId]);
      return res.status(503).json({ hata: 'Doğrulama e-postası gönderilemedi. Hesap oluşturulmadı; daha sonra tekrar deneyin.' });
    }
    return res.status(201).json({ mesaj: developmentMailCaptureEnabled ? 'Hesap oluşturuldu. Girişten önce yerel test gelen kutusundaki doğrulama bağlantısını açın: /dev-mailbox.html' : 'Hesap oluşturuldu. Giriş yapmadan önce e-posta adresinizi doğrulayın.' });
  } catch (error) {
    return sendDatabaseError(res, error, 'Kayıt işlemi sırasında sunucu hatası oluştu.');
  }
});

app.post('/api/giris', async (req, res) => {
  const eposta = cleanText(req.body?.eposta, 254).toLowerCase();
  const sifre = typeof req.body?.sifre === 'string' ? req.body.sifre : '';
  if (!isEmail(eposta) || !sifre || Buffer.byteLength(sifre, 'utf8') > 72) {
    return res.status(400).json({ hata: 'Geçerli e-posta adresi ve şifre girin.' });
  }
  try {
    const [users] = await db.query(
      'SELECT id, ad_soyad, eposta, sifre_hash, rol, telefon, bolge, adres, session_version, eposta_dogrulandi FROM kullanicilar WHERE eposta = ? LIMIT 1',
      [eposta]
    );
    const user = users[0];
    const passwordMatches = await bcrypt.compare(sifre, user?.sifre_hash || dummyPasswordHash);
    if (!user || !passwordMatches) {
      return res.status(401).json({ hata: 'E-posta veya şifre hatalı.' });
    }
    if (Number(user.eposta_dogrulandi) !== 1) {
      return res.status(401).json({ hata: 'E-posta veya şifre hatalı ya da hesap doğrulanmamış. Doğrulama bağlantısı için kayıt formunu tekrar gönderin.' });
    }
    if (!validRole(user.rol)) return res.status(403).json({ hata: 'Hesap türü geçersiz. Destek ekibiyle iletişime geçin.' });
    sessionCookieYaz(res, user);
    return res.json({ mesaj: 'Giriş başarılı.', kullanici: publicUser(user) });
  } catch (error) {
    return sendDatabaseError(res, error, 'Giriş sırasında sunucu hatası oluştu.');
  }
});

app.post('/api/hesap-turu-degistir', yetkiKontrol, async (req, res) => {
  const rol = req.body?.rol;
  if (!validRole(rol)) return res.status(400).json({ hata: 'Geçerli bir hesap türü seçin.' });
  try {
    const [currentUsers] = await db.query(
      'SELECT id, ad_soyad, eposta, rol, telefon, bolge, adres, session_version, eposta_dogrulandi FROM kullanicilar WHERE id = ? LIMIT 1',
      [req.kullanici.id]
    );
    if (!currentUsers.length) {
      sessionCookieSil(res);
      return res.status(401).json({ hata: 'Hesap bulunamadı. Yeniden giriş yapın.' });
    }
    let user = currentUsers[0];
    if (user.rol !== rol) {
      await db.query(
        'UPDATE kullanicilar SET rol = ?, session_version = session_version + 1 WHERE id = ?',
        [rol, user.id]
      );
      user = { ...user, rol, session_version: Number(user.session_version || 0) + 1 };
    }
    sessionCookieYaz(res, user);
    return res.json({ mesaj: `Hesap türünüz ${rol} olarak ayarlandı.`, kullanici: publicUser(user) });
  } catch (error) {
    return sendDatabaseError(res, error, 'Hesap türü güncellenirken hata oluştu.');
  }
});

app.post('/api/sifremi-unuttum', async (req, res) => {
  const eposta = cleanText(req.body?.eposta, 254).toLowerCase();
  const genericResponse = { mesaj: developmentMailCaptureEnabled
    ? 'Adres sistemde kayıtlıysa parola yenileme bağlantısı hazırlanır. Yerel test iletilerini /dev-mailbox.html sayfasında görebilirsiniz.'
    : 'Adres sistemde kayıtlıysa, parola yenileme bağlantısı e-posta ile gönderilecektir.' };
  if (!isEmail(eposta)) return res.status(200).json(genericResponse);
  if (!emailServisiHazir()) {
    return res.status(503).json({ hata: 'E-posta gönderimi ayarlanmamış. Yerel geliştirmede DEV_EMAIL_CAPTURE=true yapın; canlı ortamda RESEND_API_KEY, EMAIL_FROM ve APP_ORIGIN değerlerini tanımlayın.' });
  }

  let tokenHash;
  try {
    await db.query('DELETE FROM sifre_sifirlama_tokenlari WHERE sona_erme <= UTC_TIMESTAMP()');
    const [recent] = await db.query(
      'SELECT id FROM sifre_sifirlama_tokenlari WHERE eposta = ? AND olusturulma > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE) LIMIT 1',
      [eposta]
    );
    if (recent.length && !developmentMailCaptureEnabled) return res.status(200).json(genericResponse);

    const [users] = await db.query('SELECT ad_soyad, eposta FROM kullanicilar WHERE eposta = ? AND eposta_dogrulandi = 1 LIMIT 1', [eposta]);
    if (!users.length) return res.status(200).json(genericResponse);

    const rawToken = crypto.randomBytes(32).toString('hex');
    tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    await db.query('DELETE FROM sifre_sifirlama_tokenlari WHERE eposta = ?', [eposta]);
    await db.query(
      `INSERT INTO sifre_sifirlama_tokenlari (eposta, token_hash, sona_erme, olusturulma)
       VALUES (?, ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 MINUTE), UTC_TIMESTAMP())`,
      [eposta, tokenHash]
    );

    const resetUrl = new URL('/sifre-yenile.html', process.env.APP_ORIGIN);
    resetUrl.searchParams.set('token', rawToken);
    const name = escapeEmailHtml(users[0].ad_soyad || '');
    const sent = await emailGonder({
      to: users[0].eposta,
      subject: 'Ustaarı parola yenileme bağlantısı',
      text: `Merhaba ${users[0].ad_soyad || ''}, parola yenilemek için şu bağlantıyı 30 dakika içinde açın: ${resetUrl.href}. Bu isteği siz yapmadıysanız bu e-postayı yok sayabilirsiniz.`,
      html: `<p>Merhaba ${name},</p><p>Parolanızı yenilemek için aşağıdaki bağlantıyı 30 dakika içinde kullanın:</p><p><a href="${escapeEmailHtml(resetUrl.href)}">Parolamı yenile</a></p><p>Bu isteği siz yapmadıysanız bu e-postayı yok sayabilirsiniz.</p>`
    });
    if (!sent) {
      await db.query('DELETE FROM sifre_sifirlama_tokenlari WHERE token_hash = ?', [tokenHash]);
      console.error('Parola yenileme e-postası gönderilemedi.');
      return res.status(200).json(genericResponse);
    }
    return res.status(200).json(genericResponse);
  } catch (error) {
    if (tokenHash) await db.query('DELETE FROM sifre_sifirlama_tokenlari WHERE token_hash = ?', [tokenHash]).catch(() => {});
    if (error?.name === 'TimeoutError' || error?.name === 'AbortError') {
      console.error('Parola yenileme e-postası zaman aşımına uğradı.');
      return res.status(200).json(genericResponse);
    }
    return sendDatabaseError(res, error, 'Parola yenileme isteği işlenemedi.');
  }
});

app.post('/api/sifre-sifirla', async (req, res) => {
  const rawToken = typeof req.body?.token === 'string' ? req.body.token : '';
  const newPassword = typeof req.body?.sifre === 'string' ? req.body.sifre : '';
  if (!/^[a-f0-9]{64}$/i.test(rawToken) || newPassword.length < 15 || Buffer.byteLength(newPassword, 'utf8') > 72) {
    return res.status(400).json({ hata: 'Geçerli bağlantı ve en az 15 karakterli, 72 baytı aşmayan parola girin.' });
  }

  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  let connection;
  try {
    connection = await db.getConnection();
    await connection.beginTransaction();
    const [tokens] = await connection.query(
      `SELECT eposta FROM sifre_sifirlama_tokenlari
       WHERE token_hash = ? AND sona_erme > UTC_TIMESTAMP() LIMIT 1 FOR UPDATE`,
      [tokenHash]
    );
    if (!tokens.length) {
      await connection.rollback();
      return res.status(400).json({ hata: 'Parola yenileme bağlantısı geçersiz veya süresi dolmuş.' });
    }
    const passwordHash = await bcrypt.hash(newPassword, 12);
    const [updated] = await connection.query(
      'UPDATE kullanicilar SET sifre_hash = ?, session_version = session_version + 1 WHERE eposta = ?',
      [passwordHash, tokens[0].eposta]
    );
    if (!updated.affectedRows) {
      await connection.rollback();
      return res.status(400).json({ hata: 'Bu hesap artık mevcut değil.' });
    }
    await connection.query('DELETE FROM sifre_sifirlama_tokenlari WHERE eposta = ?', [tokens[0].eposta]);
    await connection.commit();
    sessionCookieSil(res);
    return res.json({ mesaj: 'Parolanız yenilendi. Yeni parolanızla giriş yapabilirsiniz.' });
  } catch (error) {
    if (connection) await connection.rollback().catch(() => {});
    return sendDatabaseError(res, error, 'Parola yenilenirken sunucu hatası oluştu.');
  } finally {
    if (connection) connection.release();
  }
});

app.post('/api/email-dogrula', async (req, res) => {
  const rawToken = typeof req.body?.token === 'string' ? req.body.token : '';
  if (!/^[a-f0-9]{64}$/i.test(rawToken)) return res.status(400).json({ hata: 'E-posta doğrulama bağlantısı geçersiz veya süresi dolmuş.' });
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  let connection;
  try {
    connection = await db.getConnection();
    await connection.beginTransaction();
    const [tokens] = await connection.query(
      `SELECT eposta FROM eposta_dogrulama_tokenlari
       WHERE token_hash = ? AND sona_erme > UTC_TIMESTAMP() LIMIT 1 FOR UPDATE`,
      [tokenHash]
    );
    if (!tokens.length) {
      await connection.rollback();
      return res.status(400).json({ hata: 'E-posta doğrulama bağlantısı geçersiz veya süresi dolmuş.' });
    }
    const [updated] = await connection.query('UPDATE kullanicilar SET eposta_dogrulandi = 1 WHERE eposta = ?', [tokens[0].eposta]);
    if (!updated.affectedRows) {
      await connection.rollback();
      return res.status(400).json({ hata: 'Bu hesaba ait e-posta doğrulama isteği bulunamadı.' });
    }
    await connection.query('DELETE FROM eposta_dogrulama_tokenlari WHERE eposta = ?', [tokens[0].eposta]);
    await connection.commit();
    return res.json({ mesaj: 'E-posta adresiniz doğrulandı. Şimdi giriş yapabilirsiniz.' });
  } catch (error) {
    if (connection) await connection.rollback().catch(() => {});
    return sendDatabaseError(res, error, 'E-posta doğrulama işlemi tamamlanamadı.');
  } finally {
    if (connection) connection.release();
  }
});

app.post('/api/giris-google', async (req, res) => {
  const credential = typeof req.body?.credential === 'string' ? req.body.credential : '';
  const requestedRole = req.body?.rol || 'Müşteri';
  if (!credential || credential.length > 10000 || !validRole(requestedRole)) {
    return res.status(400).json({ hata: 'Google kimlik bilgisi veya hesap türü geçersiz.' });
  }
  try {
    const verifyUrl = new URL('https://oauth2.googleapis.com/tokeninfo');
    verifyUrl.searchParams.set('id_token', credential);
    const googleResponse = await fetch(verifyUrl, { signal: AbortSignal.timeout(6000) });
    if (!googleResponse.ok) return res.status(401).json({ hata: 'Google hesabı doğrulanamadı.' });
    const claims = await googleResponse.json();
    if (claims.aud !== googleClientId || claims.email_verified !== 'true' || !isEmail(claims.email || '')) {
      return res.status(401).json({ hata: 'Google hesabı doğrulanamadı.' });
    }

    const eposta = claims.email.toLowerCase();
    const [users] = await db.query(
      'SELECT id, ad_soyad, eposta, rol, telefon, bolge, adres, session_version, eposta_dogrulandi FROM kullanicilar WHERE eposta = ? LIMIT 1',
      [eposta]
    );
    let user = users[0];
    if (!user) {
      const adSoyad = cleanText(claims.name || eposta.split('@')[0], 120);
      const randomPassword = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 12);
      const [insert] = await db.query(
        'INSERT INTO kullanicilar (ad_soyad, eposta, sifre_hash, rol, eposta_dogrulandi) VALUES (?, ?, ?, ?, 1)',
        [adSoyad, eposta, randomPassword, requestedRole]
      );
      user = { id: insert.insertId, ad_soyad: adSoyad, eposta, rol: requestedRole, session_version: 0, eposta_dogrulandi: 1 };
    } else if (Number(user.eposta_dogrulandi) !== 1) {
      // A verified Google identity proves control of this address; rotate any password set before verification.
      const randomPassword = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 12);
      await db.query(
        'UPDATE kullanicilar SET eposta_dogrulandi = 1, sifre_hash = ?, session_version = session_version + 1 WHERE id = ?',
        [randomPassword, user.id]
      );
      user.eposta_dogrulandi = 1;
      user.session_version = Number(user.session_version || 0) + 1;
    }
    if (!validRole(user.rol)) return res.status(403).json({ hata: 'Hesap türü geçersiz.' });
    sessionCookieYaz(res, user);
    return res.json({ mesaj: 'Google ile giriş başarılı.', kullanici: publicUser(user) });
  } catch (error) {
    if (error?.name === 'TimeoutError' || error?.name === 'AbortError') {
      return res.status(504).json({ hata: 'Google doğrulaması zaman aşımına uğradı.' });
    }
    return sendDatabaseError(res, error, 'Google ile giriş sırasında sunucu hatası oluştu.');
  }
});

app.put('/api/profil-guncelle', yetkiKontrol, async (req, res) => {
  const adSoyad = cleanText(req.body?.ad_soyad, 120);
  const eposta = cleanText(req.body?.eposta, 254).toLowerCase();
  const telefon = cleanText(req.body?.telefon, 20) || null;
  const bolge = cleanText(req.body?.bolge, 80) || null;
  const adres = cleanText(req.body?.adres, 255) || null;
  if (adSoyad.length < 2 || !isEmail(eposta) || (telefon && !/^05\d{9}$/.test(telefon))) {
    return res.status(400).json({ hata: 'Ad soyad ve geçerli e-posta adresi zorunludur.' });
  }
  try {
    const [currentUsers] = await db.query('SELECT eposta, sifre_hash FROM kullanicilar WHERE id = ? LIMIT 1', [req.kullanici.id]);
    const currentUser = currentUsers[0];
    if (!currentUser) return res.status(404).json({ hata: 'Kullanıcı bulunamadı.' });
    if (eposta !== currentUser.eposta) {
      const currentPassword = typeof req.body?.mevcut_sifre === 'string' ? req.body.mevcut_sifre : '';
      if (!currentPassword || Buffer.byteLength(currentPassword, 'utf8') > 72 || !await bcrypt.compare(currentPassword, currentUser.sifre_hash)) {
        return res.status(403).json({ hata: 'E-posta değiştirmek için mevcut şifrenizi doğrulayın.' });
      }
      if (!emailServisiHazir()) return res.status(503).json({ hata: 'E-posta değişikliği için doğrulama e-posta hizmeti yapılandırılmalıdır.' });
      const [emailOwners] = await db.query('SELECT id FROM kullanicilar WHERE eposta = ? AND id <> ? LIMIT 1', [eposta, req.kullanici.id]);
      if (emailOwners.length) return res.status(409).json({ hata: 'Bu e-posta adresi başka bir hesap tarafından kullanılıyor.' });
      await db.query(
        'UPDATE kullanicilar SET ad_soyad = ?, eposta = ?, eposta_dogrulandi = 0, telefon = ?, bolge = ?, adres = ?, session_version = session_version + 1 WHERE id = ?',
        [adSoyad, eposta, telefon, bolge, adres, req.kullanici.id]
      );
      sessionCookieSil(res);
      let verificationSent = false;
      try {
        verificationSent = await dogrulamaEpostasiGonder({ ad_soyad: adSoyad, eposta });
      } catch {
        console.error('E-posta değişikliği doğrulama mesajı gönderilemedi.');
      }
      const mesaj = verificationSent
        ? 'E-posta adresi değiştirildi. Yeni adresi doğruladıktan sonra tekrar giriş yapın.'
        : 'E-posta adresi değiştirildi ancak doğrulama iletisi gönderilemedi. Giriş sayfasından yeni bağlantı isteyin.';
      return res.json({ mesaj, epostaDogrulamaGerekli: true });
    }
    const [result] = await db.query(
      'UPDATE kullanicilar SET ad_soyad = ?, eposta = ?, telefon = ?, bolge = ?, adres = ? WHERE id = ?',
      [adSoyad, eposta, telefon, bolge, adres, req.kullanici.id]
    );
    if (!result.affectedRows) return res.status(404).json({ hata: 'Kullanıcı bulunamadı.' });
    const [users] = await db.query(
      'SELECT id, ad_soyad, eposta, rol, telefon, bolge, adres FROM kullanicilar WHERE id = ? LIMIT 1',
      [req.kullanici.id]
    );
    return res.json({ mesaj: 'Profil güncellendi.', kullanici: publicUser(users[0]) });
  } catch (error) {
    return sendDatabaseError(res, error, 'Profil güncellenirken sunucu hatası oluştu.');
  }
});

app.get('/api/dukkanlar', async (req, res) => {
  const kategori = cleanText(req.query.kategori, 80);
  const arama = cleanText(req.query.arama, 100);
  const ilce = cleanText(req.query.ilce, 80);
  const conditions = [];
  const values = [];
  if (kategori) { conditions.push('d.uzmanlik_alani = ?'); values.push(kategori); }
  if (ilce) { conditions.push('d.adres_ilce = ?'); values.push(ilce); }
  if (arama) {
    conditions.push('(d.dukkan_adi LIKE ? OR d.uzmanlik_alani LIKE ? OR d.aciklama LIKE ?)');
    const pattern = `%${arama}%`;
    values.push(pattern, pattern, pattern);
  }
  const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
  try {
    const [shops] = await db.query(
      `SELECT d.id, d.dukkan_adi, d.uzmanlik_alani, d.adres_ilce, d.aciklama, d.mavi_tik,
              (SELECT ROUND(AVG(v.puan), 1) FROM degerlendirmeler v WHERE v.dukkan_id = d.id AND v.durum = 'Yayinda') AS puan,
              (SELECT COUNT(*) FROM degerlendirmeler v WHERE v.dukkan_id = d.id AND v.durum = 'Yayinda') AS degerlendirme_sayisi
       FROM dukkanlar d ${where} ORDER BY d.mavi_tik DESC, d.dukkan_adi ASC LIMIT 200`,
      values
    );
    return res.json(shops);
  } catch (error) {
    return sendDatabaseError(res, error, 'Dükkanlar listelenirken veritabanı hatası oluştu.');
  }
});

app.get('/api/dukkan/:dukkan_id/degerlendirmeler', async (req, res) => {
  const dukkanId = parseId(req.params.dukkan_id);
  if (!dukkanId) return res.status(400).json({ hata: 'Dükkan numarası geçersiz.' });
  try {
    const [reviews] = await db.query(
      `SELECT v.puan, v.yorum, v.olusturulma_tarihi, LEFT(k.ad_soyad, 1) AS ad_bas_harfi
       FROM degerlendirmeler v INNER JOIN kullanicilar k ON k.id = v.musteri_id
       WHERE v.dukkan_id = ? AND v.durum = 'Yayinda'
       ORDER BY v.olusturulma_tarihi DESC LIMIT 100`,
      [dukkanId]
    );
    return res.json(reviews);
  } catch (error) {
    return sendDatabaseError(res, error, 'Değerlendirmeler yüklenemedi.');
  }
});

app.get('/api/dukkan/:dukkan_id/portfolyo', async (req, res) => {
  const dukkanId = parseId(req.params.dukkan_id);
  if (!dukkanId) return res.status(400).json({ hata: 'Dükkan numarası geçersiz.' });
  try {
    const [items] = await db.query(
      'SELECT id, dosya_adi, aciklama FROM dukkan_portfolyo WHERE dukkan_id = ? ORDER BY id DESC LIMIT 40',
      [dukkanId]
    );
    return res.json(items.map((item) => ({ id: item.id, aciklama: item.aciklama, url: `/media/portfolio/${item.dosya_adi}.webp` })));
  } catch (error) {
    return sendDatabaseError(res, error, 'Portfolyo yüklenemedi. Önce migrations/002-reviews-and-portfolio.sql dosyasını uygulayın.');
  }
});

app.get('/api/dukkanim/portfolyo', yetkiKontrol, rolKontrol('Dükkan Sahibi'), async (req, res) => {
  try {
    const [items] = await db.query(
      `SELECT p.id, p.dosya_adi, p.aciklama FROM dukkan_portfolyo p
       INNER JOIN dukkanlar d ON d.id = p.dukkan_id
       WHERE d.kullanici_id = ? ORDER BY p.id DESC LIMIT 40`,
      [req.kullanici.id]
    );
    return res.json(items.map((item) => ({ id: item.id, aciklama: item.aciklama, url: `/media/portfolio/${item.dosya_adi}.webp` })));
  } catch (error) {
    return sendDatabaseError(res, error, 'Portfolyo yüklenemedi. Önce migrations/002-reviews-and-portfolio.sql dosyasını uygulayın.');
  }
});

app.post('/api/dukkan-portfolyo', mediaLimiter, yetkiKontrol, rolKontrol('Dükkan Sahibi'), express.raw({ type: ['image/jpeg', 'image/png', 'image/webp'], limit: '5mb' }), async (req, res) => {
  let caption = '';
  try { caption = cleanText(decodeURIComponent(req.get('x-image-caption') || ''), 160); }
  catch { return res.status(400).json({ hata: 'Fotoğraf açıklaması geçersiz.' }); }
  if (!Buffer.isBuffer(req.body) || req.body.length < 32) return res.status(400).json({ hata: 'JPEG, PNG veya WebP biçiminde bir fotoğraf gönderin.' });
  let output;
  try {
    const meta = await sharp(req.body, { limitInputPixels: 20_000_000, failOn: 'error' }).metadata();
    if (!['jpeg', 'png', 'webp'].includes(meta.format)) return res.status(415).json({ hata: 'Yalnızca JPEG, PNG ve WebP görselleri kabul edilir.' });
    output = await sharp(req.body, { limitInputPixels: 20_000_000, failOn: 'error' })
      .rotate().resize({ width: 1800, height: 1800, fit: 'inside', withoutEnlargement: true })
      .webp({ quality: 82, effort: 4 }).toBuffer();
  } catch {
    return res.status(415).json({ hata: 'Görsel okunamadı. Lütfen geçerli bir fotoğraf seçin.' });
  }
  if (output.length > 8 * 1024 * 1024) return res.status(413).json({ hata: 'İşlenmiş görsel 8 MB sınırını aşıyor.' });
  let filename;
  let itemId;
  let outputPath;
  try {
    const [shops] = await db.query('SELECT id FROM dukkanlar WHERE kullanici_id = ? LIMIT 1', [req.kullanici.id]);
    if (!shops.length) return res.status(404).json({ hata: 'Hesabınıza ait dükkan bulunamadı.' });
    const [[count]] = await db.query('SELECT COUNT(*) AS adet FROM dukkan_portfolyo WHERE dukkan_id = ?', [shops[0].id]);
    if (Number(count.adet) >= 40) return res.status(409).json({ hata: 'Portfolyoda en fazla 40 görsel bulunabilir.' });
    await fs.promises.mkdir(portfolioDir, { recursive: true });
    filename = crypto.randomUUID();
    outputPath = path.join(portfolioDir, `${filename}.webp`);
    await fs.promises.writeFile(outputPath, output, { flag: 'wx', mode: 0o640 });
    const [inserted] = await db.query('INSERT INTO dukkan_portfolyo (dukkan_id, dosya_adi, aciklama) VALUES (?, ?, ?)', [shops[0].id, filename, caption]);
    itemId = inserted.insertId;
    return res.status(201).json({ id: itemId, aciklama: caption, url: `/media/portfolio/${filename}.webp` });
  } catch (error) {
    if (outputPath) await fs.promises.unlink(outputPath).catch(() => {});
    return sendDatabaseError(res, error, 'Fotoğraf kaydedilemedi. Önce migrations/002-reviews-and-portfolio.sql dosyasını uygulayın.');
  }
});

app.delete('/api/dukkan-portfolyo/:id', mediaLimiter, yetkiKontrol, rolKontrol('Dükkan Sahibi'), async (req, res) => {
  const itemId = parseId(req.params.id);
  if (!itemId) return res.status(400).json({ hata: 'Görsel numarası geçersiz.' });
  try {
    const [items] = await db.query(
      `SELECT p.id, p.dosya_adi FROM dukkan_portfolyo p
       INNER JOIN dukkanlar d ON d.id = p.dukkan_id
       WHERE p.id = ? AND d.kullanici_id = ? LIMIT 1`,
      [itemId, req.kullanici.id]
    );
    if (!items.length) return res.status(404).json({ hata: 'Görsel bulunamadı veya bu dükkana ait değil.' });
    const filename = items[0].dosya_adi;
    const filePath = path.join(portfolioDir, `${filename}.webp`);
    await db.query('DELETE FROM dukkan_portfolyo WHERE id = ?', [itemId]);
    await fs.promises.unlink(filePath).catch((error) => { if (error.code !== 'ENOENT') console.error('Portfolyo dosyası temizlenemedi:', error?.code || 'unknown-error'); });
    return res.json({ mesaj: 'Portfolyo fotoğrafı silindi.' });
  } catch (error) {
    return sendDatabaseError(res, error, 'Portfolyo fotoğrafı silinemedi.');
  }
});

app.get('/media/portfolio/:file', async (req, res) => {
  if (!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\.webp$/i.test(req.params.file)) return res.sendStatus(404);
  const filename = req.params.file.slice(0, -5);
  try {
    const [items] = await db.query('SELECT id FROM dukkan_portfolyo WHERE dosya_adi = ? LIMIT 1', [filename]);
    if (!items.length) return res.sendStatus(404);
    res.set({ 'Content-Type': 'image/webp', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=86400, immutable' });
    return res.sendFile(path.join(portfolioDir, `${filename}.webp`), (error) => { if (error && !res.headersSent) res.sendStatus(error.code === 'ENOENT' ? 404 : 500); });
  } catch (error) {
    return sendDatabaseError(res, error, 'Portfolyo fotoğrafı yüklenemedi.');
  }
});

app.post('/api/randevular/:id/degerlendirme', reviewLimiter, yetkiKontrol, rolKontrol('Müşteri'), async (req, res) => {
  const appointmentId = parseId(req.params.id);
  const rating = Number(req.body?.puan);
  const reviewText = cleanText(req.body?.yorum, 1000);
  if (!appointmentId || !Number.isInteger(rating) || rating < 1 || rating > 5 || reviewText.length < 10) {
    return res.status(400).json({ hata: '1–5 arası puan ve en az 10 karakterlik bir yorum girin.' });
  }
  try {
    const [appointments] = await db.query(
      "SELECT id, dukkan_id FROM randevular WHERE id = ? AND musteri_id = ? AND durum = 'Tamamlandı' LIMIT 1",
      [appointmentId, req.kullanici.id]
    );
    if (!appointments.length) return res.status(403).json({ hata: 'Yalnızca tamamlanmış kendi randevunuzu değerlendirebilirsiniz.' });
    const [existing] = await db.query('SELECT id FROM degerlendirmeler WHERE randevu_id = ? LIMIT 1', [appointmentId]);
    if (existing.length) return res.status(409).json({ hata: 'Bu randevu için daha önce değerlendirme gönderdiniz.' });
    const [result] = await db.query(
      "INSERT INTO degerlendirmeler (randevu_id, musteri_id, dukkan_id, puan, yorum, durum) VALUES (?, ?, ?, ?, ?, 'Beklemede')",
      [appointmentId, req.kullanici.id, appointments[0].dukkan_id, rating, reviewText]
    );
    return res.status(201).json({ id: result.insertId, mesaj: 'Değerlendirmeniz incelenmek üzere ustaya gönderildi.' });
  } catch (error) {
    return sendDatabaseError(res, error, 'Değerlendirme kaydedilemedi. Önce migrations/002-reviews-and-portfolio.sql dosyasını uygulayın.');
  }
});

app.get('/api/dukkanim/degerlendirmeler', yetkiKontrol, rolKontrol('Dükkan Sahibi'), async (req, res) => {
  try {
    const [reviews] = await db.query(
      `SELECT v.id, v.puan, v.yorum, v.durum, v.olusturulma_tarihi,
              LEFT(k.ad_soyad, 1) AS ad_bas_harfi
       FROM degerlendirmeler v INNER JOIN dukkanlar d ON d.id = v.dukkan_id
       INNER JOIN kullanicilar k ON k.id = v.musteri_id
       WHERE d.kullanici_id = ? AND v.durum = 'Beklemede'
       ORDER BY v.olusturulma_tarihi DESC LIMIT 100`,
      [req.kullanici.id]
    );
    return res.json(reviews);
  } catch (error) {
    return sendDatabaseError(res, error, 'Bekleyen değerlendirmeler yüklenemedi.');
  }
});

app.put('/api/dukkanim/degerlendirmeler/:id', yetkiKontrol, rolKontrol('Dükkan Sahibi'), async (req, res) => {
  const reviewId = parseId(req.params.id);
  const status = req.body?.durum;
  if (!reviewId || !['Yayinda', 'Reddedildi'].includes(status)) return res.status(400).json({ hata: 'Geçerli bir değerlendirme durumu gönderin.' });
  try {
    const [updated] = await db.query(
      `UPDATE degerlendirmeler v INNER JOIN dukkanlar d ON d.id = v.dukkan_id
       SET v.durum = ? WHERE v.id = ? AND d.kullanici_id = ? AND v.durum = 'Beklemede'`,
      [status, reviewId, req.kullanici.id]
    );
    if (!updated.affectedRows) return res.status(404).json({ hata: 'Bekleyen değerlendirme bulunamadı.' });
    return res.json({ mesaj: status === 'Yayinda' ? 'Değerlendirme yayımlandı.' : 'Değerlendirme reddedildi.' });
  } catch (error) {
    return sendDatabaseError(res, error, 'Değerlendirme durumu güncellenemedi.');
  }
});

app.get('/api/dukkanim', yetkiKontrol, rolKontrol('Dükkan Sahibi'), async (req, res) => {
  try {
    const [shops] = await db.query(
      `SELECT id, dukkan_adi, uzmanlik_alani, adres_ilce, tel, aciklama, belge_barkod_no, mavi_tik
       FROM dukkanlar WHERE kullanici_id = ? LIMIT 1`,
      [req.kullanici.id]
    );
    if (!shops.length) return res.status(404).json({ hata: 'Hesabınıza bağlı dükkan bulunamadı.' });
    return res.json(shops[0]);
  } catch (error) {
    return sendDatabaseError(res, error, 'Dükkan bilgileriniz alınırken hata oluştu.');
  }
});

app.post('/api/dukkan-ekle', yetkiKontrol, rolKontrol('Dükkan Sahibi'), async (req, res) => {
  const dukkanAdi = cleanText(req.body?.dukkan_adi, 120);
  const uzmanlik = cleanText(req.body?.uzmanlik_alani, 80);
  const ilce = cleanText(req.body?.adres_ilce, 80);
  const telefon = cleanText(req.body?.tel, 20) || null;
  const aciklama = cleanText(req.body?.aciklama, 1000) || null;
  const barkod = cleanText(req.body?.belge_barkod_no, 100) || null;
  if (dukkanAdi.length < 2 || !uzmanlik || !ilce) {
    return res.status(400).json({ hata: 'Dükkan adı, uzmanlık alanı ve ilçe zorunludur.' });
  }
  if (telefon && !/^05\d{9}$/.test(telefon)) return res.status(400).json({ hata: 'Geçerli bir cep telefonu numarası girin.' });
  try {
    const connection = await db.getConnection();
    try {
      await connection.beginTransaction();
      // Lock the owner row so parallel requests cannot create duplicate shops for one account.
      await connection.query('SELECT id FROM kullanicilar WHERE id = ? FOR UPDATE', [req.kullanici.id]);
      const [existing] = await connection.query('SELECT id FROM dukkanlar WHERE kullanici_id = ? LIMIT 1', [req.kullanici.id]);
      if (existing.length) {
        await connection.rollback();
        return res.status(409).json({ hata: 'Bu hesaba ait bir dükkan zaten kayıtlı.' });
      }
      const [result] = await connection.query(
      `INSERT INTO dukkanlar
       (kullanici_id, dukkan_adi, uzmanlik_alani, adres_ilce, tel, aciklama, belge_barkod_no, mavi_tik)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
      [req.kullanici.id, dukkanAdi, uzmanlik, ilce, telefon, aciklama, barkod]
      );
      await connection.commit();
      return res.status(201).json({ mesaj: 'Dükkan kaydı oluşturuldu.', id: result.insertId });
    } catch (error) {
      await connection.rollback();
      throw error;
    } finally {
      connection.release();
    }
  } catch (error) {
    return sendDatabaseError(res, error, 'Dükkan eklenirken veritabanı hatası oluştu.');
  }
});

app.post('/api/randevu-al', yetkiKontrol, rolKontrol('Müşteri'), async (req, res) => {
  const dukkanId = parseId(req.body?.dukkan_id);
  const musteriNotu = cleanText(req.body?.musteri_notu, 300);
  const tarihText = cleanText(req.body?.hizmet_tarihi, 40);
  const hizmetTarihi = new Date(tarihText);
  if (!dukkanId || musteriNotu.length < 10 || !tarihText || Number.isNaN(hizmetTarihi.getTime())) {
    return res.status(400).json({ hata: 'Usta, geçerli tarih ve en az 10 karakterlik hizmet açıklaması zorunludur.' });
  }
  if (hizmetTarihi.getTime() < Date.now() - 60_000) {
    return res.status(400).json({ hata: 'Geçmiş bir tarih için randevu oluşturulamaz.' });
  }
  try {
    const [shops] = await db.query('SELECT id, kullanici_id FROM dukkanlar WHERE id = ? LIMIT 1', [dukkanId]);
    if (!shops.length) return res.status(404).json({ hata: 'Seçilen usta bulunamadı.' });
    if (Number(shops[0].kullanici_id) === Number(req.kullanici.id)) {
      return res.status(400).json({ hata: 'Kendi dükkanınıza randevu talebi gönderemezsiniz.' });
    }
    const [pending] = await db.query(
      "SELECT COUNT(*) AS adet FROM randevular WHERE musteri_id = ? AND durum = 'Bekliyor'",
      [req.kullanici.id]
    );
    if (Number(pending[0]?.adet || 0) >= 10) {
      return res.status(429).json({ hata: 'Aynı anda en fazla 10 bekleyen talebiniz olabilir. Önce mevcut taleplerinizi kontrol edin.' });
    }
    const [result] = await db.query(
      "INSERT INTO randevular (musteri_id, dukkan_id, musteri_notu, hizmet_tarihi, durum) VALUES (?, ?, ?, ?, 'Bekliyor')",
      [req.kullanici.id, dukkanId, musteriNotu, hizmetTarihi]
    );
    return res.status(201).json({ mesaj: 'Randevu talebiniz ustaya iletildi.', id: result.insertId });
  } catch (error) {
    return sendDatabaseError(res, error, 'Randevu oluşturulurken sunucu hatası oluştu.');
  }
});

app.put('/api/randevu-durumu', yetkiKontrol, rolKontrol('Dükkan Sahibi'), async (req, res) => {
  const randevuId = parseId(req.body?.randevu_id);
  const durum = cleanText(req.body?.durum, 30);
  const mesaj = cleanText(req.body?.usta_mesaji, 500) || null;
  const allowedStatuses = new Set(['Onaylandı', 'Reddedildi', 'Tamamlandı']);
  if (!randevuId || !allowedStatuses.has(durum)) {
    return res.status(400).json({ hata: 'Geçerli randevu ve durum bilgisi gönderilmelidir.' });
  }
  try {
    const [result] = await db.query(
      `UPDATE randevular r
       INNER JOIN dukkanlar d ON d.id = r.dukkan_id
       SET r.durum = ?, r.usta_mesaji = ?
      WHERE r.id = ? AND d.kullanici_id = ?
        AND ((? IN ('Onaylandı', 'Reddedildi') AND r.durum = 'Bekliyor')
          OR (? = 'Tamamlandı' AND r.durum = 'Onaylandı'))`,
      [durum, mesaj, randevuId, req.kullanici.id, durum, durum]
    );
    if (!result.affectedRows) return res.status(409).json({ hata: 'Randevu bulunamadı, bu dükkan size ait değil veya durum geçişi geçersiz.' });
    return res.json({ mesaj: `Randevu durumu '${durum}' olarak güncellendi.` });
  } catch (error) {
    return sendDatabaseError(res, error, 'Randevu durumu güncellenirken hata oluştu.');
  }
});

app.get('/api/musteri-randevulari', yetkiKontrol, rolKontrol('Müşteri'), async (req, res) => {
  try {
    const [appointments] = await db.query(
      `SELECT r.id, r.hizmet_tarihi, r.durum, r.musteri_notu, r.usta_mesaji,
              d.dukkan_adi, d.uzmanlik_alani, d.tel AS dukkan_tel,
              v.durum AS degerlendirme_durumu
       FROM randevular r
       INNER JOIN dukkanlar d ON r.dukkan_id = d.id
       LEFT JOIN degerlendirmeler v ON v.randevu_id = r.id
       WHERE r.musteri_id = ?
       ORDER BY r.id DESC LIMIT 100`,
      [req.kullanici.id]
    );
    return res.json(appointments);
  } catch (error) {
    return sendDatabaseError(res, error, 'Randevular getirilirken veritabanı hatası oluştu.');
  }
});

app.get('/api/randevular/:dukkan_id', yetkiKontrol, rolKontrol('Dükkan Sahibi'), async (req, res) => {
  const dukkanId = parseId(req.params.dukkan_id);
  if (!dukkanId) return res.status(400).json({ hata: 'Dükkan numarası geçersiz.' });
  try {
    const [appointments] = await db.query(
      `SELECT r.id, r.hizmet_tarihi, r.durum, r.musteri_notu, r.usta_mesaji,
              k.ad_soyad, k.telefon
       FROM randevular r
       INNER JOIN dukkanlar d ON r.dukkan_id = d.id
       INNER JOIN kullanicilar k ON r.musteri_id = k.id
       WHERE d.id = ? AND d.kullanici_id = ?
       ORDER BY r.hizmet_tarihi DESC LIMIT 200`,
      [dukkanId, req.kullanici.id]
    );
    return res.json(appointments);
  } catch (error) {
    return sendDatabaseError(res, error, 'Randevular yüklenirken sunucu hatası oluştu.');
  }
});

app.get('/api/admin/veriler', adminKontrol, async (req, res) => {
  try {
    const [[kullanicilar], [dukkanlar]] = await Promise.all([
      db.query('SELECT id, ad_soyad, eposta, rol FROM kullanicilar ORDER BY id DESC LIMIT 1000'),
      db.query('SELECT id, dukkan_adi, uzmanlik_alani, adres_ilce, tel, belge_barkod_no, mavi_tik FROM dukkanlar ORDER BY id DESC LIMIT 1000')
    ]);
    return res.json({ kullanicilar, dukkanlar });
  } catch (error) {
    return sendDatabaseError(res, error, 'Yönetim verileri alınırken hata oluştu.');
  }
});

app.delete('/api/admin/sil/:tip/:id', adminKontrol, async (req, res) => {
  const id = parseId(req.params.id);
  const tables = { kullanici: 'kullanicilar', dukkan: 'dukkanlar' };
  const table = tables[req.params.tip];
  if (!table || !id) return res.status(400).json({ hata: 'Silme türü veya kayıt numarası geçersiz.' });
  try {
    const [result] = await db.query(`DELETE FROM ${table} WHERE id = ?`, [id]);
    if (!result.affectedRows) return res.status(404).json({ hata: 'Kayıt bulunamadı.' });
    return res.json({ mesaj: 'Kayıt silindi.' });
  } catch (error) {
    return sendDatabaseError(res, error, 'Kayıt silinemedi. İlişkili kayıtlar varsa önce onları yönetin.');
  }
});

app.put('/api/admin/mavi-tik-ver/:id', adminKontrol, async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ hata: 'Dükkan numarası geçersiz.' });
  try {
    const [result] = await db.query(
      'UPDATE dukkanlar SET mavi_tik = 1 WHERE id = ? AND belge_barkod_no IS NOT NULL AND belge_barkod_no <> ? AND mavi_tik <> 1',
      [id, '']
    );
    if (!result.affectedRows) return res.status(404).json({ hata: 'Barkodlu ve onay bekleyen dükkan bulunamadı.' });
    return res.json({ mesaj: 'Dükkan doğrulandı.' });
  } catch (error) {
    return sendDatabaseError(res, error, 'Dükkan doğrulanırken hata oluştu.');
  }
});

app.use('/api', (req, res) => res.status(404).json({ hata: 'API adresi bulunamadı.' }));
app.use((error, req, res, next) => {
  console.error('İşlenmeyen sunucu hatası:', error?.type || error?.code || error?.name || 'unknown-error');
  if (res.headersSent) return next(error);
  const status = error?.type === 'entity.too.large' ? 413 : (error instanceof SyntaxError && 'body' in error ? 400 : 500);
  const message = status === 413 ? 'İstek boyutu izin verilen sınırı aşıyor.'
    : status === 400 ? 'İstek gövdesi geçerli JSON değil.'
      : 'Beklenmeyen bir sunucu hatası oluştu.';
  return res.status(status).json({ hata: message });
});

const port = Number.parseInt(process.env.PORT || '3000', 10);
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT geçerli bir TCP portu olmalıdır.');

async function startServer() {
  try {
    if (redisClient && !redisClient.isOpen) await redisClient.connect();
    await fs.promises.mkdir(portfolioDir, { recursive: true });
    await db.query('SELECT 1');
    await new Promise((resolve, reject) => {
      const server = app.listen(port, resolve);
      server.once('error', reject);
    });
    console.log(`Ustaarı API ${port} portunda çalışıyor.`);
  } catch (error) {
    const service = error?.code?.startsWith('REDIS') || error?.name === 'RedisError' ? 'Redis' : 'Sunucu bağımlılıkları';
    console.error(`${service} başlatılamadı; API sunulmadı:`, error?.code || error?.errno || error?.message || 'tanımsız bağlantı hatası');
    if (redisClient?.isOpen) await redisClient.quit().catch(() => {});
    process.exitCode = 1;
  }
}

startServer();
