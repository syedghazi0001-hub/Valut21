/**
 * Vault21 Hardened Cloudflare Pages Function (/api/*) — v2.6.0
 * Security Engines:
 *  - Per-IP sliding-window Rate Limiter (auth: 20/5min, vault: 120/1min)
 *  - D1-backed Account Lockout (5 failed attempts -> 15 min cooldown)
 *  - Strict IDOR Prevention (user_id ONLY from HMAC-SHA256 verified token)
 *  - 100% Parameterized D1 prepared statements (.bind) against SQL Injection
 *  - Strict CORS Origin allowlist + Content-Type JSON enforcement
 *  - Prototype-pollution JSON sanitizer (__proto__, constructor, prototype stripped)
 *  - Zero-knowledge AES-256-GCM encrypted vault blobs only
 *  - Constant-time HMAC/hash comparison (timingSafeEqual)
 */

const APP_VERSION = "2.6.0";
const SESSION_TTL_SEC = 60 * 60 * 24 * 90;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;

// In-isolate sliding window rate limiter (defends against rapid brute-force & scraping)
const rateBuckets = new Map();
function checkRateLimit(key, maxReqs, windowMs) {
  const now = Date.now();
  let arr = rateBuckets.get(key);
  if (!arr) { arr = []; rateBuckets.set(key, arr); }
  const cutoff = now - windowMs;
  while (arr.length && arr[0] < cutoff) arr.shift();
  if (arr.length >= maxReqs) return false;
  arr.push(now);
  // Prevent unbounded memory growth
  if (rateBuckets.size > 5000) {
    const firstKey = rateBuckets.keys().next().value;
    rateBuckets.delete(firstKey);
  }
  return true;
}

const DEFAULT_ALLOWED = [
  "https://valut21.pages.dev",
  "https://localhost",
  "http://localhost",
  "capacitor://localhost",
  "null"
];

function resolveCorsOrigin(origin, env) {
  const custom = (env.ALLOWED_ORIGIN || "").trim();
  const list = custom ? custom.split(",").map(s => s.trim()).filter(Boolean) : DEFAULT_ALLOWED;
  if (!origin) return list[0];
  if (list.includes("*")) return origin;
  if (list.includes(origin) || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) {
    return origin;
  }
  return list[0];
}

function securityHeaders(origin, env, extra = {}) {
  return {
    "Access-Control-Allow-Origin": resolveCorsOrigin(origin, env),
    "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Permitted-Cross-Domain-Policies": "none",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Cache-Control": "no-store",
    "Content-Type": "application/json; charset=utf-8",
    ...extra
  };
}

const json = (data, status, origin, env, extra = {}) =>
  new Response(JSON.stringify(data), { status, headers: securityHeaders(origin, env, extra) });

function b64url(bytes) {
  let s = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unb64url(str) {
  const pad = str.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(pad + "=".repeat((4 - (pad.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function signToken(userId, email, secret) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({
    sub: userId,
    email,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC
  })));
  const key = await hmacKey(secret);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
  return `${payload}.${b64url(sig)}`;
}

async function verifyToken(authHeader, secret) {
  if (!authHeader || !authHeader.startsWith("Bearer ")) return null;
  const parts = authHeader.slice(7).split(".");
  if (parts.length !== 2) return null;
  const key = await hmacKey(secret);
  const ok = await crypto.subtle.verify(
    "HMAC",
    key,
    unb64url(parts[1]),
    new TextEncoder().encode(parts[0])
  );
  if (!ok) return null;
  const payload = JSON.parse(new TextDecoder().decode(unb64url(parts[0])));
  if (!payload || !payload.sub || !payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

async function pbkdf2Hex(password, saltHex, iterations = 100000) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const saltBytes = new Uint8Array(saltHex.match(/.{1,2}/g).map(b => parseInt(b, 16)));
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" }, baseKey, 256);
  return [...new Uint8Array(bits)].map(x => x.toString(16).padStart(2, "0")).join("");
}

function randomHex(bytes = 16) {
  return [...crypto.getRandomValues(new Uint8Array(bytes))].map(x => x.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function sanitizeJson(val) {
  if (Array.isArray(val)) return val.map(sanitizeJson);
  if (val && typeof val === "object") {
    const clean = Object.create(null);
    for (const [k, v] of Object.entries(val)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      clean[k] = sanitizeJson(v);
    }
    return clean;
  }
  return val;
}

async function readJson(req) {
  const ctype = (req.headers.get("content-type") || "").toLowerCase();
  if (!ctype.includes("application/json")) throw new Error("UNSUPPORTED_MEDIA");
  const len = Number(req.headers.get("content-length") || 0);
  if (len > MAX_BODY_BYTES) throw new Error("PAYLOAD_TOO_LARGE");
  const text = await req.text();
  if (text.length > MAX_BODY_BYTES) throw new Error("PAYLOAD_TOO_LARGE");
  return sanitizeJson(JSON.parse(text || "{}"));
}

async function logAudit(env, userId, action) {
  await env.DB.prepare("INSERT INTO audit_log (id, user_id, action, created_at) VALUES (?1, ?2, ?3, ?4)")
    .bind(crypto.randomUUID(), userId, action, Date.now())
    .run();
}

export async function onRequest({ request, env }) {
  const origin = request.headers.get("Origin") || "";
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const url = new URL(request.url);

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: securityHeaders(origin, env) });
  }

  if (url.pathname === "/api/health" && request.method === "GET") {
    return json({
      ok: true,
      service: "vault21-d1",
      appVersion: APP_VERSION,
      hasDB: Boolean(env.DB),
      hasSecret: Boolean(env.SESSION_SECRET && env.SESSION_SECRET.length >= 32)
    }, 200, origin, env);
  }

  if (!env.DB) {
    return json({ error: "D1 binding 'DB' missing in Cloudflare Pages Settings." }, 500, origin, env);
  }
  if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 32) {
    return json({ error: "SESSION_SECRET (32+ chars) missing in Cloudflare Pages Settings." }, 500, origin, env);
  }

  // Apply per-IP rate limiting before processing auth or vault routes
  const isAuth = url.pathname.startsWith("/api/auth/");
  if (isAuth && !checkRateLimit(`auth:${ip}`, 20, 5 * 60 * 1000)) {
    return json({ error: "Too many auth attempts. Please wait 5 minutes." }, 429, origin, env, { "Retry-After": "300" });
  }
  if (!isAuth && !checkRateLimit(`api:${ip}`, 120, 60 * 1000)) {
    return json({ error: "Rate limit exceeded. Slow down and retry." }, 429, origin, env, { "Retry-After": "60" });
  }

  try {
    if (url.pathname === "/api/auth/register" && request.method === "POST") {
      const body = await readJson(request);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
        return json({ error: "Valid email and password (8+ chars) required" }, 400, origin, env);
      }
      const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ?1 LIMIT 1").bind(email).first();
      if (existing) return json({ error: "Account already exists" }, 409, origin, env);

      const id = crypto.randomUUID();
      const salt = randomHex(32);
      const hash = await pbkdf2Hex(password, salt, 100000);
      await env.DB.prepare(
        "INSERT INTO users (id, email, password_salt, password_hash, created_at) VALUES (?1, ?2, ?3, ?4, ?5)"
      ).bind(id, email, salt, hash, Date.now()).run();
      await logAudit(env, id, "register");

      const token = await signToken(id, email, env.SESSION_SECRET);
      return json({ token, email }, 201, origin, env);
    }

    if (url.pathname === "/api/auth/login" && request.method === "POST") {
      const body = await readJson(request);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      const user = await env.DB.prepare(
        "SELECT id, email, password_salt, password_hash, failed_attempts, locked_until FROM users WHERE email = ?1 LIMIT 1"
      ).bind(email).first();

      if (!user || !user.password_salt) return json({ error: "Invalid credentials" }, 401, origin, env);
      if (user.locked_until > Date.now()) {
        return json({ error: "Account temporarily locked. Try again later." }, 429, origin, env);
      }
      const candidate = await pbkdf2Hex(password, user.password_salt, 100000);
      if (!timingSafeEqual(candidate, user.password_hash)) {
        const fails = (user.failed_attempts || 0) + 1;
        const lock = fails >= MAX_FAILS ? Date.now() + LOCK_MS : 0;
        await env.DB.prepare("UPDATE users SET failed_attempts = ?1, locked_until = ?2 WHERE id = ?3")
          .bind(fails, lock, user.id).run();
        return json({ error: "Invalid credentials" }, 401, origin, env);
      }

      await env.DB.prepare("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?1").bind(user.id).run();
      await logAudit(env, user.id, "login");
      const token = await signToken(user.id, user.email, env.SESSION_SECRET);
      return json({ token, email: user.email }, 200, origin, env);
    }

    if (url.pathname === "/api/auth/google" && request.method === "POST") {
      const body = await readJson(request);
      const idToken = String(body.credential || "");
      if (!idToken || !env.GOOGLE_CLIENT_ID) {
        return json({ error: "Google login not configured" }, 400, origin, env);
      }
      const verifyRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`);
      if (!verifyRes.ok) return json({ error: "Invalid Google token" }, 401, origin, env);
      const info = await verifyRes.json();
      if (info.aud !== env.GOOGLE_CLIENT_ID || info.email_verified !== "true") {
        return json({ error: "Google token audience mismatch" }, 401, origin, env);
      }
      const email = String(info.email).toLowerCase();
      let user = await env.DB.prepare("SELECT id, email FROM users WHERE email = ?1 LIMIT 1").bind(email).first();
      if (!user) {
        const id = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO users (id, email, google_sub, created_at) VALUES (?1, ?2, ?3, ?4)")
          .bind(id, email, info.sub, Date.now()).run();
        user = { id, email };
      }
      await logAudit(env, user.id, "google_login");
      const token = await signToken(user.id, user.email, env.SESSION_SECRET);
      return json({ token, email: user.email }, 200, origin, env);
    }

    // Strict IDOR protection: ONLY uses verified session.sub, NEVER trusts URL/query/body user IDs
    if (url.pathname === "/api/vault") {
      const session = await verifyToken(request.headers.get("Authorization"), env.SESSION_SECRET);
      if (!session) return json({ error: "Unauthorized" }, 401, origin, env);

      if (request.method === "GET") {
        const row = await env.DB.prepare(
          "SELECT ciphertext, iv, salt, version, updated_at FROM vault_blobs WHERE user_id = ?1 LIMIT 1"
        ).bind(session.sub).first();
        return json({ blob: row || null }, 200, origin, env);
      }

      if (request.method === "PUT") {
        const body = await readJson(request);
        if (!body.ciphertext || !body.iv || !body.salt) {
          return json({ error: "Encrypted payload required" }, 400, origin, env);
        }
        const now = Date.now();
        await env.DB.prepare(`
          INSERT INTO vault_blobs (user_id, ciphertext, iv, salt, version, updated_at)
          VALUES (?1, ?2, ?3, ?4, 1, ?5)
          ON CONFLICT(user_id) DO UPDATE SET
            ciphertext = excluded.ciphertext,
            iv = excluded.iv,
            salt = excluded.salt,
            version = version + 1,
            updated_at = excluded.updated_at
        `).bind(session.sub, String(body.ciphertext), String(body.iv), String(body.salt), now).run();
        await logAudit(env, session.sub, "vault_sync");
        return json({ ok: true, updated_at: now }, 200, origin, env);
      }
    }

    return json({ error: "Not found" }, 404, origin, env);
  } catch (err) {
    if (err && err.message === "PAYLOAD_TOO_LARGE") {
      return json({ error: "Payload too large" }, 413, origin, env);
    }
    if (err && err.message === "UNSUPPORTED_MEDIA") {
      return json({ error: "Content-Type must be application/json" }, 415, origin, env);
    }
    return json({ error: "Internal server error" }, 500, origin, env);
  }
}
