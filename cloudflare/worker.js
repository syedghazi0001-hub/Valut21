/**
 * Vault21 Production Cloudflare Worker API (D1 + Zero-Knowledge Sync)
 * Security layers:
 *  - Parameterized D1 prepared statements (.bind) against SQL injection
 *  - HMAC-SHA256 signed expiring session tokens via Web Crypto
 *  - Account lockout after 5 failed login attempts (15 min cooldown)
 *  - Zero-knowledge encrypted vault blobs (AES-256-GCM ciphertext only)
 *  - Strict security headers + CORS allowlist + body size cap
 *  - Secrets stored only in Wrangler secrets (never in source code)
 */

const SESSION_TTL_SEC = 60 * 60 * 12; // 12 hours
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;

function securityHeaders(origin, env) {
  const allowed = (env.ALLOWED_ORIGIN || "*").trim();
  const corsOrigin = allowed === "*" ? (origin || "*") : (origin === allowed ? allowed : allowed);
  return {
    "Access-Control-Allow-Origin": corsOrigin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Cache-Control": "no-store",
    "Content-Type": "application/json; charset=utf-8"
  };
}

const json = (data, status, origin, env) =>
  new Response(JSON.stringify(data), { status, headers: securityHeaders(origin, env) });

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
  if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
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

async function readJson(req) {
  const len = Number(req.headers.get("content-length") || 0);
  if (len > MAX_BODY_BYTES) throw new Error("PAYLOAD_TOO_LARGE");
  const text = await req.text();
  if (text.length > MAX_BODY_BYTES) throw new Error("PAYLOAD_TOO_LARGE");
  return JSON.parse(text || "{}");
}

async function logAudit(env, userId, action) {
  await env.DB.prepare("INSERT INTO audit_log (id, user_id, action, created_at) VALUES (?1, ?2, ?3, ?4)")
    .bind(crypto.randomUUID(), userId, action, Date.now())
    .run();
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: securityHeaders(origin, env) });
    }

    if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 32) {
      return json({ error: "Server secret not configured" }, 500, origin, env);
    }

    try {
      if (url.pathname === "/api/health" && request.method === "GET") {
        return json({ ok: true, service: "vault21-d1" }, 200, origin, env);
      }

      if (url.pathname === "/api/auth/register" && request.method === "POST") {
        const body = await readJson(request);
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!email.includes("@") || password.length < 8) {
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

        if (!user || !user.password_salt) {
          return json({ error: "Invalid credentials" }, 401, origin, env);
        }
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

      // Sign in with Google (Verifies ID Token audience against GOOGLE_CLIENT_ID secret)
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

      // Protected Vault Sync Endpoints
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
      return json({ error: "Internal server error" }, 500, origin, env);
    }
  }
};
