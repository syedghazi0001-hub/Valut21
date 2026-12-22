# Vault21 — Production Setup (Cloudflare D1 + EXE + APK)

Frontend se saari technical settings hata di gayi hain. Backend sirf **ek baar** setup karna hai — uske baad app mein sirf **Sign Up / Login** aur aapka clean dashboard dikhega, aur har change automatically **Cloudflare D1** mein save hota jayega.

## Step 1: Cloudflare D1 Database & Worker Live Karein

```bash
npm install -g wrangler
wrangler login
wrangler d1 create vault21-db
```

1. Jo `database_id` mile, usay `cloudflare/wrangler.toml` mein paste karein.
2. Database schema create karein:
   ```bash
   wrangler d1 execute vault21-db --remote --file=cloudflare/schema.sql
   ```
3. Worker secrets set karein:
   ```bash
   cd cloudflare
   wrangler secret put SESSION_SECRET
   wrangler secret put ALLOWED_ORIGIN
   ```
   *(Optional Google Login ke liye: `wrangler secret put GOOGLE_CLIENT_ID`)*
4. Worker deploy karein:
   ```bash
   wrangler deploy
   ```

## Step 2: Backend URL Connect Karein (Sirf 1 Line)

Jo Worker URL mile (maslan `https://vault21-api.yourname.workers.dev`), usay `www/config.js` mein paste kar dein:

```js
window.VAULT21_CONFIG = {
  API_BASE: "https://vault21-api.yourname.workers.dev"
};
```

## Step 3: GitHub Actions se Windows `.exe` aur Android `.apk` Banayein

1. GitHub par **Private** New Repository banayein.
2. Is ZIP ki saari files (including `.github/workflows/build.yml` aur updated `www/config.js`) push / upload kar dein.
3. Repo ke **Actions** tab mein jayein → `Build Vault21 (EXE & APK)` run hoga.
4. Green tick aane par **Artifacts** se download kar lein:
   - `Vault21-Windows-EXE` (Laptop)
   - `Vault21-Android-APK` (Mobile)

Dono apps ek hi Cloudflare D1 account se automatically real-time sync rahengi.
