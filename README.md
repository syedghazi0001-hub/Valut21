# Vault21 — Cloudflare Pages + D1 + EXE/APK Guide

No separate Worker needed! Cloudflare Pages khud frontend (`www/`) aur backend API (`functions/api/[[path]].js`) dono ko ek saath deploy kar deta hai.

## 1) GitHub par Upload karein
1. **github.com** par **Private** New Repository banayein (`vault21`).
2. Is ZIP ki saari files upload/push kar dein (`.github/workflows/build.yml` aur `functions/api/[[path]].js` zaroor shamil hon).

## 2) Cloudflare Pages Connect karein
1. **dash.cloudflare.com** → **Workers & Pages** → **Create** → **Pages** → **Connect to Git**.
2. Apni `vault21` GitHub repo select karein.
3. Build settings:
   - Framework preset: **None**
   - Build command: *(khali chhor dein)*
   - Build output directory: **`www`**
4. **Save and Deploy** dabayein.

## 3) D1 Database Attach karein
1. **Storage & Databases** → **D1 SQL Database** → **Create** → naam `vault21-db`.
2. Us database ke **Console** tab mein `cloudflare/schema.sql` ka text paste kar ke **Execute** dabayein.
3. Apne Pages project (`vault21`) → **Settings** → **Bindings** → **Add → D1 database**:
   - Variable name: **`DB`**
   - D1 database: **`vault21-db`**
4. **Settings** → **Variables and Secrets** → **Add**:
   - Type **Secret** → Name **`SESSION_SECRET`** → Value: koi bhi 32+ random characters.
   - Type **Text** → Name **`ALLOWED_ORIGIN`** → Value: **`*`**
5. Pages → **Deployments** → **Retry deployment** (ya GitHub par koi change push karein).

## 4) EXE & APK ke liye (Optional sync URL)
- Web version (`https://vault21.pages.dev`) bina kisi URL edit ke seedha kaam karta hai.
- Desktop `.exe` aur Android `.apk` ko usi D1 database se connect karne ke liye GitHub mein `www/config.js` edit karein:
  ```js
  window.VAULT21_CONFIG = { API_BASE: "https://vault21.pages.dev" };
  ```
- Phir GitHub → **Actions** tab → `Build Vault21 (EXE & APK)` run hone ke baad **Artifacts** se download kar lein.
