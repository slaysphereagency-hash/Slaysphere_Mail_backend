# SlaySphere Mail — Backend (Render)
API + SQLite + IMAP/SMTP + Gemini. Frontend alag folder me hai (Wasmer).

## GitHub par daalna
```bash
cd slaysphere-mail-backend
git init && git add . && git commit -m "backend"
git branch -M main
git remote add origin https://github.com/<tumhara-username>/slaysphere-mail-backend.git
git push -u origin main      # repo PRIVATE rakho
```
`.env` automatically ignore hoti hai, secrets GitHub par nahi jaate.

## Render par deploy
1. Render > New > Blueprint > apna repo chuno (render.yaml apne aap settings bhar dega).
   Ya Web Service: Build `npm install`, Start `npm start`, Health check `/api/health`.
2. Environment me `.env` file ki saari values paste karo ("Add from .env").
3. Disk: `/var/data` (1 GB) lagao, nahi to har restart par database aur mailboxes udd jayenge.
   Disk ke liye Starter plan chahiye; free plan par sirf test ke liye chalega.
4. Deploy ke baad `https://<naam>.onrender.com/api/health` kholo, `{"ok":true}` aana chahiye.
5. `APP_URL` ko asli Render URL aur `CORS_ALLOWED_ORIGINS` ko asli Wasmer URL se badal ke redeploy karo.
