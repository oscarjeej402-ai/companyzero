# COMPANY ZERO v2 — backend assessment lab

A normal-looking company site backed by Express + SQLite. It contains deliberately vulnerable **server-side** challenge paths using synthetic data only.

## No API keys required

You do not need to create or enter an API key, lab key, or JWT secret. The server generates a private random session-signing secret automatically at startup. Existing login sessions are invalidated when the backend restarts. You may optionally set `JWT_SECRET` on your hosting provider if you want sessions to survive restarts; this is not an API key and is not required.

**Public deployment warning:** Without an access-key gate, anyone who can reach the backend can interact with this intentionally vulnerable lab. Keep it limited to fictional data and a dedicated test deployment. Do not connect it to real customer data, production accounts, payments, email, or other services. Consider restricting access at the hosting provider or taking the service offline when not testing.

## Included intentional vulnerabilities

- IDOR across seeded synthetic accounts.
- Mass assignment, including the synthetic role field.
- Missing role check on publishing company content.
- Authenticated audit-log information disclosure.
- No shell execution, arbitrary filesystem access, real payment processing, email, or third-party integrations.

## Run locally

Requires Node.js 20+.

```bash
npm install
npm start
```

Open http://localhost:3000. No key setup is needed.

### Synthetic test accounts

| Role | Email | Password |
|---|---|---|
| Client | client@northstar.test | northstar2026 |
| Client | morgan@sample.test | welcome123 |
| Admin | webmaster@northstar.test | northstar2026 |

## GitHub deployment

GitHub Pages cannot run the Node backend. You can keep the project in one GitHub repository, deploy the Node app as a web service (the included `render.yaml` is a Render blueprint), and either:

1. Host the complete app on the Node host, which serves both the frontend and API from one origin; or
2. Publish `public/` with GitHub Pages, set `window.COMPANY_ZERO_API` in `public/config.js` to your backend HTTPS origin, and set the optional `ALLOWED_ORIGIN` environment variable on the backend to your exact GitHub Pages origin.

For persistent SQLite data on a host with ephemeral disks, attach a persistent disk and set `DB_PATH` to a file path on that disk.

## API overview

No API key header is required.

- `GET /api/health`
- `POST /api/login` — JSON `{ "email": "...", "password": "..." }`
- `GET /api/me` — bearer token
- `GET /api/accounts/:id` — intentionally vulnerable IDOR
- `PATCH /api/accounts/:id` — intentionally vulnerable mass assignment
- `GET /api/site-content`
- `PUT /api/site-content` — intentionally missing admin-role check
- `GET /api/audit` — intentionally exposed to any authenticated lab account

The frontend API base is configured in `public/config.js`.
