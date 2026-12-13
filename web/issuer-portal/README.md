# Fikua Ohvea — Issuer portal

Portal of the Ohvea issuer. You choose a credential, fill in its data and get
a credential offer (QR code and wallet link). The Records tab lists the
issuances and can revoke them. Served at
**<https://ohvea-issuer-portal.fikua.com>** from Cloudflare Workers (static
assets only, no Worker code).

Only issuer operators can use it. The issuer (`https://ohvea-issuer.fikua.com`)
is also the portal's backend (BFF):

1. **Sign in** sends the browser to `/operator/login` on the issuer, which
   signs the operator in with Keycloak (realm `ohvea`, group
   `issuer-operators`, TOTP).
2. The issuer keeps the tokens in an encrypted `HttpOnly` cookie of its own
   host and sends the browser back here. A failed sign-in comes back with
   `?login_error=…`.
3. The portal calls the issuer API cross-origin with `credentials: 'include'`.
   The issuer accepts the cookie only from this origin. The page never sees a
   token.

This is a test environment: use fictitious data only.

## What lives here

```text
.
├── public/         the site, published as is
│   ├── index.html
│   ├── style.css
│   ├── app.js      issuance form, records, QR code
│   └── favicon.svg
└── wrangler.toml   Cloudflare Workers configuration (custom domain ohvea-issuer-portal.fikua.com)
```

The site is **fully static**: no build step.

## Hosting

- **Production:** Cloudflare Workers, project `fikua-ohvea-issuer-portal`, deployed by the job `deploy-issuer-portal` of the monorepo's CI on every push to `main` (shared workflow `worker-deploy.yml`, `wrangler deploy`).
- **Local preview:** `npx wrangler dev`. The page calls the production issuer; change `ISSUER_URL` in `public/app.js` to use a local one.

## License

Apache-2.0. See [LICENSE](../../LICENSE).
