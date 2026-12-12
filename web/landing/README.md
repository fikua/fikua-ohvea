# Fikua Ohvea — Landing page

Landing page of Fikua Ohvea, the lab of the European digital identity
ecosystem. Served at **<https://ohvea.fikua.com>** from Cloudflare Workers
(static assets only, no Worker code).

## What lives here

```text
.
├── public/         the site, published as is
│   ├── index.html
│   ├── style.css
│   ├── app.js      Theme toggle
│   ├── favicon.svg
│   └── shared/     404.html, 50x.html, favicon
└── wrangler.toml   Cloudflare Workers configuration (custom domain ohvea.fikua.com)
```

The site is **fully static** — no build step.

## Hosting

- **Production:** Cloudflare Workers, project `fikua-ohvea-landing`, deployed by Cloudflare's GitHub integration on every push to `main` that changes `web/landing/` (root directory `web/landing`, deploy command `npx wrangler deploy`). Every frontend is served from Cloudflare and every backend from the VPS (fikua-docs ADR 0008 and ADR 0019, frontend exception).
- **Local preview:** `npx wrangler dev`, or open `public/index.html`.

## License

Apache-2.0. See [LICENSE](../../LICENSE).
