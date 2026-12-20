# Fikua Ohvea — Demo portal

Catalogue of EUDI Wallet use cases, each with what it gives an organisation
and a way to try it with the Ohvea wallet. Served at
**<https://ohvea-demo.fikua.com>** from Cloudflare Workers (static assets
only, no Worker code). Catalan, Spanish and English: the page starts in the
browser's language and the selector keeps a choice. A link can ask for one with
`?lang=ca`.

| Use case | State |
| --- | --- |
| Access with the PID (`pid-access`) | live |
| Signed consent (`consent-signing`) | coming soon |
| User onboarding with SCIM 2.0 (`scim-onboarding`) | coming soon |

## How a case signs in

The backend is [`services/demo`](../../services/demo)
(`ohvea-demo-api.fikua.com`). For a case:

1. **Try it** sends the browser to `<api>/cases/<id>/auth/login`. The backend
   signs the person in with Keycloak (realm `ohvea`, client `ohvea-demo`);
   for `pid-access` it goes straight to the identity provider `eudi-wallet`,
   the relying party's OpenID Connect bridge, which shows the QR code.
2. The backend keeps the session in an encrypted `HttpOnly` cookie of its own
   host and sends the browser back to `/?case=<id>`.
3. The page reads `<api>/cases/<id>/auth/session` with
   `credentials: 'include'` and shows the claims. It never sees a token.

A new case is a backend package in `services/demo/internal/<case>`, one line
in the backend's list, and one entry in `CASES` (`public/app.js`) with its
texts in `public/i18n.js`.

## What lives here

```text
.
├── public/
│   ├── index.html
│   ├── style.css
│   ├── i18n.js     texts in ca, es and en
│   ├── app.js      catalogue, case page, session
│   └── favicon.svg
└── wrangler.toml   Worker fikua-ohvea-demo, custom domain ohvea-demo.fikua.com
```

This is a test environment: use fictitious data only.

## License

Apache-2.0. See [LICENSE](../../LICENSE).
