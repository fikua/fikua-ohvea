// A visitor with a real Chromium. The webs are served from dist/ under their
// public names, with the headers of dist/_headers, and stats.fikua.com is
// played here with the real Umami 3.5.1 script (MIT, fixtures/). Every request
// is intercepted: nothing reaches the network.
//
// This file, build.js and measurement.spec.js are the same in fikua-website
// and in fikua-ohvea web/landing; webs.js is what changes.
const fs = require('fs');
const path = require('path');
const { test: base, expect } = require('@playwright/test');
const { WEBS, NEIGHBOURS } = require('./webs.js');

const STATS = 'stats.fikua.com';
const TRACKER = fs.readFileSync(path.join(__dirname, 'fixtures', 'umami-3.5.1.js'), 'utf8');
const TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.webp': 'image/webp', '.woff2': 'font/woff2', '.vtt': 'text/vtt', '.xml': 'application/xml', '.txt': 'text/plain',
};
// The links to write: straight to the mail, or through the old /correu/ page.
const MAIL_LINK = 'a:is([href^="mailto:hola@fikua.com"], [href="/correu/"], [href="https://fikua.com/correu/"])';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// dist/_headers, Cloudflare format: a path pattern, then its indented headers.
function headersFor(dist, pathname) {
  const headers = {};
  let applies = false;
  for (const line of fs.readFileSync(path.join(dist, '_headers'), 'utf8').split('\n')) {
    if (!line.trim() || line.startsWith('#')) continue;
    if (/^\S/.test(line)) {
      const pattern = line.trim().split('*').map(s => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*');
      applies = new RegExp(`^${pattern}$`).test(pathname);
    } else if (applies) {
      const at = line.indexOf(':');
      const name = line.slice(0, at).trim().toLowerCase();
      const value = line.slice(at + 1).trim();
      headers[name] = headers[name] ? `${headers[name]}, ${value}` : value;
    }
  }
  return headers;
}

function serve(web, pathname) {
  if (web.standIn) {
    return { status: 200, contentType: TYPES['.html'], body: `<!DOCTYPE html><h1>${web.host}</h1><script defer src="https://${STATS}/script.js" data-website-id="${web.id}"></script>` };
  }
  let file = path.join(web.dist, decodeURIComponent(pathname));
  if (pathname.endsWith('/')) file = path.join(file, 'index.html');
  const found = fs.existsSync(file) && fs.statSync(file).isFile();
  if (!found) file = path.join(web.dist, '404.html');
  return {
    status: found ? 200 : 404,
    headers: { ...headersFor(web.dist, pathname), 'content-type': TYPES[path.extname(file)] || 'application/octet-stream' },
    body: fs.readFileSync(file),
  };
}

// How the measurement service answers.
const ANSWERS = {
  refused: route => route.abort('connectionrefused'),
  'error 503': route => route.fulfill({ status: 503, headers: { 'access-control-allow-origin': '*' }, body: 'Service Unavailable' }),
  'no answer': () => {},
  blocked: route => route.abort('blockedbyclient'),
};

class Visitor {
  constructor(context, { service, serviceData }) {
    this.context = context;
    this.service = service; // how the whole service fails, if it does
    this.serviceData = serviceData; // the script arrives and only the data fails
    this.attempts = []; // requests to the measurement service: "GET /script.js"
    this.sent = []; // all that those requests carry: address, headers and body
    this.received = []; // the data that the service got
    this.mails = []; // each time the mail program is opened
    this.unexpected = []; // requests to third parties, or writes to the web itself
    this.errors = []; // uncaught errors in the pages
  }

  async start() {
    // Chromium asks for a mailto: address when it hands it to the system. If a
    // script cancels the click, there is no such request.
    this.context.on('request', r => { if (r.url().startsWith('mailto:')) this.mails.push(r.url()); });
    this.context.on('weberror', e => this.errors.push(e.error().message));
    await this.context.route('**/*', route => this.answer(route));
    this.page = await this.context.newPage();
    return this;
  }

  async answer(route) {
    const request = route.request();
    const url = new URL(request.url());
    if (url.host === STATS) return this.measure(route, request, url);
    const web = [...WEBS, ...NEIGHBOURS].find(w => w.host === url.host);
    if (web && request.method() === 'GET') return route.fulfill(serve(web, url.pathname));
    // Leaving to another web is the visitor's decision, not data we send.
    if (web || !request.isNavigationRequest()) this.unexpected.push(`${request.method()} ${url.origin}${url.pathname}`);
    return route.abort();
  }

  async measure(route, request, url) {
    const what = `${request.method()} ${url.pathname}`;
    this.attempts.push(what);
    this.sent.push({ what, url: url.href, headers: request.headers(), body: request.postData() });
    if (this.service) return ANSWERS[this.service](route);
    if (what === 'GET /script.js') return route.fulfill({ contentType: TYPES['.js'], body: TRACKER });
    if (what !== 'POST /api/send') {
      this.unexpected.push(`${request.method()} ${url.href}`);
      return route.fulfill({ status: 404 });
    }
    if (this.serviceData) return ANSWERS[this.serviceData](route);
    const { type, payload } = request.postDataJSON();
    this.received.push({ type, payload, session: request.headers()['x-umami-cache'] });
    return route.fulfill({ json: { cache: `session-of-${payload.website}` }, headers: { 'access-control-allow-origin': '*' } });
  }

  open(web, pathname, options) {
    return this.page.goto(`https://${web.host}${pathname}`, options);
  }

  // The main invitation to write of a page.
  mailLink() {
    return this.page.locator(`main ${MAIL_LINK}`).filter({ visible: true }).first();
  }

  get visits() { return this.received.filter(r => r.type === 'event' && !r.payload.name).map(seen); }
  get clicks() { return this.received.filter(r => r.type === 'event' && r.payload.name).map(r => ({ ...seen(r), name: r.payload.name })); }

  async expectVisits(expected) { await expect.poll(() => this.visits, { message: 'visits counted' }).toEqual(expected); }
  async expectClicks(expected) { await expect.poll(() => this.clicks, { message: 'clicks to write counted' }).toEqual(expected); }

  // The mail opens once, soon after the click.
  async expectMailOpens() {
    await expect.poll(() => this.mails, { message: 'the mail opens', timeout: 2_000 }).toEqual(['mailto:hola@fikua.com']);
    await sleep(300);
    expect(this.mails, 'the mail opens only once').toHaveLength(1);
  }

  async expectPageWorks(web) {
    await expect(this.page.locator('h1')).toBeVisible();
    await expect(this.mailLink()).toBeVisible();
    if (!web.phoneMenu) return;
    const size = this.page.viewportSize();
    await this.page.setViewportSize({ width: 390, height: 800 });
    const button = this.page.locator('button[aria-controls="menu-panel"]');
    // Retried: the script of the page can arrive after the button is visible.
    await expect(async () => {
      if (await button.getAttribute('aria-expanded') !== 'true') await button.click();
      await expect(button, 'the phone menu opens').toHaveAttribute('aria-expanded', 'true', { timeout: 100 });
    }).toPass({ timeout: 3_000 });
    await expect(this.page.locator('#menu-panel')).toBeVisible();
    await this.page.keyboard.press('Escape');
    await this.page.setViewportSize(size);
  }
}

// What the service learns from a request: which web, and which page.
function seen({ payload }) {
  return { website: payload.website, hostname: payload.hostname, page: new URL(payload.url, `https://${payload.hostname}`).pathname };
}

const visitTo = (web, page) => ({ website: web.id, hostname: web.host, page });
const clickOn = (web, page) => ({ ...visitTo(web, page), name: 'mail' });

const test = base.extend({
  // newVisitor({ doNotTrack, service, serviceData }): each one is a new browser profile.
  newVisitor: async ({ browser }, use) => {
    const visitors = [];
    await use(async ({ doNotTrack, ...options } = {}) => {
      const context = await browser.newContext(doNotTrack ? { extraHTTPHeaders: { DNT: '1' } } : {});
      // What Chromium does when its "Do Not Track" setting is on.
      if (doNotTrack) await context.addInitScript(() => Object.defineProperty(Navigator.prototype, 'doNotTrack', { get: () => '1' }));
      const visitor = await new Visitor(context, options).start();
      visitors.push(visitor);
      return visitor;
    });
    await Promise.all(visitors.map(v => v.context.close()));
    expect(visitors.flatMap(v => v.unexpected), 'requests to third parties, or writes to the web itself').toEqual([]);
  },
});

module.exports = { test, expect, sleep, serve, visitTo, clickOn, MAIL_LINK, STATS };
