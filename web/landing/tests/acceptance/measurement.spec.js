// fikua/fikua-website#26: how many visits click to write, in each web.
const fs = require('fs');
const path = require('path');
const { test, expect, sleep, serve, visitTo, clickOn, MAIL_LINK, STATS } = require('./support.js');
const { WEBS, NEIGHBOURS, LANGS } = require('./webs.js');

// Opens a page and clicks its main link to write, as someone the service counts.
async function visitAndWrite(visitor, web, address, page = address) {
  await visitor.open(web, address);
  await visitor.expectVisits([visitTo(web, page)]);
  await visitor.mailLink().click();
  await visitor.expectClicks([clickOn(web, page)]);
}

for (const web of WEBS) {
  const home = '/ca/';

  test.describe(web.host, () => {
    for (const page of web.contactPages) {
      test(`Example 1: on ${web.host}${page}, each link to write opens the mail and adds one visit and one click`, async ({ newVisitor }) => {
        const reader = await newVisitor();
        await reader.open(web, page);
        const count = await reader.page.locator(MAIL_LINK).filter({ visible: true }).count();
        expect(count, 'links to write in the page').toBeGreaterThan(0);
        for (let i = 0; i < count; i++) {
          const visitor = await newVisitor();
          await visitor.open(web, page);
          await visitor.expectVisits([visitTo(web, page)]);
          await visitor.page.locator(MAIL_LINK).filter({ visible: true }).nth(i).click();
          await visitor.expectMailOpens();
          await visitor.expectClicks([clickOn(web, page)]);
          expect(visitor.visits.filter(v => v.page === page), 'the click is not another visit').toHaveLength(1);
        }
      });
    }

    if (web.mailInPhoneMenu) {
      test('Example 1: the link to write of the phone menu opens the mail and adds one click', async ({ newVisitor }) => {
        const visitor = await newVisitor();
        await visitor.page.setViewportSize({ width: 390, height: 800 });
        await visitor.open(web, home);
        await visitor.expectVisits([visitTo(web, home)]);
        await visitor.page.locator('button[aria-controls="menu-panel"]').click();
        await visitor.page.locator(`#menu-panel ${MAIL_LINK}`).click();
        await visitor.expectMailOpens();
        await visitor.expectClicks([clickOn(web, home)]);
      });
    }

    for (const lang of LANGS) {
      test(`Example 1: every page in ${lang} counts its visit once`, async ({ newVisitor }) => {
        const pages = [...fs.readFileSync(path.join(web.dist, 'sitemap.xml'), 'utf8').matchAll(/<loc>([^<]+)<\/loc>/g)]
          .map(m => new URL(m[1]).pathname).filter(p => p.startsWith(`/${lang}/`));
        expect(pages).toContain(`/${lang}/`);
        const visitor = await newVisitor();
        for (const [i, page] of pages.entries()) {
          await visitor.open(web, page);
          await visitor.expectVisits(pages.slice(0, i + 1).map(p => visitTo(web, p)));
        }
        expect(visitor.clicks, 'a visit alone is not a click').toEqual([]);
      });
    }

    test('Example 2: a person who visits two webs is counted in each one, with nothing that relates them', async ({ newVisitor }) => {
      const other = NEIGHBOURS.find(w => w.host === web.neighbour);
      const visitor = await newVisitor();
      await visitor.open(other, home);
      await visitor.expectVisits([visitTo(other, home)]);
      await visitor.open(web, home);
      await visitor.expectVisits([visitTo(other, home), visitTo(web, home)]);
      await visitor.mailLink().click();
      await visitor.expectClicks([clickOn(web, home)]);

      for (const { payload, session } of visitor.received) {
        expect(payload.id, 'no identifier of the person').toBeUndefined();
        expect([undefined, `session-of-${payload.website}`], 'no session of the other web').toContain(session);
      }
      const here = visitor.received.filter(r => r.payload.website === web.id);
      expect(JSON.stringify(here), 'the data of a web does not name the id of the other').not.toContain(other.id);
    });

    test('Example 3: with "Do Not Track", all works the same and the visit is not counted', async ({ newVisitor }) => {
      // The same steps without "Do Not Track" are counted: the zero below means something.
      await visitAndWrite(await newVisitor(), web, home);

      const visitor = await newVisitor({ doNotTrack: true });
      await visitor.open(web, home);
      await visitor.expectPageWorks(web);
      await visitor.mailLink().click();
      await visitor.expectMailOpens();
      await sleep(700);
      expect(visitor.attempts.filter(a => a.startsWith('POST')), 'data sent').toEqual([]);
      expect(visitor.errors, 'errors in the page').toEqual([]);
    });

    test('Example 3: with a browser that blocks the measurement, all works the same and the visit is not counted', async ({ newVisitor }) => {
      const visitor = await newVisitor({ service: 'blocked' });
      await visitor.open(web, home);
      await expect.poll(() => visitor.attempts, { message: 'the web tries to measure, and the browser blocks it' }).toContain('GET /script.js');
      await visitor.expectPageWorks(web);
      await visitor.mailLink().click();
      await visitor.expectMailOpens();
      await sleep(700);
      expect(visitor.received, 'data received').toEqual([]);
      expect(visitor.errors, 'errors in the page').toEqual([]);
    });

    for (const failure of ['refused', 'error 503', 'no answer']) {
      test(`Example 4: with the measurement service down (${failure}), the page loads and the mail opens`, async ({ newVisitor }) => {
        const visitor = await newVisitor({ service: failure });
        await visitor.open(web, home, { waitUntil: 'commit' });
        await expect.poll(() => visitor.attempts, { message: 'the web tries to measure' }).toContain('GET /script.js');
        await visitor.expectPageWorks(web);
        await visitor.mailLink().click();
        await visitor.expectMailOpens();
        expect(visitor.errors, 'errors in the page').toEqual([]);
      });

      test(`Example 4: with the service down after its script arrives (${failure}), the page loads and the mail opens`, async ({ newVisitor }) => {
        const visitor = await newVisitor({ serviceData: failure });
        await visitor.open(web, home, { waitUntil: 'commit' });
        await expect.poll(() => visitor.attempts, { message: 'the web tries to send the visit' }).toContain('POST /api/send');
        await visitor.expectPageWorks(web);
        await visitor.mailLink().click();
        await visitor.expectMailOpens();
        expect(visitor.errors, 'errors in the page').toEqual([]);
      });
    }

    test('Never: cookies or identifiers in the browser', async ({ newVisitor }) => {
      const [first, second] = [await newVisitor(), await newVisitor()];
      for (const visitor of [first, second]) {
        await visitAndWrite(visitor, web, home);
        expect(await visitor.context.cookies(), 'cookies').toEqual([]);
        expect(await visitor.page.evaluate(async () => ({
          local: { ...localStorage },
          session: { ...sessionStorage },
          databases: (await indexedDB.databases()).map(d => d.name),
          caches: await caches.keys(),
          workers: (await navigator.serviceWorker.getRegistrations()).length,
          windowName: window.name,
        })), 'stored in the browser').toEqual({ local: {}, session: {}, databases: [], caches: [], workers: 0, windowName: '' });
      }
      const data = visitor => visitor.received.map(r => r.payload);
      expect(data(second), 'two browsers send the same data: nothing tells them apart').toEqual(data(first));
    });

    test('Never: identifiers of an advert, or a fragment of the address, sent to the measurement service', async ({ newVisitor }) => {
      const visitor = await newVisitor();
      await visitAndWrite(visitor, web, `${home}?gclid=SECRET-1&fbclid=SECRET-2#SECRET-3`, home);
      // The next page knows the full address of this one, as its referrer.
      await visitor.page.evaluate(() => location.assign('/es/'));
      await visitor.expectVisits([visitTo(web, home), visitTo(web, '/es/')]);
      expect(JSON.stringify(visitor.sent).match(/gclid|fbclid|SECRET-\d/g), 'identifiers sent').toBeNull();
    });

    test('Never: a visit counted from a copy of the web in another host', async ({ newVisitor }) => {
      // The same steps in the real host are counted: the zero below means something.
      await visitAndWrite(await newVisitor(), web, home);

      const copy = { ...web, host: `preview.${web.host}` };
      const visitor = await newVisitor();
      await visitor.context.route(`https://${copy.host}/**`, route => route.fulfill(serve(copy, new URL(route.request().url()).pathname)));
      await visitor.open(copy, home);
      await visitor.mailLink().click();
      await visitor.expectMailOpens();
      await sleep(700);
      expect(visitor.attempts.filter(a => a.startsWith('POST')), 'data sent').toEqual([]);
    });

    test('Never: cookies sent to the measurement service, also if the browser already holds one', async ({ newVisitor }) => {
      const visitor = await newVisitor();
      await visitor.context.addCookies([{ name: 'person', value: '1', domain: STATS, path: '/', secure: true, sameSite: 'None' }]);
      await visitAndWrite(visitor, web, home);
      expect(visitor.attempts).toEqual(['GET /script.js', 'POST /api/send', 'POST /api/send']);
      expect(visitor.sent.filter(r => r.headers.cookie).map(r => r.what), 'requests with a cookie').toEqual([]);
    });

    test('Never: data to third parties', async ({ newVisitor }) => {
      const visitor = await newVisitor();
      const pages = fs.readdirSync(web.dist, { recursive: true }).filter(f => f.endsWith('.html')).map(f => `/${f.replace(/index\.html$/, '')}`);
      expect(pages).toContain(home);
      const allowed = new Set();
      for (const page of pages) {
        const tab = await visitor.context.newPage();
        const response = await tab.goto(`https://${web.host}${page}`, { waitUntil: 'commit' });
        for (const [origin] of response.headers()['content-security-policy'].matchAll(/https?:\/\/[^\s;]+/g)) allowed.add(origin);
        await tab.waitForLoadState('load');
        await tab.close();
      }
      expect(visitor.unexpected, 'requests to third parties').toEqual([]);
      expect([...allowed].filter(origin => origin !== `https://${STATS}`), 'third parties that the security policy lets in').toEqual([]);
    });
  });
}
