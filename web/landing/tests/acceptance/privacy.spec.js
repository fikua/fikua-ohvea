// fikua/fikua-website#26: no web is measured before its privacy policy says so.
// The text of the policy is at fikua.com and its tests are in fikua-website.
const { test, expect } = require('./support.js');
const { WEBS: [ohvea], LANGS } = require('./webs.js');

for (const lang of LANGS) {
  test(`Never: ohvea.fikua.com measured without a link to its privacy policy (${lang})`, async ({ newVisitor }) => {
    const visitor = await newVisitor();
    await visitor.open(ohvea, `/${lang}/`);
    await expect(visitor.page.locator(`footer a[href="https://fikua.com/${lang}/legal/ohvea/privacy/"]`)).toBeVisible();
  });
}
