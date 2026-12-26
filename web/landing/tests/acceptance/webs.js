// The web this folder publishes, and what the visitor sees in it.
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const LANGS = ['ca', 'es', 'en'];

const WEBS = [
  {
    host: 'ohvea.fikua.com',
    id: 'fa45b169-2e6c-46e6-bad2-dbe68cd99a35',
    dist: path.join(ROOT, 'dist'),
    phoneMenu: false,
    contactPages: LANGS.map(l => `/${l}/`),
    neighbour: 'trust.fikua.com',
  },
];

module.exports = {
  BUILDS: [path.join(ROOT, 'build.js')],
  LANGS,
  WEBS,
  // trust.fikua.com lives in another repository: a stand-in page with the real tracker.
  NEIGHBOURS: [{ host: 'trust.fikua.com', id: 'e830f654-9213-4e99-a941-173156c80567', standIn: true, contactPages: ['/ca/'] }],
};
