// Builds the webs once, before the tests: they always run on the current source.
const { execFileSync } = require('child_process');
const path = require('path');
const { BUILDS } = require('./webs.js');

module.exports = () => {
  for (const script of BUILDS) execFileSync(process.execPath, [script], { cwd: path.dirname(script) });
};
