const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: './tests',
  globalSetup: './tests/acceptance/build.js',
  outputDir: './node_modules/.playwright',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  timeout: 20_000,
  expect: { timeout: 3_000 },
  reporter: 'list',
});
