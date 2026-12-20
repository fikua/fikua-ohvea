import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';

it('licenses.txt names every library of the wallet', () => {
    const { dependencies } = JSON.parse(readFileSync('package.json', 'utf8')) as { dependencies: Record<string, string> };
    const licenses = readFileSync('public/licenses.txt', 'utf8');
    for (const name of Object.keys(dependencies)) expect(licenses).toContain(`\n${name}\n`);
});
