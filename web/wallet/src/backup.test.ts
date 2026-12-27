import { describe, expect, it } from 'vitest';
import { entryOf, exportActivity, exportWallet, openMigration } from './backup';
import { channelsOf, channelUrl, deletion, describe as describeOperation, presentation } from './history';
import type { Registration } from './registration';
import { sdJwt } from './test/credentials';
import type { ActivityEntry } from './types';

const PASSWORD = 'correct horse battery';
const asker = { name: 'Shop', identifier: 'VATES-1', country: 'ES', service: 's' };
const entry = (transaction?: ActivityEntry['transaction']): ActivityEntry => ({
    id: 1, action: 'Credential presented', credentialName: 'PID', issuerOrVerifier: 'Shop', type: 'presented', timestamp: Date.UTC(2026, 0, 2, 3, 4, 5), details: null, transaction,
});
const padro = sdJwt('urn:padro', { city: 'Barcelona' }, { claims: { city: 'Barcelona' }, issuer: 'https://padro.test' });
const pid = sdJwt('urn:eudi:pid:1', { name: 'Ada' }, { claims: { name: 'Ada' }, provider: { identifier: 'P', type: 'PIDProvider', name: 'Police' } });

describe('the files of the wallet', () => {
    it('go to another wallet encrypted, without keys or values, the PID first', async () => {
        const file = await exportWallet([entry()], [padro, pid], PASSWORD);
        expect(file.split('.')).toHaveLength(5);
        const data = await openMigration(file + '\n', PASSWORD);
        expect(data.listOfCredentials.map(c => c.credentialIdentifier)).toEqual(['urn:eudi:pid:1', 'urn:padro']);
        expect(data.listOfCredentials[1]).toMatchObject({ format: 'dc+sd-jwt', supplyPointURL: 'https://padro.test' });
        expect(JSON.stringify(data)).not.toMatch(/Ada|Barcelona|eyJ/);
        expect(entryOf(data.transactionLog[0])).toMatchObject({ timestamp: entry().timestamp, transaction: { transactionIdentifier: `activity-${entry().timestamp}-1` } });
    });

    it('do not open with another password, or when they are something else', async () => {
        const file = await exportWallet([], [], PASSWORD);
        for (const [f, p] of [[file, 'another password'], ['hello', PASSWORD], [await exportActivity([], PASSWORD), PASSWORD]]) {
            await expect(openMigration(f, p)).rejects.toThrow('not correct');
        }
        await expect(exportActivity([], 'short')).rejects.toThrow('12 characters');
    });

    it('do not take the wallet to an address that is not https', async () => {
        const file = await exportWallet([], [{ ...pid, issuer: 'javascript:alert(1)' }], PASSWORD);
        await expect(openMigration(file, PASSWORD)).rejects.toThrow('not correct');
    });
}, 30_000);

describe('the operations', () => {
    const registration = {
        name: 'Shop S.L.', sub: 'VATES-1', support_uri: 'https://shop.test/gdpr', supervisory_authority: { name: 'AEPD', email: 'a@aepd.test', phone: '+34 900 100 200' },
        act: { sub: 'VATES-2', name: 'Broker' },
    } as Registration;

    it('say who asked, through whom, and which authority there is', () => {
        const t = presentation(asker, registration, [{ credentialIdentifier: 'pid', claims: ['name'] }], [], 'refused');
        expect(t).toMatchObject({
            transactionResult: 'NotCompleted', interactingPartyName: 'Shop S.L.', isIntermediary: true, intermediaryName: 'Broker', dpaName: 'AEPD',
        });
        expect(describeOperation(t)).toContain('Broker');
        expect(channelsOf(t.dpaContact)).toEqual([{ kind: 'mail', target: 'a@aepd.test' }, { kind: 'phone', target: '+34900100200' }]);
        expect(presentation(asker, null, [], []).interactingPartyName).toBe('Shop');
        expect(deletion(pid)).toMatchObject({ credentialIssuerName: 'Police', transactionType: 'CredentialDeletion' });
    });

    it('open only web, mail and phone addresses, with the text of the mail escaped', () => {
        expect(channelsOf(['javascript:alert(1)', 'http://x.test', 'ES', 'a@b.test?cc=evil@x.test', 'mailto:a@b.test', 'tel:+34900100200']))
            .toEqual([{ kind: 'mail', target: 'a@b.test' }, { kind: 'phone', target: '+34900100200' }]);
        expect(channelUrl({ kind: 'mail', target: 'a@b.test' }, 'S & T', 'x\n&cc=y')).toBe('mailto:a@b.test?subject=S%20%26%20T&body=x%0A%26cc%3Dy');
        expect(channelUrl({ kind: 'phone', target: '+34900' }, '', '')).toBe('tel:+34900');
    });
});
