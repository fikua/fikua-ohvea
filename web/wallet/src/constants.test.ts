import { describe, expect, it } from 'vitest';
import { ISSUER_BASE, WALLET_PROVIDER_BASE } from './constants';

describe('build-time hosts', () => {
    it('default to the Fikua Ohvea hosts', () => {
        expect(ISSUER_BASE).toBe('https://ohvea-issuer.fikua.com');
        expect(WALLET_PROVIDER_BASE).toBe('https://ohvea-wallet-provider.fikua.com/wallet-provider');
    });
});
