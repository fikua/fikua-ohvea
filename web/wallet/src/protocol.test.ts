import { afterEach, describe, it, expect, vi } from 'vitest';
import { PRE_AUTH_GRANT } from './constants';
import {
    presentationRequestFromUrl,
    parseCredentialOfferFromUrl,
    analyzeGrant,
    getPreAuthCode,
    getPreAuthTxCode,
    notifyIssuer,
} from './protocol';
import type { CredentialOffer } from './types';

describe('parseCredentialOfferFromUrl', () => {
    it('parses credential_offer from query params (by_value)', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['eu.europa.ec.eudi.pid.1'],
            grants: {
                [PRE_AUTH_GRANT]: {
                    'pre-authorized_code': 'abc123',
                },
            },
        };
        const params = new URLSearchParams({
            credential_offer: JSON.stringify(offer),
        });

        const result = parseCredentialOfferFromUrl(params);
        expect(result).not.toBeNull();
        expect(result!.source).toBe('by_value');
        expect(result!.offer).toEqual(offer);
        expect(result!.offerUri).toBeUndefined();
    });

    it('parses credential_offer_uri from query params (by_reference)', () => {
        const uri = 'https://issuer.example.com/offers/123';
        const params = new URLSearchParams({
            credential_offer_uri: uri,
        });

        const result = parseCredentialOfferFromUrl(params);
        expect(result).not.toBeNull();
        expect(result!.source).toBe('by_reference');
        expect(result!.offerUri).toBe(uri);
        expect(result!.offer).toBeUndefined();
    });

    it('returns null when no offer params present', () => {
        const params = new URLSearchParams({ code: 'xyz', state: 'abc' });
        expect(parseCredentialOfferFromUrl(params)).toBeNull();
    });

    it('prefers credential_offer over credential_offer_uri', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
        };
        const params = new URLSearchParams({
            credential_offer: JSON.stringify(offer),
            credential_offer_uri: 'https://issuer.example.com/offers/123',
        });

        const result = parseCredentialOfferFromUrl(params);
        expect(result!.source).toBe('by_value');
    });

    it('handles URL-encoded credential_offer', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
        };
        const encoded = encodeURIComponent(JSON.stringify(offer));
        const params = new URLSearchParams(`credential_offer=${encoded}`);

        const result = parseCredentialOfferFromUrl(params);
        expect(result!.offer!.credential_issuer).toBe('https://issuer.example.com');
    });
});

describe('analyzeGrant', () => {
    it('detects pre-authorized_code grant', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: {
                    'pre-authorized_code': 'code123',
                },
            },
        };

        const grant = analyzeGrant(offer);
        expect(grant.type).toBe('pre-authorized_code');
        expect((grant.data as { 'pre-authorized_code': string })['pre-authorized_code']).toBe('code123');
    });

    it('detects authorization_code grant', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                authorization_code: { issuer_state: 'state123' },
            },
        };

        const grant = analyzeGrant(offer);
        expect(grant.type).toBe('authorization_code');
        expect((grant.data as { issuer_state?: string }).issuer_state).toBe('state123');
    });

    it('prefers pre-authorized_code when both grants present', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: { 'pre-authorized_code': 'pre-code' },
                authorization_code: { issuer_state: 'state' },
            },
        };

        const grant = analyzeGrant(offer);
        expect(grant.type).toBe('pre-authorized_code');
    });

    it('throws when no supported grant type found', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
        };
        expect(() => analyzeGrant(offer)).toThrow('No supported grant type');
    });

    it('throws when grants is empty object', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {},
        };
        expect(() => analyzeGrant(offer)).toThrow('No supported grant type');
    });
});

describe('getPreAuthCode', () => {
    it('extracts pre-authorized_code from grant data', () => {
        const grant = analyzeGrant({
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: { 'pre-authorized_code': 'my-code' },
            },
        });
        expect(getPreAuthCode(grant)).toBe('my-code');
    });
});

describe('getPreAuthTxCode', () => {
    it('returns tx_code config when present', () => {
        const grant = analyzeGrant({
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: {
                    'pre-authorized_code': 'code',
                    tx_code: { length: 6, input_mode: 'numeric', description: 'Enter PIN' },
                },
            },
        });
        const txCode = getPreAuthTxCode(grant);
        expect(txCode).toBeDefined();
        expect(txCode!.length).toBe(6);
        expect(txCode!.input_mode).toBe('numeric');
    });

    it('returns undefined when no tx_code', () => {
        const grant = analyzeGrant({
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: { 'pre-authorized_code': 'code' },
            },
        });
        expect(getPreAuthTxCode(grant)).toBeUndefined();
    });
});

describe('presentationRequestFromUrl', () => {
    it('turns the wallet URL query into the openid4vp request it carries', () => {
        const params = new URLSearchParams('?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Frp.example%2Foid4vp%2Fv1%2Frequest%2F1');
        const uri = presentationRequestFromUrl(params);
        expect(uri).toMatch(/^openid4vp:\/\/\?/);
        const q = new URLSearchParams(uri!.substring(uri!.indexOf('?')));
        expect(q.get('client_id')).toBe('x509_hash:abc');
        expect(q.get('request_uri')).toBe('https://rp.example/oid4vp/v1/request/1');
    });

    it('returns null when the URL carries no request', () => {
        expect(presentationRequestFromUrl(new URLSearchParams('?credential_offer_uri=x'))).toBeNull();
    });
});

describe('notifyIssuer', () => {
    const issuer = { notification_endpoint: 'https://issuer.example.com/notify' };
    const token = { access_token: 'at', token_type: 'DPoP' };
    afterEach(() => vi.restoreAllMocks());

    it.each(['credential_accepted', 'credential_deleted'] as const)('sends %s during the issuance', async (event) => {
        const fetched = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response());
        await notifyIssuer(event, issuer, token, 'n-1');
        expect(fetched).toHaveBeenCalledOnce();
        const [url, init] = fetched.mock.calls[0];
        expect(url).toBe(issuer.notification_endpoint);
        expect((init!.headers as Record<string, string>).Authorization).toBe('DPoP at');
        expect(JSON.parse(init!.body as string)).toEqual({ notification_id: 'n-1', event });
    });

    it('sends nothing when the issuer does not ask for it, and does not fail', async () => {
        const fetched = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline'));
        vi.spyOn(console, 'warn').mockImplementation(() => {});
        await notifyIssuer('credential_accepted', issuer, token, undefined);
        await notifyIssuer('credential_accepted', {}, token, 'n-1');
        expect(fetched).not.toHaveBeenCalled();
        await expect(notifyIssuer('credential_accepted', issuer, token, 'n-1')).resolves.toBeUndefined();
    });
});
