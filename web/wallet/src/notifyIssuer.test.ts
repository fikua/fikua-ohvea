import { afterEach, describe, expect, it, vi } from 'vitest';
import { notifyIssuer } from './protocol';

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
