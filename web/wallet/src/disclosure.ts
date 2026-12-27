// The policy of an issuer about who may see its credential (ETSI TS 119 472-3
// §4.2.5; ARF 3.0, EDP_01 to EDP_10). The wallet compares and warns; the person
// decides. The member names are of Ohvea: ETSI defines only the contents.
import 'reflect-metadata'; // @peculiar/x509 needs it before its own import
import { X509Certificate } from '@peculiar/x509';
import type { CheckedRegistration } from './registration';

export interface DisclosurePolicy {
    id: string;
    description?: string;
    info_uri?: string;
    no_restrictions?: boolean;
    authorized_relying_parties?: { identifier: string; service: string }[];
    authorized_entitlements?: string[];
    roots_of_trust?: { issuer: string; serial_number: string }[];
}

/**
 * Whether the policy lets this service see the credential. Without a registration
 * certificate nobody meets a policy with restrictions. When the policy has more
 * than one list, each one has to be met.
 */
export function allows(policy: DisclosurePolicy | undefined, checked: CheckedRegistration | null): boolean {
    if (!policy || policy.no_restrictions) return true;
    const { authorized_relying_parties: parties, authorized_entitlements: entitlements, roots_of_trust: roots } = policy;
    if (!checked) return false;
    const { registration, x5c } = checked;
    if (parties && !parties.some(p => p.identifier === registration.sub && p.service === registration.service_id)) return false;
    if (entitlements && !entitlements.some(e => registration.entitlements?.includes(e))) return false;
    if (roots) {
        const signers = x5c.map(der => new X509Certificate(der));
        const serial = (s: string) => s.toLowerCase().replace(/^0+/, '');
        if (!roots.some(r => signers.some(c => c.issuer === r.issuer && serial(c.serialNumber) === serial(r.serial_number)))) return false;
    }
    return Boolean(parties || entitlements || roots);
}
