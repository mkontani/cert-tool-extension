import { useMemo } from 'react';
import { AlertTriangle, Lock } from 'lucide-react';
import { validationOf, type Validation, type ValidationLevel } from '../inspector/validation';
import { derOf, describeConnection } from '../site/display';
import type { SiteCertificates } from '../site/messages';

interface SiteSummaryProps {
    readonly site: SiteCertificates;
    /** Whether the chain ends at a self-issued root; Chrome leaves the root out for some sites. */
    readonly endsAtRoot: boolean;
}

/** The host of an https:// origin, e.g. "www.example.com". */
const hostOf = (origin: string): string => origin.slice('https://'.length);

function TrustNote({ site, endsAtRoot }: SiteSummaryProps) {
    if (!site.trusted) {
        return (
            <div role="alert" style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: '#fcd34d', marginTop: '0.4rem' }}>
                <AlertTriangle size={14} aria-hidden="true" style={{ flex: 'none' }} />
                Chrome did not accept this certificate. You may have clicked past a security warning for this site.
            </div>
        );
    }
    return (
        <div style={{ color: '#94a3b8', marginTop: '0.4rem' }}>
            {endsAtRoot
                ? 'Verified by Chrome, from the leaf up to a root it trusts.'
                : 'Verified by Chrome. Its chain for this site stops below the root, so the root certificate is not listed.'}
        </div>
    );
}

/** What the CA checked at each level, as a sentence that ends with whom it verified, when the certificate names them. */
const LEVEL_TEXT: Readonly<Record<ValidationLevel, (holder: string) => string>> = {
    DV: () => 'Domain Validated: the CA checked only that the requester controls this domain, not who runs the site.',
    OV: holder => `Organization Validated: the CA also verified the organization behind this domain${holder}.`,
    IV: holder => `Individual Validated: the CA also verified the person behind this domain${holder}.`,
    EV: holder => `Extended Validation: the CA verified the organization behind this domain${holder}, under the stricter EV Guidelines.`,
};

/** For a certificate that states no level, or more than one, which the BRs forbid. */
const NO_LEVEL = 'The certificate states no single CA/Browser Forum validation level (DV, OV, IV or EV), as is common for certificates from private CAs.';

const describeValidation = ({ level, holder }: Validation): string =>
    level ? LEVEL_TEXT[level](holder ? `, ${holder}` : '') : NO_LEVEL;

/**
 * The validation level of the leaf, for a chain Chrome accepted; anyone can write a level into a certificate Chrome did not.
 * Chrome also accepts chains to roots installed on the computer, such as an HTTPS-inspecting proxy's, and CDP does not say
 * whether a root is public, so for those the level is whatever that root's certificates state.
 * Null when the leaf cannot be read, which the Inspector below the summary then reports.
 */
function leafValidation(site: SiteCertificates): Validation | null {
    const [leaf] = site.chain;
    if (!site.trusted || leaf === undefined) return null;
    try {
        return validationOf(derOf(leaf));
    } catch (e: unknown) {
        console.warn("Cert Tool: could not read the validation level of the site's certificate", e);
        return null;
    }
}

/** What the chain below belongs to: the site, how its connection is secured, whether Chrome accepted the certificate, and what the CA checked. */
export default function SiteSummary({ site, endsAtRoot }: SiteSummaryProps) {
    const host = hostOf(site.origin);
    const validation = useMemo(() => leafValidation(site), [site]);
    return (
        <section aria-label={`Certificate of ${host}`} style={{
            marginBottom: '1rem', padding: '0.75rem 1rem', borderRadius: '8px',
            background: 'rgba(6, 182, 212, 0.08)', border: '1px solid rgba(6, 182, 212, 0.25)', fontSize: '0.85rem',
        }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600, color: 'white', wordBreak: 'break-all' }}>
                <Lock size={16} color="#06b6d4" aria-hidden="true" style={{ flex: 'none' }} /> {host}
                {/* The sentence below says the same, so screen readers skip the badge. */}
                {validation?.level && <span className="validation-badge" data-level={validation.level} aria-hidden="true">{validation.level}</span>}
            </div>
            <div style={{ color: '#cbd5e1', marginTop: '0.25rem' }}>{describeConnection(site.connection)}</div>
            {site.via === 'cert-tool' && (
                <div style={{ color: '#94a3b8', marginTop: '0.25rem' }}>
                    Read over Cert Tool's own connection to the site, since another extension's frame on this page keeps Cert Tool out of the tab.
                </div>
            )}
            <TrustNote site={site} endsAtRoot={endsAtRoot} />
            {validation && <div style={{ color: '#cbd5e1', marginTop: '0.4rem', overflowWrap: 'anywhere' }}>{describeValidation(validation)}</div>}
        </section>
    );
}
