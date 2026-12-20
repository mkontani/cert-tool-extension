import { AsnConvert } from '@peculiar/asn1-schema';
import { Certificate, CertificatePolicies, id_ce_certificatePolicies, type Name } from '@peculiar/asn1-x509';
import { displayText, nameFor } from './format';

/**
 * How much the CA checked about who holds a TLS certificate, by the CA/Browser Forum's reserved policy identifiers
 * (TLS BR §7.1.6.1): only control of the domain (DV), or also the organization (OV), the person (IV),
 * or the organization under the stricter EV Guidelines (EV). None of them says whether the site itself is safe.
 */
export type ValidationLevel = 'DV' | 'OV' | 'IV' | 'EV';

export interface Validation {
    /**
     * Left out when the certificate states none of the levels, as certificates from private CAs often do not,
     * or more than one, which the BRs forbid, so it cannot be told which applies.
     */
    readonly level?: ValidationLevel;
    /** Whom the CA verified, for OV, IV and EV, as the subject names them: "Example Inc. (US)". */
    readonly holder?: string;
}

const LEVELS: Readonly<Record<string, ValidationLevel>> = {
    '2.23.140.1.2.1': 'DV',
    '2.23.140.1.2.2': 'OV',
    '2.23.140.1.2.3': 'IV',
    '2.23.140.1.1': 'EV',
};

const OID_SURNAME = '2.5.4.4';
const OID_COUNTRY = '2.5.4.6';
const OID_ORGANIZATION = '2.5.4.10';
const OID_GIVEN_NAME = '2.5.4.42';

/** The values of one attribute type in a name, in order, each as it can be shown faithfully. */
const valuesOf = (name: Name, type: string): string[] =>
    name.flatMap(rdn => rdn.filter(atv => atv.type === type).map(atv => displayText(atv.value.toString())));

/** The levels the certificatePolicies extension states, in its order. */
function levelsOf(cert: Certificate): ValidationLevel[] {
    const extension = cert.tbsCertificate.extensions?.find(ext => ext.extnID === id_ce_certificatePolicies);
    if (!extension) return [];
    return AsnConvert.parse(extension.extnValue.buffer, CertificatePolicies).flatMap(policy => {
        const level = nameFor(LEVELS, policy.policyIdentifier);
        return level ? [level] : [];
    });
}

/** The person for IV, the organization for OV and EV, as the BRs (§7.1.2.7) have the subject name them. */
const holderNameOf = (subject: Name, level: ValidationLevel): string =>
    level === 'IV'
        ? [...valuesOf(subject, OID_GIVEN_NAME), ...valuesOf(subject, OID_SURNAME)].join(' ')
        : valuesOf(subject, OID_ORGANIZATION).join(', ');

/** A DV subject names no one the CA checked, even when it has an organization name, which the BRs do not allow there. */
function holderOf(subject: Name, level: ValidationLevel): string | undefined {
    if (level === 'DV') return undefined;
    const name = holderNameOf(subject, level);
    if (!name) return undefined;
    const [country] = valuesOf(subject, OID_COUNTRY);
    return country ? `${name} (${country})` : name;
}

/**
 * The validation level a DER certificate states, and whom it names as verified.
 * Only meaningful for a certificate a browser accepted: anyone can put these identifiers in a certificate of their own.
 * @throws for bytes that are not a certificate, or a malformed certificatePolicies extension.
 */
export function validationOf(der: Uint8Array): Validation {
    const cert = AsnConvert.parse(der, Certificate);
    const levels = new Set(levelsOf(cert));
    const [level] = levels;
    if (levels.size !== 1 || level === undefined) return {};
    const holder = holderOf(cert.tbsCertificate.subject, level);
    return holder ? { level, holder } : { level };
}
