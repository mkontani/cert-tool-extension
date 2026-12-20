import { describe, expect, it } from 'vitest';
import { validationOf } from '../../inspector/validation';
import { LEAF_B64 } from '../siteFixtures';
import {
    DV_LEAF_B64,
    DV_WITH_ORGANIZATION_LEAF_B64,
    EV_LEAF_B64,
    IV_LEAF_B64,
    MALFORMED_POLICIES_LEAF_B64,
    OV_BIDI_LEAF_B64,
    OV_LEAF_B64,
    OV_NO_COUNTRY_LEAF_B64,
    OV_NO_ORGANIZATION_LEAF_B64,
    PRIVATE_LEAF_B64,
    TWO_LEVELS_LEAF_B64,
} from '../validationFixtures';

const der = (base64: string) => new Uint8Array(Buffer.from(base64, 'base64'));

describe('validationOf', () => {
    it('reads a domain-validated certificate, which names no one', () => {
        expect(validationOf(der(DV_LEAF_B64))).toEqual({ level: 'DV' });
    });

    it('names no one for a DV certificate, even when its subject has an organization name', () => {
        expect(validationOf(der(DV_WITH_ORGANIZATION_LEAF_B64))).toEqual({ level: 'DV' });
    });

    it('names the organization of an OV certificate, next to the CA’s own policy', () => {
        expect(validationOf(der(OV_LEAF_B64))).toEqual({ level: 'OV', holder: 'Example Inc. (US)' });
    });

    it('finds the EV policy when the CA’s own policy comes first', () => {
        expect(validationOf(der(EV_LEAF_B64))).toEqual({ level: 'EV', holder: 'Example Inc. (US)' });
    });

    it('names the person of an individual-validated certificate', () => {
        expect(validationOf(der(IV_LEAF_B64))).toEqual({ level: 'IV', holder: 'Taro Yamada (JP)' });
    });

    it('leaves the country out when the subject has none', () => {
        expect(validationOf(der(OV_NO_COUNTRY_LEAF_B64))).toEqual({ level: 'OV', holder: 'Example Inc.' });
    });

    it('names no one when an OV subject has no organization', () => {
        expect(validationOf(der(OV_NO_ORGANIZATION_LEAF_B64))).toEqual({ level: 'OV' });
    });

    it('shows an organization name with a hidden character as its bytes', () => {
        expect(validationOf(der(OV_BIDI_LEAF_B64))).toEqual({
            level: 'OV',
            holder: '(Hex) 45:78:61:6D:70:6C:65:E2:80:AE:49:6E:63:2E (US)',
        });
    });

    it('states no level for a certificate without certificatePolicies', () => {
        expect(validationOf(der(LEAF_B64))).toEqual({});
    });

    it('states no level when only a CA’s own policy is listed', () => {
        expect(validationOf(der(PRIVATE_LEAF_B64))).toEqual({});
    });

    it('states no level when the certificate claims two at once', () => {
        expect(validationOf(der(TWO_LEVELS_LEAF_B64))).toEqual({});
    });

    it('throws for a certificatePolicies extension that cannot be decoded', () => {
        expect(() => validationOf(der(MALFORMED_POLICIES_LEAF_B64))).toThrow();
    });

    it('throws for bytes that are not a certificate', () => {
        expect(() => validationOf(new Uint8Array([0x30, 0x03, 0x02, 0x01]))).toThrow();
    });
});
