import { afterEach, describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import CertInspector from '../components/CertInspector';
import type { SiteCertApi } from '../components/SiteCertButton';
import { chainToPem } from '../site/display';
import { INTERMEDIATE_B64, LEAF_B64, SITE_CHAIN, SITE_ORIGIN } from './siteFixtures';
import { CA_CERT } from './lint/fixtures';
import { DV_LEAF_B64, EV_LEAF_B64, IV_LEAF_B64, OV_LEAF_B64, OV_NO_ORGANIZATION_LEAF_B64, TWO_LEVELS_LEAF_B64 } from './validationFixtures';

const connection = { protocol: 'TLS 1.3', keyExchange: '', keyExchangeGroup: 'X25519MLKEM768', cipher: 'AES_128_GCM' };

function fakeApi(site: Record<string, unknown> = {}): SiteCertApi {
    return {
        tabs: { query: vi.fn(() => Promise.resolve([{ id: 4, url: 'https://www.example.com/' }])) },
        runtime: { sendMessage: vi.fn(() => Promise.resolve({ ok: true, site: { origin: SITE_ORIGIN, chain: [...SITE_CHAIN], connection, trusted: true, via: 'tab', ...site } })) },
    } as unknown as SiteCertApi;
}

const input = () => screen.getByLabelText(/Input \(Certificate or CSR\)/i) as HTMLTextAreaElement;
const fieldValue = (label: string) => screen.getByText(label).nextElementSibling?.textContent;
const chainButtons = () => within(screen.getByRole('group', { name: 'Certificates in the input' })).getAllByRole('button');

async function showSite(site?: Record<string, unknown>) {
    render(<CertInspector siteApi={fakeApi(site)} />);
    fireEvent.click(screen.getByRole('button', { name: "Show this site's certificate" }));
    return screen.findByRole('region', { name: 'Certificate of www.example.com' });
}

describe("CertInspector with the current site's certificate", () => {
    afterEach(() => {
        vi.useRealTimers();
    });

    it('lists the chain from the leaf to the root', async () => {
        await showSite();
        expect(chainButtons().map(b => b.getAttribute('aria-label'))).toEqual([
            '1: www.example.com (leaf)',
            '2: Example Issuing CA (intermediate)',
            '3: Example Root CA (root)',
        ]);
        expect(fieldValue('Subject:')).toBe('commonName=www.example.com');
    });

    it('links each certificate to the one that issued it, with how long it stays valid', async () => {
        vi.useFakeTimers({ toFake: ['Date'] });
        vi.setSystemTime(new Date('2027-01-20T00:00:00Z'));
        await showSite();
        const group = screen.getByRole('group', { name: 'Certificates in the input' });
        expect(within(group).getAllByText('issued by')).toHaveLength(2);
        const [leaf, intermediate, root] = chainButtons();
        expect(within(leaf).getByText('19d left')).toHaveAttribute('data-state', 'expiring');
        expect(within(intermediate).getByText('1754d left')).toHaveAttribute('data-state', 'valid');
        expect(root).toHaveAccessibleDescription(/self-issued/);
    });

    it('shows each certificate of the chain', async () => {
        await showSite();
        fireEvent.click(screen.getByRole('button', { name: '3: Example Root CA (root)' }));
        expect(fieldValue('Subject:')).toBe('organizationName=Example Trust, commonName=Example Root CA');
        expect(fieldValue('Issuer:')).toBe('organizationName=Example Trust, commonName=Example Root CA');
    });

    it('puts the chain in the input as PEM, so it can be copied or linted', async () => {
        await showSite();
        expect(input().value).toBe(chainToPem(SITE_CHAIN));
    });

    it('summarizes the connection and says Chrome verified the chain up to a root', async () => {
        const summary = await showSite();
        expect(summary).toHaveTextContent('TLS 1.3 · X25519MLKEM768 · AES_128_GCM');
        expect(summary).toHaveTextContent('Verified by Chrome, from the leaf up to a root it trusts.');
        expect(summary).not.toHaveTextContent("Cert Tool's own connection");
        expect(within(summary).queryByRole('alert')).toBeNull();
    });

    it('says so when Chrome left the root out of the chain', async () => {
        const summary = await showSite({ chain: [LEAF_B64, INTERMEDIATE_B64] });
        expect(summary).toHaveTextContent('Verified by Chrome. Its chain for this site stops below the root');
        expect(chainButtons().map(b => b.getAttribute('aria-label'))).toEqual(['1: www.example.com (leaf)', '2: Example Issuing CA (intermediate)']);
        expect(screen.getByRole('group', { name: 'Certificates in the input' }))
            .toHaveTextContent('Issued by Example Root CA, not in the chain: Chrome trusts Example Issuing CA directly');
    });

    it("says so when the connection was Cert Tool's own, not the tab's", async () => {
        const summary = await showSite({ via: 'cert-tool' });
        expect(summary).toHaveTextContent("Read over Cert Tool's own connection to the site");
        expect(summary).toHaveTextContent("another extension's frame on this page");
    });

    it('warns when Chrome did not accept the certificate', async () => {
        const summary = await showSite({ trusted: false });
        expect(within(summary).getByRole('alert')).toHaveTextContent('Chrome did not accept this certificate');
        expect(summary).not.toHaveTextContent('Verified by Chrome');
    });

    it('drops the site summary and roles when other input is parsed', async () => {
        await showSite();
        fireEvent.change(input(), { target: { value: `${CA_CERT}\n${CA_CERT}\n` } });
        fireEvent.click(screen.getByRole('button', { name: 'Parse' }));
        expect(screen.queryByRole('region', { name: /^Certificate of/ })).toBeNull();
        expect(chainButtons().map(b => b.getAttribute('aria-label'))).toEqual(['1: Lint Test Root CA', '2: Lint Test Root CA']);
    });

    it('drops the site summary and roles as soon as the input is edited', async () => {
        await showSite();
        fireEvent.change(input(), { target: { value: `${input().value}\n` } });
        expect(screen.queryByRole('region', { name: /^Certificate of/ })).toBeNull();
        expect(chainButtons()[0]).toHaveAttribute('aria-label', '1: www.example.com');
    });

    it('starts from the leaf again after another certificate was selected', async () => {
        await showSite();
        fireEvent.click(screen.getByRole('button', { name: '2: Example Issuing CA (intermediate)' }));
        fireEvent.click(screen.getByRole('button', { name: "Show this site's certificate" }));
        await waitFor(() => expect(chainButtons()[0]).toHaveAttribute('aria-pressed', 'true'));
    });
});

describe("CertInspector with the validation level of the site's certificate", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    /** The level badge next to the host, which only sighted users need: the sentence below it says the same. */
    const badge = (summary: HTMLElement) => summary.querySelector('.validation-badge');

    it('says a DV certificate vouches only for the domain', async () => {
        const summary = await showSite({ chain: [DV_LEAF_B64] });
        expect(badge(summary)).toHaveTextContent('DV');
        expect(summary).toHaveTextContent('Domain Validated: the CA checked only that the requester controls this domain, not who runs the site.');
    });

    it('names the organization an OV certificate was issued to', async () => {
        const summary = await showSite({ chain: [OV_LEAF_B64] });
        expect(badge(summary)).toHaveAttribute('data-level', 'OV');
        expect(summary).toHaveTextContent('Organization Validated: the CA also verified the organization behind this domain, Example Inc. (US).');
    });

    it('names the organization an EV certificate was issued to', async () => {
        const summary = await showSite({ chain: [EV_LEAF_B64] });
        expect(badge(summary)).toHaveAttribute('data-level', 'EV');
        expect(summary).toHaveTextContent('Extended Validation: the CA verified the organization behind this domain, Example Inc. (US), under the stricter EV Guidelines.');
    });

    it('names the person an IV certificate was issued to', async () => {
        const summary = await showSite({ chain: [IV_LEAF_B64] });
        expect(badge(summary)).toHaveAttribute('data-level', 'IV');
        expect(summary).toHaveTextContent('Individual Validated: the CA also verified the person behind this domain, Taro Yamada (JP).');
    });

    it('still gives the level when the certificate names no organization', async () => {
        const summary = await showSite({ chain: [OV_NO_ORGANIZATION_LEAF_B64] });
        expect(summary).toHaveTextContent('Organization Validated: the CA also verified the organization behind this domain.');
    });

    it('says so when the certificate states no level', async () => {
        const summary = await showSite();
        expect(badge(summary)).toBeNull();
        expect(summary).toHaveTextContent('The certificate states no single CA/Browser Forum validation level (DV, OV, IV or EV)');
    });

    it('gives no level when the certificate states two at once', async () => {
        const summary = await showSite({ chain: [TWO_LEVELS_LEAF_B64] });
        expect(badge(summary)).toBeNull();
        expect(summary).toHaveTextContent('The certificate states no single CA/Browser Forum validation level');
    });

    it('gives no level for a certificate Chrome did not accept, since anyone can write one in', async () => {
        const summary = await showSite({ chain: [OV_LEAF_B64], trusted: false });
        expect(badge(summary)).toBeNull();
        expect(summary).not.toHaveTextContent('Validated');
    });

    it('gives no level when the leaf cannot be read, and leaves the error to the Inspector', async () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        vi.spyOn(console, 'error').mockImplementation(() => {});
        const summary = await showSite({ chain: ['MAMCAQA='] });
        expect(badge(summary)).toBeNull();
        expect(summary).not.toHaveTextContent('validation level');
        expect(warn).toHaveBeenCalled();
        expect(screen.getByText(/^Failed to parse/)).toBeInTheDocument();
    });
});
