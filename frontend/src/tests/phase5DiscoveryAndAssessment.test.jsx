import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { installBackendFetchMock } from './mockBackendFetch';

function renderAt(path) {
  window.history.pushState({}, '', path);
  return render(<App />);
}

describe('SentinelScope Part 5 — Discovery, Assessment & Findings UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it(
    'runs passive discovery, approves discovered subdomain, executes Nmap service scan, and inspects finding evidence',
    async () => {
      installBackendFetchMock({
        initialBusiness: {
          id: 'biz_1',
          owner_id: 'usr_client',
          business_name: 'Northstar Retail LLC',
          primary_domain: 'northstarretail.com',
          industry: 'Retail & E-Commerce',
          business_size: '11–50 employees (Small)',
          country: 'United States',
          description: 'Retail storefront',
          IT_team_availability: 'Outsourced / Part-time IT support',
          important_services: ['Public Website / Storefront'],
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
        initialDomains: [
          {
            id: 'dom_1',
            business_id: 'biz_1',
            domain_name: 'northstarretail.com',
            domain_type: 'primary',
            verification_status: 'verified',
            verification_method: 'dns_txt',
            txt_record_name: '_sentinelscope-verify.northstarretail.com',
            txt_record_value: 'sentinelscope-site-verification=verified123',
            created_at: new Date().toISOString(),
            verified_at: new Date().toISOString(),
          },
        ],
      });

      const user = userEvent.setup();
      renderAt('/login');
      await user.type(
        await screen.findByLabelText(/work email/i),
        'client@northstar.io'
      );
      await user.type(
        screen.getByLabelText(/password/i, { selector: 'input' }),
        'Password123'
      );
      await user.click(screen.getByRole('button', { name: /^sign in$/i }));

      await screen.findByRole('heading', { name: /attack surface scope/i });

      // Navigate to Asset Discovery & run Amass passive discovery
      const nav = screen.getByRole('navigation');
      await user.click(within(nav).getByText('Asset Discovery'));
      expect(
        await screen.findByRole('heading', {
          name: /passive asset discovery/i,
        })
      ).toBeInTheDocument();

      await user.click(
        screen.getByRole('button', { name: /start passive discovery/i })
      );
      expect(
        await screen.findByText('api.northstarretail.com')
      ).toBeInTheDocument();

      // Approve discovered subdomain
      await user.click(screen.getByRole('button', { name: /approve/i }));
      const table = screen.getByRole('table');
      expect(await within(table).findByText('Approved')).toBeInTheDocument();

      // Navigate to Security Assessment & run Service Discovery
      await user.click(within(nav).getByText('Security Assessment'));
      expect(
        await screen.findByRole('heading', {
          name: /controlled security assessment/i,
        })
      ).toBeInTheDocument();

      await user.click(
        screen.getByRole('button', { name: /run service discovery \(nmap\)/i })
      );
      expect(
        await screen.findByText('CVE-2021-23017 (nginx 1.18.0)')
      ).toBeInTheDocument();

      // Open finding details modal & verify NVD CVE enrichment displays
      await user.click(screen.getByRole('button', { name: /details/i }));
      const modal = await screen.findByRole('dialog');
      expect(
        await within(modal).findByText(/nvd reference: cve-2021-23017/i)
      ).toBeInTheDocument();
      await user.click(within(modal).getByRole('button', { name: /^close$/i }));

      // Return to Dashboard and verify live counts update
      await user.click(within(nav).getByText('Client Dashboard'));
      expect(
        await screen.findByText('2 total scan job(s) recorded')
      ).toBeInTheDocument();
    },
    15000
  );
});
