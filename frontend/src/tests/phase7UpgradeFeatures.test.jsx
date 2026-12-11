import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { installBackendFetchMock } from './mockBackendFetch';

const PRECONFIGURED_BUSINESS = {
  id: 'biz_1',
  owner_id: 'usr_client',
  business_name: 'Northstar Retail LLC',
  primary_domain: 'northstarretail.com',
  industry: 'Retail & E-Commerce',
  business_size: '11–50 employees (Small)',
  country: 'United States',
  description: 'Online storefront and customer services.',
  IT_team_availability: 'Outsourced / Part-time IT support',
  important_services: ['Online Payments / Checkout', 'Public Website / Storefront'],
  downtime_sensitivity: 'High',
  customer_data_sensitivity: 'High',
  compliance_obligations: ['PCI-DSS'],
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

function renderAt(path) {
  window.history.pushState({}, '', path);
  return render(<App />);
}

describe('SentinelScope Upgrade Modules — Posture, Map, Change Detection, Maturity & Alerts', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders Security Posture, Attack Surface Map, Change Detection, Security Maturity, Notifications, Vulnerability Intel & Scan History', async () => {
    installBackendFetchMock({
      initialUser: {
        id: 'usr_client',
        name: 'Alex Rivera',
        email: 'client@northstar.io',
        role: 'client',
        is_active: true,
      },
      initialBusiness: PRECONFIGURED_BUSINESS,
      initialDomains: [
        {
          id: 'dom_1',
          business_id: 'biz_1',
          domain_name: 'northstarretail.com',
          domain_type: 'primary',
          verification_status: 'verified',
          verification_method: 'dns_txt',
          txt_record_name: '_sentinelscope-verify.northstarretail.com',
          txt_record_value: 'sentinelscope-site-verification=abc',
          created_at: new Date().toISOString(),
          verified_at: new Date().toISOString(),
        },
      ],
    });

    const user = userEvent.setup();
    renderAt('/client/security-posture');

    expect(
      await screen.findByText(/security posture score — northstar retail llc/i)
    ).toBeInTheDocument();
    expect(await screen.findByText(/7-dimension posture breakdown/i)).toBeInTheDocument();

    const nav = screen.getByRole('navigation');

    await user.click(within(nav).getByText('Attack Surface Map'));
    expect(
      await screen.findByText(/interactive asset relationship diagram/i)
    ).toBeInTheDocument();

    await user.click(within(nav).getByText('Change Detection'));
    expect(
      await screen.findByText(/attack surface change detection — northstar retail llc/i)
    ).toBeInTheDocument();
    expect(await screen.findByText(/dev\.northstarretail\.com/i)).toBeInTheDocument();

    await user.click(within(nav).getByText('Security Maturity'));
    expect(
      await screen.findByText(/business security maturity assessment/i)
    ).toBeInTheDocument();
    await user.click(
      screen.getByRole('button', { name: /evaluate maturity level/i })
    );
    expect(await screen.findByText(/maturity assessment saved/i)).toBeInTheDocument();

    await user.click(within(nav).getByText('Notifications'));
    expect(
      await screen.findByText(/security alert notifications/i)
    ).toBeInTheDocument();
    expect(
      await screen.findByText(/unmanaged shadow asset: staging\.northstarretail\.com/i)
    ).toBeInTheDocument();

    await user.click(within(nav).getByText('Vulnerability Intelligence'));
    expect(
      await screen.findByText(/nvd cve lookup/i)
    ).toBeInTheDocument();

    await user.click(within(nav).getByText('Scan History'));
    expect(
      await screen.findByText(/scan history — northstar retail llc/i)
    ).toBeInTheDocument();
  });
});
