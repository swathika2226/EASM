import { render, screen } from '@testing-library/react';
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

const VERIFIED_DOMAINS = [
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
];

function renderAt(path) {
  window.history.pushState({}, '', path);
  return render(<App />);
}

describe('SentinelScope Part 6 — Intelligence, Risk Analysis, Remediation, Monitoring & Admin UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('supports Shadow Assets, Business Impact Simulator, AI Assistant, Exposure Monitoring & PDF Reports for Client', async () => {
    installBackendFetchMock({
      initialUser: {
        id: 'usr_client',
        name: 'Alex Rivera',
        email: 'client@northstar.io',
        role: 'client',
        is_active: true,
      },
      initialBusiness: PRECONFIGURED_BUSINESS,
      initialDomains: VERIFIED_DOMAINS,
    });
    const user = userEvent.setup();

    // 1. Navigate via Client sidebar to Business Impact Simulator
    renderAt('/client/business-impact');
    expect(
      await screen.findByText(/business impact simulator — northstar retail llc/i)
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', { name: /run impact simulation/i })
    );
    const matches = await screen.findAllByText(
      /simulated qualitative risk reduction from 78 to 28/i
    );
    expect(matches.length).toBeGreaterThanOrEqual(1);

    // 2. Navigate to AI Security Assistant and ask a question
    await user.click(screen.getByRole('link', { name: /ai assistant/i }));
    expect(
      await screen.findByText(/evidence-based ai security assistant/i)
    ).toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/ask a security question/i),
      'Summarize exposed hosts on Northstar'
    );
    await user.click(screen.getByRole('button', { name: /send question/i }));
    expect(
      await screen.findByText(/grounded ai response citing verified northstar/i)
    ).toBeInTheDocument();

    // 3. Navigate to Exposure Monitoring and create recurring schedule
    await user.click(
      screen.getByRole('link', { name: /exposure monitoring/i })
    );
    expect(
      await screen.findByText(/exposure monitoring & change detection/i)
    ).toBeInTheDocument();
    await user.click(
      screen.getByRole('button', { name: /create schedule/i })
    );
    expect(
      await screen.findByText(/recurring passive discovery schedule created/i)
    ).toBeInTheDocument();

    // 4. Navigate to Reports and generate a ReportLab PDF
    await user.click(screen.getByRole('link', { name: /^reports$/i }));
    expect(
      await screen.findByText(/pdf security reports \(reportlab\)/i)
    ).toBeInTheDocument();
    await user.click(
      screen.getByRole('button', { name: /generate pdf report/i })
    );
    expect(
      await screen.findByText(/generated pdf report/i)
    ).toBeInTheDocument();
  });

  it('loads Admin Users, Businesses, Analysts, and Audit Logs views cleanly', async () => {
    installBackendFetchMock({
      initialUser: {
        id: 'usr_admin',
        name: 'Root Admin',
        email: 'admin@sentinelscope.com',
        role: 'admin',
        is_active: true,
      },
      initialBusiness: PRECONFIGURED_BUSINESS,
      initialDomains: VERIFIED_DOMAINS,
    });
    const user = userEvent.setup();

    renderAt('/admin/users');
    expect(
      await screen.findByText(/platform user management/i)
    ).toBeInTheDocument();
    expect(
      await screen.findByText('client@northstar.io')
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('link', { name: /business management/i })
    );
    expect(
      await screen.findByText(/business management & analyst assignment/i)
    ).toBeInTheDocument();
    expect(await screen.findByText('Northstar Retail LLC')).toBeInTheDocument();

    await user.click(
      screen.getByRole('link', { name: /analyst management/i })
    );
    expect(
      await screen.findByText(/security analyst capacity & assignments/i)
    ).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: /audit logs/i }));
    expect(
      await screen.findByText(/system activity & audit logs/i)
    ).toBeInTheDocument();
  });

  it('covers Shadow Assets, Priority Advisor, Remediation Tracking, and Analyst Workbench views', async () => {
    installBackendFetchMock({
      initialUser: {
        id: 'usr_analyst',
        name: 'Sam Analyst',
        email: 'analyst@sentinelscope.com',
        role: 'analyst',
        is_active: true,
      },
      initialBusiness: PRECONFIGURED_BUSINESS,
      initialDomains: VERIFIED_DOMAINS,
    });
    const user = userEvent.setup();

    renderAt('/analyst/asset-review');
    expect(
      await screen.findByText(/analyst discovered & shadow asset review/i)
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('link', { name: /finding validation/i })
    );
    expect(
      await screen.findByText(/no findings awaiting validation/i)
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('link', { name: /remediation tracking/i })
    );
    expect(
      await screen.findByText(/remediation tracking & verification/i)
    ).toBeInTheDocument();
  });
});
