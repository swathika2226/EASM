import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

function jsonRes(status, data) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null),
    },
    json: async () => data,
  };
}

const CLIENT_USER = {
  id: 'usr_demo_test',
  name: 'Demo Client',
  email: 'client@demo.test',
  role: 'client',
  is_active: true,
};

const REAL_BIZ = {
  id: 'biz_real',
  owner_id: 'usr_demo_test',
  is_demo: false,
  demo_key: null,
  business_name: 'Real Storefront LLC',
  primary_domain: 'realstorefront.invalid',
  industry: 'Retail & E-Commerce',
  business_size: '11–50 employees (Small)',
  country: 'India',
  description: 'Existing real business.',
  IT_team_availability: 'Small internal IT team (1–3)',
  important_services: ['Public Website / Storefront'],
  downtime_sensitivity: 'Medium',
  customer_data_sensitivity: 'Moderate',
  compliance_obligations: [],
  daily_operating_hours: 'Business Hours (8x5)',
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

const DEMO_BIZS = [
  {
    id: 'biz_beacon',
    owner_id: 'usr_demo_test',
    is_demo: true,
    demo_key: 'beacon_clinic',
    business_name: 'Beacon Clinic',
    primary_domain: 'beacon-clinic.example.com',
    industry: 'Healthcare',
    business_size: '51–200 employees',
    country: 'India',
    description: 'Healthcare clinic managing appointments and patient-related information.',
    IT_team_availability: 'Small IT team',
    important_services: ['Patient Appointment Portal'],
    downtime_sensitivity: 'High',
    customer_data_sensitivity: 'High',
    compliance_obligations: ['Healthcare privacy controls (demo scenario)'],
    daily_operating_hours: '24x7',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: 'biz_greenmart',
    owner_id: 'usr_demo_test',
    is_demo: true,
    demo_key: 'greenmart',
    business_name: 'GreenMart',
    primary_domain: 'greenmart.example.org',
    industry: 'Retail & E-Commerce',
    business_size: '51–200 employees',
    country: 'India',
    description: 'Retail business providing online and offline shopping services.',
    IT_team_availability: 'No dedicated IT staff',
    important_services: ['Online Storefront'],
    downtime_sensitivity: 'High',
    customer_data_sensitivity: 'Moderate',
    compliance_obligations: [],
    daily_operating_hours: 'Business Hours (8x5)',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: 'biz_quickbite',
    owner_id: 'usr_demo_test',
    is_demo: true,
    demo_key: 'quickbite',
    business_name: 'QuickBite',
    primary_domain: 'quickbite.example.net',
    industry: 'Food Delivery',
    business_size: '11–50 employees',
    country: 'India',
    description: 'Food delivery platform managing customer orders and delivery information.',
    IT_team_availability: 'Small IT team',
    important_services: ['Order Dispatch API'],
    downtime_sensitivity: 'High',
    customer_data_sensitivity: 'High',
    compliance_obligations: [],
    daily_operating_hours: '24x7',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: 'biz_edubridge',
    owner_id: 'usr_demo_test',
    is_demo: true,
    demo_key: 'edubridge',
    business_name: 'EduBridge',
    primary_domain: 'edubridge.example.com',
    industry: 'Education',
    business_size: '51–200 employees',
    country: 'India',
    description: 'Educational institution managing student records and online learning services.',
    IT_team_availability: 'Dedicated IT team',
    important_services: ['Student LMS Portal'],
    downtime_sensitivity: 'Medium',
    customer_data_sensitivity: 'High',
    compliance_obligations: ['Student data privacy controls (demo scenario)'],
    daily_operating_hours: 'Business Hours (8x5)',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: 'biz_fintrust',
    owner_id: 'usr_demo_test',
    is_demo: true,
    demo_key: 'fintrust',
    business_name: 'FinTrust',
    primary_domain: 'fintrust.example.org',
    industry: 'Financial Services',
    business_size: '201–500 employees',
    country: 'India',
    description: 'Financial services company handling customer accounts and payment-related information.',
    IT_team_availability: 'Dedicated IT team',
    important_services: ['Payment Gateway API'],
    downtime_sensitivity: 'Critical',
    customer_data_sensitivity: 'Critical',
    compliance_obligations: ['PCI DSS-style payment security controls (demo scenario)'],
    daily_operating_hours: '24x7',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
];

describe('SentinelScope Phase 2 — 5-Business Demo Switcher & Isolation UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it('seeds 5 demo businesses alongside real business and scopes every module on switch', async () => {
    let seeded = false;

    const mockFetch = vi.fn(async (url, options = {}) => {
      const method = (options.method || 'GET').toUpperCase();
      const fullPath = url.replace(/^https?:\/\/[^/]+\/api/, '');
      const [path, qs = ''] = fullPath.split('?');
      const params = new URLSearchParams(qs);

      if (path === '/auth/me') return jsonRes(200, CLIENT_USER);
      if (path === '/businesses') {
        return jsonRes(200, seeded ? [REAL_BIZ, ...DEMO_BIZS] : [REAL_BIZ]);
      }
      if (method === 'POST' && path === '/demo/seed') {
        seeded = true;
        return jsonRes(200, {
          message: '5-business demo ready',
          businesses_count: 5,
          businesses: DEMO_BIZS.map((b) => ({ id: b.id, demo_key: b.demo_key, business_name: b.business_name })),
        });
      }
      if (path.startsWith('/domains/business/')) {
        const bid = path.split('/').pop();
        const biz = [REAL_BIZ, ...DEMO_BIZS].find((b) => b.id === bid);
        return jsonRes(200, [
          {
            id: `dom_${bid}`,
            business_id: bid,
            domain_name: biz?.primary_domain || 'example.com',
            domain_type: 'primary',
            verification_status: 'unverified',
            verification_method: 'dns_txt',
            txt_record_name: `_sentinelscope-verify.${biz?.primary_domain}`,
            txt_record_value: 'token',
            created_at: new Date().toISOString(),
          },
        ]);
      }
      if (path.startsWith('/assets/business/')) {
        const bid = path.split('/').pop();
        return jsonRes(200, {
          items: [
            {
              id: `asset_${bid}`,
              business_id: bid,
              asset_name: `app.${bid}.example`,
              asset_type: 'Website',
              purpose: 'Primary',
              importance: 'Critical',
              authorization_status: 'Owned & Authorized',
              source: bid === 'biz_real' ? 'client_provided' : 'demo_synthetic',
              created_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
            },
          ],
          total: 1,
          page: 1,
          page_size: 100,
          total_pages: 1,
        });
      }
      if (path.startsWith('/discovered-assets/business/')) return jsonRes(200, []);
      if (path.startsWith('/scans/business/')) return jsonRes(200, []);
      if (path === '/scans/tools-status') return jsonRes(200, { amass: false, nmap: false, nuclei: false });
      if (path === '/findings') {
        const bid = params.get('business_id');
        return jsonRes(200, {
          items: [{ id: `f_${bid}`, finding_title: `Finding for ${bid}`, severity: 'High', validation_status: 'confirmed' }],
          total: 1,
          page: 1,
          page_size: 50,
          total_pages: 1,
          severity_counts: { High: 1 },
        });
      }
      if (path.startsWith('/security-posture/')) {
        const bid = path.split('/').pop();
        return jsonRes(200, {
          business_id: bid,
          current_score: bid === 'biz_fintrust' ? 74 : 58,
          previous_score: 52,
          score_delta: 6,
          posture_grade: 'C',
          categories: [],
          main_factors: [],
          recommended_actions: [],
          non_certification_disclaimer: 'Not a certification.',
        });
      }
      if (path.startsWith('/executive-summary/')) {
        const bid = path.split('/').pop();
        return jsonRes(200, {
          business_id: bid,
          overall_security_status: 'Moderate',
          posture_score: 65,
          total_assets_discovered: 5,
          approved_inventory_count: 5,
          shadow_assets_identified: 3,
          total_security_findings: 5,
          business_impact_summary: `Summary for ${bid}`,
          comparison_with_previous: 'Stable',
          top_five_actions: ['Fix top issue'],
        });
      }
      if (path === '/remediation-tasks') {
        const bid = params.get('business_id') || 'none';
        return jsonRes(200, [
          {
            id: `rem_${bid}`,
            business_id: bid,
            finding_id: `f_${bid}`,
            finding_title: `Task strictly for ${bid}`,
            severity: 'High',
            asset_id: `asset_${bid}`,
            asset_name: `host.${bid}`,
            priority_bucket: 'Immediate Action',
            priority_score: 90,
            estimated_effort: 'Quick',
            status: 'open',
            assigned_to_name: 'Owner',
            notes: '',
            verification_notes: '',
            verification_outcome: 'pending_verification',
            created_by: 'usr_demo_test',
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ]);
      }
      if (path === '/reports') {
        const bid = params.get('business_id') || 'none';
        return jsonRes(200, [
          {
            id: `rep_${bid}`,
            business_id: bid,
            business_name: bid,
            report_type: 'executive',
            title: `Demo Executive Report (${bid})`,
            file_name: `${bid}.pdf`,
            file_size_bytes: 4096,
            generated_at: new Date().toISOString(),
          },
        ]);
      }
      if (path === '/ai-assistant/conversations') return jsonRes(200, []);
      return jsonRes(200, {});
    });

    vi.stubGlobal('fetch', mockFetch);
    const user = userEvent.setup();
    window.history.pushState({}, '', '/client/dashboard');
    render(<App />);

    // Load 5 demo businesses from TopNav
    const loadBtn = await screen.findByRole('button', { name: /load demo mode/i });
    await user.click(loadBtn);

    const selector = await screen.findByLabelText(/select business workspace/i);
    await waitFor(() => {
      expect(selector.options.length).toBe(6);
    });
    expect(screen.getByText(/DEMO DATA ACTIVE:/i)).toBeInTheDocument();
    expect(screen.getByText(/Beacon Clinic \(beacon-clinic\.example\.com\)/i)).toBeInTheDocument();

    // Switch to FinTrust -> Dashboard updates + Remediation Tracking strictly queries biz_fintrust
    await user.selectOptions(selector, 'biz_fintrust');
    expect(await screen.findByText(/FinTrust \(fintrust\.example\.org\)/i)).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: /remediation tracking/i }));
    expect(await screen.findByText(/Task strictly for biz_fintrust/i)).toBeInTheDocument();

    // Switching back to Beacon Clinic reloads Remediation Tracking strictly for biz_beacon
    await user.selectOptions(selector, 'biz_beacon');
    expect(await screen.findByText(/Task strictly for biz_beacon/i)).toBeInTheDocument();
    expect(screen.queryByText(/Task strictly for biz_fintrust/i)).not.toBeInTheDocument();

    // Verify Reports strictly scopes to active business
    await user.click(screen.getByRole('link', { name: /^reports$/i }));
    expect(await screen.findByText(/Demo Executive Report \(biz_beacon\)/i)).toBeInTheDocument();

    // Verify active scan buttons are disabled in Security Assessment when Demo business active
    await user.click(screen.getByRole('link', { name: /security assessment/i }));
    expect(await screen.findByText(/DEMO DATA \(Simulated Assessments\)/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /run service discovery \(nmap\)/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /run safe checks \(nuclei\)/i })).toBeDisabled();
  });
});
