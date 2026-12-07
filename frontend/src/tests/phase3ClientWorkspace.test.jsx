import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { installBackendFetchMock } from './mockBackendFetch';

function renderAt(path) {
  window.history.pushState({}, '', path);
  return render(<App />);
}

async function loginAsClient(user) {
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
  await screen.findByRole('heading', {
    name: /welcome to sentinelscope|attack surface scope/i,
  });
}

describe('SentinelScope Client Workspace (Backend Connected)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it(
    'creates, views, and edits a Client Business Profile via backend API',
    async () => {
      installBackendFetchMock();
      const user = userEvent.setup();
      await loginAsClient(user);

      expect(screen.getByText(/profile 0% complete/i)).toBeInTheDocument();
      await user.click(
        screen.getByRole('button', { name: /setup business profile/i })
      );

      await user.type(
        await screen.findByLabelText(/business name/i),
        'Northstar Retail LLC'
      );
      await user.type(
        screen.getByLabelText(/primary domain/i),
        'northstarretail.com'
      );
      await user.selectOptions(
        screen.getByLabelText(/business industry \/ category/i),
        'Retail & E-Commerce'
      );
      await user.selectOptions(
        screen.getByLabelText(/business size/i),
        '11–50 employees (Small)'
      );
      await user.type(screen.getByLabelText(/country/i), 'United States');
      await user.selectOptions(
        screen.getByLabelText(/it team availability/i),
        'Outsourced / Part-time IT support'
      );
      await user.type(
        screen.getByLabelText(/company description/i),
        'Regional online and brick-and-mortar retail business.'
      );
      await user.click(
        screen.getByRole('button', { name: /public website \/ storefront/i })
      );

      await user.click(
        screen.getByRole('button', { name: /save business profile/i })
      );

      expect(
        await screen.findByText(/saved business profile/i)
      ).toBeInTheDocument();
      expect(screen.getByText('Northstar Retail LLC')).toBeInTheDocument();

      await user.click(screen.getByRole('button', { name: /edit profile/i }));
      const nameInput = screen.getByLabelText(/business name/i);
      await user.clear(nameInput);
      await user.type(nameInput, 'Northstar Commerce Inc');
      await user.click(
        screen.getByRole('button', { name: /save business profile/i })
      );

      expect(
        await screen.findByText('Northstar Commerce Inc')
      ).toBeInTheDocument();

      const nav = screen.getByRole('navigation');
      await user.click(within(nav).getByText('Client Dashboard'));
      expect(
        await screen.findByText(/profile 100% complete/i)
      ).toBeInTheDocument();
    },
    15000
  );

  it('adds multiple domains and runs live DNS TXT verification without auto-verifying', async () => {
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
      verifyResult: false,
    });

    const user = userEvent.setup();
    await loginAsClient(user);

    const nav = screen.getByRole('navigation');
    await user.click(within(nav).getByText('Business Profile'));
    await user.click(
      await screen.findByRole('button', { name: /domain management/i })
    );
    const domainInput = await screen.findByLabelText(/domain hostname/i);
    await user.type(domainInput, 'northstarretail.com');
    await user.click(screen.getByRole('button', { name: /^add domain$/i }));
    expect(await screen.findByText('northstarretail.com')).toBeInTheDocument();
    expect(screen.getByText('Unverified')).toBeInTheDocument();

    await user.type(domainInput, 'northstar-shop.net');
    await user.click(screen.getByRole('button', { name: /^add domain$/i }));
    expect(await screen.findByText('northstar-shop.net')).toBeInTheDocument();

    const txtButtons = screen.getAllByRole('button', {
      name: /dns txt instructions/i,
    });
    await user.click(txtButtons[0]);

    const dialog = await screen.findByRole('dialog');
    await user.click(
      within(dialog).getByRole('button', { name: /verify dns txt/i })
    );

    const pendingMatches = await within(dialog).findAllByText(
      'Pending DNS Verification'
    );
    expect(pendingMatches.length).toBeGreaterThanOrEqual(2);
    expect(within(dialog).queryByText(/^verified$/i)).not.toBeInTheDocument();

    await user.click(within(dialog).getByRole('button', { name: /^close$/i }));

    await user.click(screen.getByRole('button', { name: /remove/i }));
    const confirmDialog = await screen.findByRole('dialog');
    await user.click(
      within(confirmDialog).getByRole('button', { name: /remove domain/i })
    );
    await waitFor(() => {
      expect(screen.queryByText('northstar-shop.net')).not.toBeInTheDocument();
    });
  });

  it(
    'adds, views, searches, filters, edits, deletes, and CSV-imports client assets via API',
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
      });

      const user = userEvent.setup();
      await loginAsClient(user);

      const nav = screen.getByRole('navigation');
      await user.click(within(nav).getByText('Asset Inventory'));
      await user.click(
        await screen.findByRole('button', { name: /add first asset/i })
      );

      let modal = await screen.findByRole('dialog');
      await user.selectOptions(
        within(modal).getByLabelText(/asset type/i),
        'Subdomain'
      );
      await user.type(
        within(modal).getByLabelText(/asset name \/ value/i),
        'portal.northstar.com'
      );
      await user.selectOptions(
        within(modal).getByLabelText(/importance/i),
        'Critical'
      );
      await user.type(
        within(modal).getByLabelText(/business purpose/i),
        'Customer login portal'
      );
      await user.click(within(modal).getByRole('button', { name: /add asset/i }));
      expect(
        await screen.findByText('portal.northstar.com')
      ).toBeInTheDocument();

      // View details & edit
      await user.click(
        screen.getByRole('button', {
          name: /view details for portal\.northstar\.com/i,
        })
      );
      modal = await screen.findByRole('dialog');
      await user.click(
        within(modal).getByRole('button', { name: /edit asset/i })
      );
      modal = await screen.findByRole('dialog');
      const purposeInput = within(modal).getByLabelText(/business purpose/i);
      await user.clear(purposeInput);
      await user.type(purposeInput, 'Primary storefront portal');
      await user.click(
        within(modal).getByRole('button', { name: /save changes/i })
      );
      expect(
        await screen.findByText('Primary storefront portal')
      ).toBeInTheDocument();

      // CSV import
      await user.click(screen.getByRole('button', { name: /import csv/i }));
      modal = await screen.findByRole('dialog');
      const csvFile = new File(
        [
          'name,type,business_purpose,importance,ownership_status,description\n' +
            '203.0.113.50,IP address,Edge gateway,Medium,Owned & Authorized,Static IP',
        ],
        'assets.csv',
        { type: 'text/csv' }
      );
      await user.upload(
        within(modal).getByLabelText(/upload csv file/i),
        csvFile
      );
      expect(await within(modal).findByText('1 Valid')).toBeInTheDocument();
      await user.click(
        within(modal).getByRole('button', { name: /import 1 asset/i })
      );
      expect(await screen.findByText('203.0.113.50')).toBeInTheDocument();

      // Search & delete
      await user.type(screen.getByLabelText(/search assets/i), '203.0.113');
      expect(screen.queryByText('portal.northstar.com')).not.toBeInTheDocument();
      await user.clear(screen.getByLabelText(/search assets/i));

      await user.click(
        screen.getByRole('button', { name: /delete 203\.0\.113\.50/i })
      );
      const confirm = await screen.findByRole('dialog');
      await user.click(
        within(confirm).getByRole('button', { name: /delete asset/i })
      );
      await waitFor(() => {
        expect(screen.queryByText('203.0.113.50')).not.toBeInTheDocument();
      });
    },
    15000
  );

  it('blocks Admin and Security Analyst roles from accessing Client Business Profile and Asset Inventory routes', async () => {
    installBackendFetchMock();
    const user = userEvent.setup();

    const { unmount } = renderAt('/login');
    await user.type(
      await screen.findByLabelText(/work email/i),
      'admin@sentinelscope.com'
    );
    await user.type(
      screen.getByLabelText(/password/i, { selector: 'input' }),
      'Password123'
    );
    await user.click(screen.getByRole('button', { name: /^sign in$/i }));
    await screen.findByRole('heading', {
      name: /platform administration overview/i,
    });

    unmount();
    renderAt('/client/business-profile');
    expect(
      await screen.findByRole('heading', { name: /unauthorized route access/i })
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', { name: /sign out & switch role/i })
    );
    await user.type(
      await screen.findByLabelText(/work email/i),
      'analyst@sentinelscope.com'
    );
    await user.type(
      screen.getByLabelText(/password/i, { selector: 'input' }),
      'Password123'
    );
    await user.click(screen.getByRole('button', { name: /^sign in$/i }));
    await screen.findByRole('heading', {
      name: /security analyst review workspace/i,
    });

    cleanup();
    renderAt('/client/asset-inventory');
    expect(
      await screen.findByRole('heading', { name: /unauthorized route access/i })
    ).toBeInTheDocument();
  });
});
