import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { installBackendFetchMock } from './mockBackendFetch';

function renderAt(path) {
  window.history.pushState({}, '', path);
  return render(<App />);
}

async function signInWithCredentials(user, email, password = 'Password123') {
  const emailInput = await screen.findByLabelText(/work email/i);
  const passwordInput = screen.getByLabelText(/password/i, {
    selector: 'input',
  });
  await user.clear(emailInput);
  await user.type(emailInput, email);
  await user.clear(passwordInput);
  await user.type(passwordInput, password);
  await user.click(screen.getByRole('button', { name: /^sign in$/i }));
}

describe('SentinelScope Authentication & Role-Based Access UI (Backend Connected)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('redirects unauthenticated root path to Login, validates form, and toggles password visibility', async () => {
    installBackendFetchMock();
    const user = userEvent.setup();
    renderAt('/');

    expect(
      await screen.findByRole('heading', { name: /sign in to sentinelscope/i })
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /^sign in$/i }));
    expect(screen.getByText(/email address is required/i)).toBeInTheDocument();
    expect(screen.getByText(/password is required/i)).toBeInTheDocument();

    const passwordInput = screen.getByLabelText(/password/i, {
      selector: 'input',
    });
    expect(passwordInput).toHaveAttribute('type', 'password');
    await user.click(screen.getByRole('button', { name: /show password/i }));
    expect(passwordInput).toHaveAttribute('type', 'text');
    await user.click(screen.getByRole('button', { name: /hide password/i }));
    expect(passwordInput).toHaveAttribute('type', 'password');
  });

  it('navigates through Forgot Password and Reset Password flows', async () => {
    installBackendFetchMock();
    const user = userEvent.setup();
    renderAt('/login');

    await user.click(
      await screen.findByRole('link', { name: /forgot password/i })
    );
    expect(
      await screen.findByRole('heading', { name: /forgot password/i })
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText(/account email/i), 'owner@smb.io');
    await user.click(
      screen.getByRole('button', { name: /request reset link/i })
    );
    expect(
      await screen.findByText(/reset instructions preview/i)
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('link', { name: /open reset password page/i })
    );
    expect(
      await screen.findByRole('heading', { name: /reset password/i })
    ).toBeInTheDocument();
  });

  it('validates and registers a Client via /api/auth/register', async () => {
    installBackendFetchMock();
    const user = userEvent.setup();
    renderAt('/register');

    expect(
      await screen.findByRole('heading', { name: /client registration/i })
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText(/full name/i), 'Samira Patel');
    await user.type(
      screen.getByLabelText(/business \/ organization name/i),
      'Northstar Retail'
    );
    await user.type(screen.getByLabelText(/work email/i), 'samira@northstar.io');
    await user.type(screen.getByLabelText(/^password/i), 'Sentinel123');
    await user.type(screen.getByLabelText(/confirm password/i), 'Sentinel123');

    await user.click(
      screen.getByRole('button', { name: /create client account/i })
    );

    expect(await screen.findByText(/^account registered$/i)).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', { name: /proceed to sign in/i })
    );
    expect(await screen.findByLabelText(/work email/i)).toHaveValue(
      'samira@northstar.io'
    );
  });

  it('authenticates Admin via backend login, redirects to Admin Dashboard, and loads Admin nav', async () => {
    installBackendFetchMock();
    const user = userEvent.setup();
    renderAt('/login');

    await signInWithCredentials(user, 'admin@sentinelscope.com');

    expect(
      await screen.findByRole('heading', {
        name: /platform administration overview/i,
      })
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/admin/dashboard');

    const nav = screen.getByRole('navigation');
    for (const label of [
      'Admin Dashboard',
      'User Management',
      'Business Management',
      'Analyst Management',
      'Scan Monitoring',
      'System Activity',
      'Settings',
    ]) {
      expect(within(nav).getByText(label)).toBeInTheDocument();
    }
  });

  it('authenticates Client via backend login, redirects to Client Dashboard, and loads Client nav', async () => {
    installBackendFetchMock();
    const user = userEvent.setup();
    renderAt('/login');

    await signInWithCredentials(user, 'client@northstar.io');

    expect(
      await screen.findByRole('heading', { name: /welcome to sentinelscope/i })
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/client/dashboard');

    const nav = screen.getByRole('navigation');
    for (const label of [
      'Client Dashboard',
      'Business Profile',
      'Asset Inventory',
      'Asset Discovery',
      'Security Assessment',
      'Shadow Assets',
      'Business Impact',
      'Priority Advisor',
      'AI Assistant',
      'Exposure Monitoring',
      'Reports',
      'Settings',
    ]) {
      expect(within(nav).getByText(label)).toBeInTheDocument();
    }
  });

  it('authenticates Security Analyst via backend login and loads Analyst nav', async () => {
    installBackendFetchMock();
    const user = userEvent.setup();
    renderAt('/login');

    await signInWithCredentials(user, 'analyst@sentinelscope.com');

    expect(
      await screen.findByRole('heading', {
        name: /security analyst review workspace/i,
      })
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/analyst/dashboard');

    const nav = screen.getByRole('navigation');
    for (const label of [
      'Analyst Dashboard',
      'Assigned Businesses',
      'Asset Review',
      'Finding Validation',
      'Risk Assessment Review',
      'Remediation Tracking',
      'Reports',
      'Settings',
    ]) {
      expect(within(nav).getByText(label)).toBeInTheDocument();
    }
  });

  it('blocks unauthorized cross-role routes, supports logout, and toggles mobile sidebar drawer', async () => {
    installBackendFetchMock();
    const user = userEvent.setup();
    const { unmount } = renderAt('/login');

    await signInWithCredentials(user, 'client@northstar.io');
    await screen.findByRole('heading', { name: /welcome to sentinelscope/i });

    const aside = screen.getByLabelText(/primary navigation/i);
    expect(aside.className).toContain('-translate-x-full');
    await user.click(
      screen.getByRole('button', { name: /open navigation menu/i })
    );
    expect(aside.className).toContain('translate-x-0');
    await user.click(
      screen.getByRole('button', { name: /close navigation menu/i })
    );
    expect(aside.className).toContain('-translate-x-full');

    unmount();
    renderAt('/admin/users');
    expect(
      await screen.findByRole('heading', { name: /unauthorized route access/i })
    ).toBeInTheDocument();
    expect(screen.getByText(/403 — access restricted/i)).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', { name: /go to client dashboard/i })
    );
    expect(
      await screen.findByRole('heading', { name: /welcome to sentinelscope/i })
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /sign out/i }));
    await waitFor(() => {
      expect(window.location.pathname).toBe('/login');
    });
  });
});
