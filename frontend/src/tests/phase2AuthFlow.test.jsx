import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import App from '../App';

function renderAt(path) {
  window.history.pushState({}, '', path);
  return render(<App />);
}

describe('SentinelScope Phase 2 — Authentication & Role-Based Access UI', () => {
  it('redirects unauthenticated root path to Login, validates form, and toggles password visibility', async () => {
    const user = userEvent.setup();
    renderAt('/');

    expect(
      await screen.findByRole('heading', { name: /sign in to sentinelscope/i })
    ).toBeInTheDocument();
    expect(screen.getByText(/temporary demo auth/i)).toBeInTheDocument();

    // Submit empty login form -> shows validation messages
    await user.click(screen.getByRole('button', { name: /sign in \(demo\)/i }));
    expect(screen.getByText(/email address is required/i)).toBeInTheDocument();
    expect(screen.getByText(/password is required/i)).toBeInTheDocument();

    // Password visibility toggle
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
    const user = userEvent.setup();
    renderAt('/login');

    await user.click(await screen.findByRole('link', { name: /forgot password/i }));
    expect(
      await screen.findByRole('heading', { name: /forgot password/i })
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText(/account email/i), 'owner@smb.io');
    await user.click(
      screen.getByRole('button', { name: /request reset link \(demo\)/i })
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

    await user.type(screen.getByLabelText(/^new password/i), 'Sentinel123');
    await user.type(
      screen.getByLabelText(/confirm new password/i),
      'Sentinel123'
    );
    await user.click(
      screen.getByRole('button', { name: /update password \(demo\)/i })
    );
    expect(
      await screen.findByText(/password reset preview complete/i)
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', { name: /continue to sign in/i })
    );
    expect(
      await screen.findByRole('heading', { name: /sign in to sentinelscope/i })
    ).toBeInTheDocument();
  });

  it('validates and completes Client Registration preview without persisting passwords', async () => {
    const user = userEvent.setup();
    renderAt('/register');

    expect(
      await screen.findByRole('heading', { name: /client registration/i })
    ).toBeInTheDocument();

    // Validation on empty submit
    await user.click(
      screen.getByRole('button', { name: /create client account \(demo\)/i })
    );
    expect(screen.getByText(/full name is required/i)).toBeInTheDocument();
    expect(screen.getByText(/business name is required/i)).toBeInTheDocument();

    // Fill valid registration details
    await user.type(screen.getByLabelText(/full name/i), 'Alex Rivera');
    await user.type(
      screen.getByLabelText(/business \/ organization name/i),
      'Northstar Retail'
    );
    await user.type(screen.getByLabelText(/work email/i), 'alex@northstar.io');
    await user.type(screen.getByLabelText(/^password/i), 'Sentinel123');
    await user.type(screen.getByLabelText(/confirm password/i), 'Sentinel123');

    await user.click(
      screen.getByRole('button', { name: /create client account \(demo\)/i })
    );

    expect(
      await screen.findByText(/^demo registration verified$/i)
    ).toBeInTheDocument();
    expect(window.sessionStorage.getItem('sentinelscope_temp_demo_session')).toBeNull();

    await user.click(
      screen.getByRole('button', { name: /proceed to sign in/i })
    );
    expect(await screen.findByLabelText(/work email/i)).toHaveValue(
      'alex@northstar.io'
    );
  });

  it('authenticates Admin via demo login, redirects to Admin Dashboard, and enforces role navigation & guards', async () => {
    const user = userEvent.setup();
    renderAt('/login');

    await user.click(await screen.findByRole('button', { name: /demo admin/i }));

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

    // Ensure no password is stored in sessionStorage
    const stored = window.sessionStorage.getItem(
      'sentinelscope_temp_demo_session'
    );
    expect(stored).toBeTruthy();
    expect(stored).not.toMatch(/password/i);
  });

  it('authenticates Client via demo login, redirects to Client Dashboard, and renders Client navigation', async () => {
    const user = userEvent.setup();
    renderAt('/login');

    await user.click(
      await screen.findByRole('button', { name: /demo client/i })
    );

    expect(
      await screen.findByRole('heading', { name: /welcome to sentinelscope/i })
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/client/dashboard');

    const nav = screen.getByRole('navigation');
    for (const label of [
      'Client Dashboard',
      'Business Profile',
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

  it('authenticates Security Analyst via demo login and renders Analyst navigation', async () => {
    const user = userEvent.setup();
    renderAt('/login');

    await user.click(
      await screen.findByRole('button', { name: /demo security analyst/i })
    );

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

  it('blocks unauthorized cross-role routes, supports logout, and toggles responsive mobile sidebar drawer', async () => {
    const user = userEvent.setup();
    const { unmount } = renderAt('/login');

    // Sign in as Client
    await user.click(
      await screen.findByRole('button', { name: /demo client/i })
    );
    await screen.findByRole('heading', { name: /welcome to sentinelscope/i });

    // Responsive mobile sidebar drawer controls exist and toggle state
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

    // Simulate navigating directly to an Admin route while signed in as Client
    unmount();
    renderAt('/admin/users');
    expect(
      await screen.findByRole('heading', { name: /unauthorized route access/i })
    ).toBeInTheDocument();
    expect(screen.getByText(/403 — access restricted/i)).toBeInTheDocument();

    // Return to Client Dashboard
    await user.click(
      screen.getByRole('button', { name: /go to client dashboard/i })
    );
    expect(
      await screen.findByRole('heading', { name: /welcome to sentinelscope/i })
    ).toBeInTheDocument();

    // Sign Out clears session and returns to /login
    await user.click(screen.getByRole('button', { name: /sign out/i }));
    await waitFor(() => {
      expect(window.location.pathname).toBe('/login');
    });
    expect(
      window.sessionStorage.getItem('sentinelscope_temp_demo_session')
    ).toBeNull();
  });
});
