import { ROLES, ROLE_META } from '../constants/navigation';

/**
 * TEMPORARY FRONTEND DEMO AUTHENTICATION SERVICE (Phase 2 Only).
 *
 * Security notice:
 * - This service exists strictly to demonstrate role-based UI flows before
 *   FastAPI + JWT authentication is implemented.
 * - Passwords are NEVER stored in plain text or persisted to browser storage.
 * - No fake backend user database exists here; sessions store only temporary
 *   display metadata in sessionStorage.
 * - Replace each async method with real FastAPI HTTP requests in Phase 3+.
 */

const DEMO_SESSION_KEY = 'sentinelscope_temp_demo_session';

function readStoredSession() {
  try {
    const raw = window.sessionStorage.getItem(DEMO_SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || !parsed.role || !ROLE_META[parsed.role]) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function writeStoredSession(session) {
  try {
    window.sessionStorage.setItem(DEMO_SESSION_KEY, JSON.stringify(session));
  } catch {
    // Ignore storage quota errors in restricted environments
  }
}

function clearStoredSession() {
  try {
    window.sessionStorage.removeItem(DEMO_SESSION_KEY);
  } catch {
    // Ignore storage errors
  }
}

function deriveDisplayName(email, role) {
  const prefix = email?.split('@')[0]?.trim();
  if (prefix) {
    return prefix
      .replace(/[._-]+/g, ' ')
      .replace(/\b\w/g, (char) => char.toUpperCase());
  }
  return `Demo ${ROLE_META[role]?.label || 'User'}`;
}

export const authService = {
  async getCurrentSession() {
    return readStoredSession();
  },

  /**
   * Temporary demo sign-in. Accepts validated credentials (password is checked
   * only for client-side presence/length and immediately discarded; never stored).
   */
  async loginDemo({ email, role = ROLES.CLIENT, displayName }) {
    if (!ROLE_META[role]) {
      throw new Error('Selected role is not supported.');
    }

    const normalizedEmail = (email || `demo.${role}@sentinelscope.local`)
      .trim()
      .toLowerCase();

    const session = {
      sessionType: 'temporary-demo',
      role,
      roleLabel: ROLE_META[role].label,
      email: normalizedEmail,
      name: displayName?.trim() || deriveDisplayName(normalizedEmail, role),
      authenticatedAt: new Date().toISOString(),
    };

    writeStoredSession(session);
    return session;
  },

  /**
   * Temporary client registration preview. Validates input fields without
   * creating a backend user record or storing passwords.
   */
  async registerDemoClient({ fullName, organizationName, email }) {
    return {
      status: 'demo-registered',
      message: `Temporary demo registration verified for ${fullName.trim()} (${organizationName.trim()}). You can now sign in with the Client role.`,
      email: email.trim().toLowerCase(),
      role: ROLES.CLIENT,
    };
  },

  /**
   * Temporary forgot-password flow preview.
   */
  async requestPasswordReset({ email }) {
    return {
      status: 'demo-reset-requested',
      email: email.trim().toLowerCase(),
      message:
        'If an account matches this email in a live environment, password reset instructions would be sent. Use the preview reset link below to test the Reset Password page.',
    };
  },

  /**
   * Temporary reset-password flow preview (password is never persisted).
   */
  async resetDemoPassword() {
    return {
      status: 'demo-password-reset',
      message:
        'Temporary demo password reset completed. No credentials were persisted; proceed to sign in.',
    };
  },

  async logout() {
    clearStoredSession();
  },
};
