import { ROLE_META } from '../constants/navigation';
import { ApiError, apiClient } from './apiClient';

function normalizeUser(apiUser) {
  if (!apiUser || !ROLE_META[apiUser.role]) return null;
  return {
    id: apiUser.id,
    name: apiUser.name,
    email: apiUser.email,
    role: apiUser.role,
    roleLabel: ROLE_META[apiUser.role].label,
    organizationName: apiUser.organization_name || null,
    isActive: apiUser.is_active !== false,
    createdAt: apiUser.created_at,
  };
}

/**
 * Backend-connected authentication service using FastAPI + HttpOnly JWT cookies.
 */
export const authService = {
  async getCurrentSession() {
    try {
      const apiUser = await apiClient.get('/auth/me');
      return normalizeUser(apiUser);
    } catch (error) {
      if (error instanceof ApiError && (error.status === 401 || error.status === 0)) {
        return null;
      }
      throw error;
    }
  },

  async login({ email, password }) {
    const data = await apiClient.post('/auth/login', {
      email: email.trim().toLowerCase(),
      password,
    });
    return normalizeUser(data?.user);
  },

  async registerClient({ fullName, organizationName, email, password }) {
    const data = await apiClient.post('/auth/register', {
      name: fullName.trim(),
      organization_name: organizationName?.trim() || null,
      email: email.trim().toLowerCase(),
      password,
    });
    return {
      user: normalizeUser(data?.user),
      message: data?.message || 'Client account registered successfully.',
    };
  },

  async refresh() {
    const data = await apiClient.post('/auth/refresh');
    return normalizeUser(data?.user);
  },

  /**
   * Forgot/reset password email delivery is not wired to an SMTP provider yet.
   */
  async requestPasswordReset({ email }) {
    return {
      status: 'reset-preview',
      email: email.trim().toLowerCase(),
      message:
        'Password reset email delivery will be enabled once outbound email is configured. Use the preview link below to inspect the Reset Password page.',
    };
  },

  async resetDemoPassword() {
    return {
      status: 'reset-preview',
      message:
        'Reset Password UI verified. Contact an administrator or wait for email-token reset support to change stored passwords.',
    };
  },

  async logout() {
    try {
      await apiClient.post('/auth/logout');
    } catch {
      // Clear local auth state even if backend is temporarily unreachable
    }
  },
};
