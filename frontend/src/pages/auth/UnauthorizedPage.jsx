import { useLocation, useNavigate } from 'react-router-dom';
import { ArrowLeft, LogOut, ShieldAlert } from 'lucide-react';
import { Button, Card, StatusBadge } from '../../components/ui';
import {
  ROLE_META,
  getDashboardPathForRole,
} from '../../constants/navigation';
import { useAuth } from '../../context/AuthContext';

/**
 * Displayed when an authenticated user attempts to access a route outside their role.
 */
export default function UnauthorizedPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { user, role, logout } = useAuth();

  const roleInfo = ROLE_META[role];
  const attemptedPath = location.state?.attemptedPath;
  const requiredRoles = location.state?.requiredRoles || [];

  const handleSwitchRole = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#0B1120] px-4 py-12 text-slate-100">
      <div className="w-full max-w-lg">
        <Card>
          <div className="flex flex-col items-center text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-red-500/30 bg-red-500/10 text-red-400">
              <ShieldAlert className="h-6 w-6" aria-hidden="true" />
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <StatusBadge variant="critical" dot>
                403 — Access Restricted
              </StatusBadge>
              {roleInfo && (
                <StatusBadge variant={roleInfo.badgeVariant}>
                  Signed in as {roleInfo.label}
                </StatusBadge>
              )}
            </div>

            <h1 className="mt-4 text-xl font-semibold tracking-tight text-slate-100">
              Unauthorized Route Access
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-400">
              Your current role ({roleInfo?.label || 'Guest'}) does not have
              permission to view{' '}
              {attemptedPath ? (
                <code className="rounded bg-[#111827] px-1.5 py-0.5 text-xs text-slate-200">
                  {attemptedPath}
                </code>
              ) : (
                'this section'
              )}
              .
              {requiredRoles.length > 0 && (
                <>
                  {' '}
                  Allowed role(s):{' '}
                  <span className="font-medium text-slate-200">
                    {requiredRoles
                      .map((r) => ROLE_META[r]?.label || r)
                      .join(', ')}
                  </span>
                  .
                </>
              )}
            </p>

            {user && (
              <div className="mt-4 w-full rounded-lg border border-slate-800 bg-[#111827] px-4 py-3 text-left text-xs text-slate-400">
                <div>
                  Active Demo Session:{' '}
                  <span className="font-medium text-slate-200">
                    {user.email}
                  </span>
                </div>
              </div>
            )}

            <div className="mt-6 flex w-full flex-col gap-3 sm:flex-row sm:justify-center">
              <Button
                variant="primary"
                leftIcon={ArrowLeft}
                onClick={() => navigate(getDashboardPathForRole(role))}
              >
                Go to {roleInfo?.label || 'My'} Dashboard
              </Button>
              <Button
                variant="outline"
                leftIcon={LogOut}
                onClick={handleSwitchRole}
              >
                Sign Out &amp; Switch Role
              </Button>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
