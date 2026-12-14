import { Building2, FlaskConical, LogOut, Menu, ShieldCheck } from 'lucide-react';
import { useOptionalClientWorkspace } from '../../context/ClientWorkspaceContext';
import Button from '../ui/Button';
import StatusBadge from '../ui/StatusBadge';

/**
 * Top navigation bar providing mobile menu control, active route context,
 * role indicator, signed-in demo user metadata, and logout action.
 */
export default function TopNav({
  currentRoute,
  onOpenSidebar,
  portalName = 'Workspace',
  roleLabel,
  roleBadgeVariant = 'info',
  user,
  onLogout,
}) {
  const clientWorkspace = useOptionalClientWorkspace();
  const businesses = clientWorkspace?.businesses || [];
  const demoCount = businesses.filter((b) => b.isDemo).length;

  return (
    <header className="sticky top-0 z-30 flex h-16 shrink-0 items-center justify-between gap-4 border-b border-slate-800 bg-[#111827]/95 px-4 sm:px-6 lg:px-8">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenSidebar}
          className="inline-flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg border border-slate-700/80 bg-[#172033] text-slate-300 hover:bg-slate-800 hover:text-white lg:hidden"
          aria-label="Open navigation menu"
        >
          <Menu className="h-4 w-4" />
        </button>

        <div className="min-w-0">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="hidden sm:inline">SentinelScope</span>
            <span aria-hidden="true" className="hidden text-slate-600 sm:inline">
              /
            </span>
            <span className="truncate">{portalName}</span>
            <span aria-hidden="true" className="text-slate-600">
              /
            </span>
            <span className="truncate font-medium text-slate-200">
              {currentRoute?.label || 'Dashboard'}
            </span>
          </div>
          <h1 className="truncate text-sm font-semibold text-slate-100 sm:text-base">
            {currentRoute?.label || 'Dashboard'}
          </h1>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-2.5 sm:gap-3">
        {clientWorkspace && (businesses.length > 1 || demoCount > 0) && (
          <div className="flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#172033] px-2.5 py-1">
            <Building2 className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
            <select
              aria-label="Select business workspace"
              value={clientWorkspace.businessId || ''}
              onChange={(e) => clientWorkspace.selectBusiness(e.target.value)}
              className="max-w-52 cursor-pointer bg-transparent text-xs font-medium text-slate-100 outline-none"
            >
              {businesses.map((biz) => (
                <option
                  key={biz.id}
                  value={biz.id}
                  className="bg-[#111827] text-slate-100"
                >
                  {biz.businessName} · {biz.primaryDomain}
                  {biz.isDemo ? ' [DEMO]' : ''}
                </option>
              ))}
            </select>
          </div>
        )}

        {clientWorkspace && (
          <div className="hidden items-center gap-1.5 sm:flex">
            {demoCount < 5 && (
              <Button
                variant="outline"
                size="sm"
                leftIcon={FlaskConical}
                isLoading={clientWorkspace.isDemoActionLoading}
                onClick={() => clientWorkspace.seedDemoEnvironment()}
              >
                Load Demo Mode
              </Button>
            )}
            {demoCount > 0 && (
              <Button
                variant="ghost"
                size="sm"
                disabled={clientWorkspace.isDemoActionLoading}
                onClick={() => clientWorkspace.clearDemoEnvironment()}
              >
                Clear Demo
              </Button>
            )}
          </div>
        )}

        {roleLabel && (
          <StatusBadge
            variant={roleBadgeVariant}
            size="md"
            icon={ShieldCheck}
            className="hidden sm:inline-flex"
          >
            {roleLabel}
          </StatusBadge>
        )}

        {user && (
          <div
            className="hidden items-center gap-2 rounded-lg border border-slate-800 bg-[#172033] px-3 py-1.5 text-xs text-slate-300 md:flex"
            title={`Signed in as ${user.email}`}
          >
            <span
              className="h-2 w-2 rounded-full bg-[#06B6D4]"
              aria-hidden="true"
            />
            <span className="max-w-44 truncate">{user.email}</span>
          </div>
        )}

        {onLogout && (
          <Button
            variant="outline"
            size="sm"
            leftIcon={LogOut}
            onClick={onLogout}
          >
            <span className="hidden sm:inline">Sign Out</span>
            <span className="sm:hidden">Exit</span>
          </Button>
        )}
      </div>
    </header>
  );
}
