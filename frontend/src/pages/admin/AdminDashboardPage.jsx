import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Building2,
  Radar,
  Shield,
  UserCheck,
  Users,
} from 'lucide-react';
import {
  Button,
  Card,
  StatCard,
  StatusBadge,
  Table,
} from '../../components/ui';

const ADMIN_STAT_PLACEHOLDERS = [
  {
    label: 'Platform Accounts',
    value: '—',
    helperText: 'User directory connects in backend integration phase',
    icon: Users,
    badge: { label: 'Awaiting API', variant: 'neutral' },
  },
  {
    label: 'Client Businesses',
    value: '—',
    helperText: 'Registered small business workspaces will appear here',
    icon: Building2,
    badge: { label: 'Not connected', variant: 'neutral' },
  },
  {
    label: 'Security Analysts',
    value: '—',
    helperText: 'Analyst assignments and workload coverage pending',
    icon: UserCheck,
    badge: { label: 'Awaiting API', variant: 'neutral' },
  },
  {
    label: 'Scan Queues',
    value: '—',
    helperText: 'External discovery job telemetry is not active yet',
    icon: Radar,
    badge: { label: 'Standby', variant: 'info' },
  },
];

const ADMIN_TABLE_COLUMNS = [
  { key: 'event', header: 'System Event' },
  { key: 'scope', header: 'Target Scope' },
  { key: 'actor', header: 'Actor Role' },
  { key: 'status', header: 'Status' },
  { key: 'timestamp', header: 'Timestamp', align: 'right' },
];

const ADMIN_MODULES = [
  {
    title: 'User Management',
    description: 'Review user accounts, roles, and access states.',
    path: '/admin/users',
    icon: Users,
  },
  {
    title: 'Business Management',
    description: 'Manage onboarded small business organizations and scopes.',
    path: '/admin/businesses',
    icon: Building2,
  },
  {
    title: 'Analyst Management',
    description: 'Assign security analysts to client workspaces.',
    path: '/admin/analysts',
    icon: UserCheck,
  },
  {
    title: 'Scan Monitoring',
    description: 'Monitor external discovery tasks and system activity.',
    path: '/admin/scans',
    icon: Activity,
  },
];

/**
 * Admin Dashboard shell (Phase 2). Displays role-scoped empty baselines
 * without fabricated users, businesses, or scan metrics.
 */
export default function AdminDashboardPage() {
  const navigate = useNavigate();

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl space-y-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <StatusBadge variant="info" icon={Shield} dot>
                Administration Portal
              </StatusBadge>
              <StatusBadge variant="neutral">
                Backend Not Connected
              </StatusBadge>
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              Platform Administration Overview
            </h2>
            <p className="text-sm leading-relaxed text-slate-400">
              Central governance workspace for managing users, client
              businesses, analyst assignments, scan queues, and system audit
              activity.
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-3">
            <Button
              variant="primary"
              leftIcon={Users}
              rightIcon={ArrowRight}
              onClick={() => navigate('/admin/users')}
            >
              User Management
            </Button>
            <Button
              variant="outline"
              leftIcon={Building2}
              onClick={() => navigate('/admin/businesses')}
            >
              Businesses
            </Button>
          </div>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {ADMIN_STAT_PLACEHOLDERS.map((item) => (
          <StatCard
            key={item.label}
            label={item.label}
            value={item.value}
            helperText={item.helperText}
            icon={item.icon}
            badge={item.badge}
          />
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-3 xl:col-span-2">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Recent System Activity
              </h3>
              <p className="text-xs text-slate-400">
                Administrative events and scan operations will populate here.
              </p>
            </div>
            <StatusBadge variant="neutral" size="sm">
              0 Records
            </StatusBadge>
          </div>

          <Table
            columns={ADMIN_TABLE_COLUMNS}
            data={[]}
            emptyState={{
              icon: Activity,
              title: 'No system activity recorded yet',
              description:
                'Audit events, user provisioning, and scan telemetry will appear here once FastAPI and MongoDB integration are enabled.',
              action: {
                label: 'Open System Activity',
                variant: 'primary',
                icon: Activity,
                onClick: () => navigate('/admin/activity'),
              },
            }}
          />
        </div>

        <Card
          title="Governance Modules"
          subtitle="Admin sections ready for future backend wiring"
        >
          <ul className="space-y-2.5">
            {ADMIN_MODULES.map((mod) => {
              const Icon = mod.icon;
              return (
                <li key={mod.path}>
                  <button
                    type="button"
                    onClick={() => navigate(mod.path)}
                    className="flex w-full cursor-pointer items-start gap-3 rounded-lg border border-slate-800 bg-[#111827]/70 p-3 text-left transition-colors hover:border-slate-700 hover:bg-slate-800/40"
                  >
                    <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-slate-700/80 bg-[#172033] text-[#06B6D4]">
                      <Icon className="h-4 w-4" aria-hidden="true" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-semibold text-slate-200">
                        {mod.title}
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-400">
                        {mod.description}
                      </p>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </Card>
      </div>
    </div>
  );
}
