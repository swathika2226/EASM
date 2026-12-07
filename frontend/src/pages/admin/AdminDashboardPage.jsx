import { useEffect, useState } from 'react';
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
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  LoadingState,
  StatCard,
  StatusBadge,
  Table,
} from '../../components/ui';
import { apiClient } from '../../services/apiClient';

const ADMIN_TABLE_COLUMNS = [
  { key: 'action', header: 'Action' },
  {
    key: 'resource_type',
    header: 'Resource',
    render: (value, row) => (
      <span className="text-xs text-slate-300">
        {value}
        {row.resource_id ? ` (${row.resource_id})` : ''}
      </span>
    ),
  },
  {
    key: 'actor_email',
    header: 'Actor',
    render: (email, row) => (
      <span className="text-xs text-slate-300">
        {email || row.user_id || 'System'}
      </span>
    ),
  },
  {
    key: 'actor_role',
    header: 'Role',
    render: (role) => (
      <StatusBadge variant="info" size="sm">
        {role || 'system'}
      </StatusBadge>
    ),
  },
  {
    key: 'timestamp',
    header: 'Timestamp',
    align: 'right',
    render: (ts) => (
      <span className="text-xs text-slate-400">
        {ts ? new Date(ts).toLocaleString() : '—'}
      </span>
    ),
  },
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
 * Backend-connected Admin Dashboard displaying real MongoDB counts and audit logs.
 */
export default function AdminDashboardPage() {
  const navigate = useNavigate();
  const [overview, setOverview] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');

  useEffect(() => {
    let active = true;
    Promise.all([
      apiClient.get('/admin/overview'),
      apiClient.get('/admin/audit-logs?page=1&page_size=10'),
    ])
      .then(([overviewData, logsData]) => {
        if (!active) return;
        setOverview(overviewData);
        setAuditLogs(Array.isArray(logsData?.items) ? logsData.items : []);
      })
      .catch((err) => {
        if (!active) return;
        setErrorMessage(
          err.message || 'Unable to load administration overview.'
        );
      })
      .finally(() => {
        if (active) setIsLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  if (isLoading) {
    return (
      <LoadingState
        title="Loading Administration Overview…"
        description="Fetching platform metrics and audit activity from MongoDB."
      />
    );
  }

  const statCards = [
    {
      label: 'Platform Accounts',
      value: overview ? overview.total_users : '—',
      helperText: overview
        ? `${overview.total_clients} client(s), ${overview.total_admins} admin(s)`
        : 'User directory summary',
      icon: Users,
      badge: {
        label: overview ? 'Live' : 'Unavailable',
        variant: overview ? 'accent' : 'neutral',
      },
    },
    {
      label: 'Client Businesses',
      value: overview ? overview.total_businesses : '—',
      helperText: overview
        ? `${overview.verified_domains ?? 0}/${overview.total_domains} verified domain(s), ${overview.total_registered_assets} asset(s), ${overview.shadow_assets_count ?? 0} shadow`
        : 'Registered client organizations',
      icon: Building2,
      badge: {
        label: overview ? 'Live' : 'Unavailable',
        variant: overview ? 'info' : 'neutral',
      },
    },
    {
      label: 'Findings & Remediation',
      value: overview ? overview.total_findings ?? 0 : '—',
      helperText: overview
        ? `${overview.findings_by_severity?.Critical ?? 0} Critical, ${overview.findings_by_severity?.High ?? 0} High | ${overview.open_remediation_tasks ?? 0} open fix(es)`
        : 'Active database findings',
      icon: UserCheck,
      badge: {
        label: overview ? 'Live' : 'Unavailable',
        variant:
          (overview?.findings_by_severity?.Critical ?? 0) > 0
            ? 'critical'
            : 'low',
      },
    },
    {
      label: 'Scan Queues & Reports',
      value: overview ? overview.total_scans : '—',
      helperText: overview
        ? `${overview.active_scans ?? 0} active, ${overview.failed_scans ?? 0} failed | ${overview.total_reports ?? 0} PDF report(s)`
        : 'External scanning jobs recorded in database',
      icon: Radar,
      badge: {
        label: (overview?.active_scans ?? 0) > 0 ? 'Active' : 'Ready',
        variant: (overview?.active_scans ?? 0) > 0 ? 'accent' : 'info',
      },
    },
  ];

  return (
    <div className="space-y-6">
      {errorMessage && <AuthAlert type="error" message={errorMessage} />}

      <Card>
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl space-y-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <StatusBadge variant="info" icon={Shield} dot>
                Administration Portal
              </StatusBadge>
              <StatusBadge variant={errorMessage ? 'medium' : 'low'}>
                {errorMessage ? 'API Notice' : 'Backend Connected'}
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
        {statCards.map((item) => (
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
                Live audit trail recorded in MongoDB.
              </p>
            </div>
            <StatusBadge variant="neutral" size="sm">
              {auditLogs.length} Record{auditLogs.length === 1 ? '' : 's'}
            </StatusBadge>
          </div>

          <Table
            columns={ADMIN_TABLE_COLUMNS}
            data={auditLogs}
            emptyState={{
              icon: Activity,
              title: 'No system activity recorded yet',
              description:
                'Audit events such as logins, business updates, domain verifications, and asset changes will appear here.',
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
          subtitle="Admin sections available in this portal"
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
