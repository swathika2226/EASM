import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Building2,
  FileText,
  Globe,
  Layers,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Button,
  Card,
  StatCard,
  StatusBadge,
  Table,
} from '../components/ui';

const SUMMARY_PLACEHOLDERS = [
  {
    label: 'Discovered Assets',
    value: '—',
    helperText: 'Connect a business domain to begin external mapping',
    icon: Globe,
    badge: { label: 'Awaiting setup', variant: 'neutral' },
  },
  {
    label: 'Exposed Services',
    value: '—',
    helperText: 'No security assessments have been executed yet',
    icon: ShieldAlert,
    badge: { label: 'Not scanned', variant: 'neutral' },
  },
  {
    label: 'Shadow Assets',
    value: '—',
    helperText: 'Unmanaged asset detection runs after initial discovery',
    icon: Layers,
    badge: { label: 'Not scanned', variant: 'neutral' },
  },
  {
    label: 'Risk Posture',
    value: '—',
    helperText: 'Calculated once asset and assessment baselines exist',
    icon: ShieldCheck,
    badge: { label: 'Unassessed', variant: 'info' },
  },
];

const OVERVIEW_COLUMNS = [
  { key: 'asset', header: 'Asset' },
  { key: 'type', header: 'Asset Type' },
  { key: 'status', header: 'Status' },
  { key: 'severity', header: 'Severity' },
  { key: 'updatedAt', header: 'Last Observed', align: 'right' },
];

const WORKFLOW_STEPS = [
  {
    title: '1. Configure Business Profile',
    description:
      'Register primary domains, organization details, and critical assets.',
    path: '/client/business-profile',
    icon: Building2,
  },
  {
    title: '2. Map External Assets',
    description:
      'Discover internet-facing subdomains, hosts, and public services.',
    path: '/client/asset-discovery',
    icon: Globe,
  },
  {
    title: '3. Assess Security & Shadow Assets',
    description:
      'Review exposed services, unmanaged assets, and business impact.',
    path: '/client/security-assessment',
    icon: ShieldAlert,
  },
  {
    title: '4. Generate Risk Reports',
    description:
      'Export executive and technical summaries for stakeholders.',
    path: '/client/reports',
    icon: FileText,
  },
];

const SEVERITY_LEGEND = [
  { variant: 'critical', label: 'Critical', detail: 'Immediate exposure risk' },
  { variant: 'high', label: 'High', detail: 'Significant attack vector' },
  { variant: 'medium', label: 'Medium', detail: 'Moderate hardening gap' },
  { variant: 'low', label: 'Low', detail: 'Informational or low impact' },
];

/**
 * Client Welcome / Empty Dashboard for SentinelScope.
 * Preserves Phase 1 design system without fabricated scan data or statistics.
 */
export default function DashboardPage() {
  const navigate = useNavigate();

  return (
    <div className="space-y-6">
      {/* Welcome Banner */}
      <Card>
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl space-y-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <StatusBadge variant="accent" dot>
                External Attack Surface Intelligence
              </StatusBadge>
              <StatusBadge variant="neutral">
                Workspace Not Configured
              </StatusBadge>
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              Welcome to SentinelScope
            </h2>
            <p className="text-sm leading-relaxed text-slate-400">
              Map your small business&apos;s internet-facing footprint, surface
              unmanaged shadow assets, evaluate exposure severity, and translate
              findings into clear business priorities.
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-3">
            <Button
              variant="primary"
              leftIcon={Building2}
              rightIcon={ArrowRight}
              onClick={() => navigate('/client/business-profile')}
            >
              Setup Business Profile
            </Button>
            <Button
              variant="outline"
              leftIcon={Globe}
              onClick={() => navigate('/client/asset-discovery')}
            >
              Asset Discovery
            </Button>
          </div>
        </div>
      </Card>

      {/* Baseline Metric Placeholders */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {SUMMARY_PLACEHOLDERS.map((item) => (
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

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-3 xl:col-span-2">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                External Surface Inventory
              </h3>
              <p className="text-xs text-slate-400">
                Discovered assets and assessment statuses will populate here.
              </p>
            </div>
            <StatusBadge variant="neutral" size="sm">
              0 Records
            </StatusBadge>
          </div>

          <Table
            columns={OVERVIEW_COLUMNS}
            data={[]}
            emptyState={{
              icon: Globe,
              title: 'No external assets mapped yet',
              description:
                'This workspace does not have any discovery scans or asset records yet. Configure a Business Profile to prepare your external scope.',
              action: {
                label: 'Go to Business Profile',
                variant: 'primary',
                icon: Building2,
                onClick: () => navigate('/client/business-profile'),
              },
            }}
          />
        </div>

        <div className="space-y-6">
          <Card
            title="Platform Workflow"
            subtitle="Planned modules ready for future implementation"
          >
            <ul className="space-y-2.5">
              {WORKFLOW_STEPS.map((step) => {
                const Icon = step.icon;
                return (
                  <li key={step.path}>
                    <button
                      type="button"
                      onClick={() => navigate(step.path)}
                      className="flex w-full cursor-pointer items-start gap-3 rounded-lg border border-slate-800 bg-[#111827]/70 p-3 text-left transition-colors hover:border-slate-700 hover:bg-slate-800/40"
                    >
                      <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-slate-700/80 bg-[#172033] text-[#06B6D4]">
                        <Icon className="h-4 w-4" aria-hidden="true" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="text-xs font-semibold text-slate-200">
                          {step.title}
                        </div>
                        <p className="mt-0.5 text-xs leading-relaxed text-slate-400">
                          {step.description}
                        </p>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </Card>

          <Card
            title="Severity Classification"
            subtitle="Standardized risk scale used across assessments"
          >
            <ul className="space-y-2.5">
              {SEVERITY_LEGEND.map((item) => (
                <li
                  key={item.variant}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800/80 bg-[#111827]/50 px-3 py-2"
                >
                  <StatusBadge variant={item.variant} dot size="sm">
                    {item.label}
                  </StatusBadge>
                  <span className="text-xs text-slate-400">{item.detail}</span>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>
    </div>
  );
}
