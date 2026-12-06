import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ClipboardCheck,
  FileSearch,
  FolderKanban,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Button,
  Card,
  StatCard,
  StatusBadge,
  Table,
} from '../../components/ui';

const ANALYST_STAT_PLACEHOLDERS = [
  {
    label: 'Assigned Businesses',
    value: '—',
    helperText: 'Organizations routed to your queue will appear here',
    icon: FolderKanban,
    badge: { label: 'Awaiting API', variant: 'neutral' },
  },
  {
    label: 'Assets Pending Review',
    value: '—',
    helperText: 'Discovered domains and endpoints awaiting verification',
    icon: FileSearch,
    badge: { label: 'Not loaded', variant: 'neutral' },
  },
  {
    label: 'Findings to Validate',
    value: '—',
    helperText: 'Unverified findings requiring analyst triage',
    icon: ShieldCheck,
    badge: { label: 'Not loaded', variant: 'neutral' },
  },
  {
    label: 'Remediation Queue',
    value: '—',
    helperText: 'Client mitigation verification items pending check',
    icon: ClipboardCheck,
    badge: { label: 'Standby', variant: 'info' },
  },
];

const ANALYST_TABLE_COLUMNS = [
  { key: 'business', header: 'Business' },
  { key: 'target', header: 'Asset / Finding' },
  { key: 'stage', header: 'Review Stage' },
  { key: 'severity', header: 'Severity' },
  { key: 'assignedAt', header: 'Assigned', align: 'right' },
];

const ANALYST_WORKFLOW = [
  {
    title: 'Assigned Businesses',
    description: 'Inspect small business profiles assigned to your scope.',
    path: '/analyst/businesses',
    icon: FolderKanban,
  },
  {
    title: 'Asset Review',
    description: 'Verify ownership of discovered external hosts and domains.',
    path: '/analyst/asset-review',
    icon: FileSearch,
  },
  {
    title: 'Finding Validation',
    description: 'Confirm exposure evidence and eliminate false positives.',
    path: '/analyst/finding-validation',
    icon: ShieldCheck,
  },
  {
    title: 'Risk Assessment Review',
    description: 'Validate severity classifications and remediation priority.',
    path: '/analyst/risk-review',
    icon: ShieldAlert,
  },
];

/**
 * Security Analyst Dashboard shell (Phase 2). Displays empty structural
 * baselines without fabricated client businesses or security findings.
 */
export default function AnalystDashboardPage() {
  const navigate = useNavigate();

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl space-y-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <StatusBadge variant="low" icon={ShieldCheck} dot>
                Analyst Workbench
              </StatusBadge>
              <StatusBadge variant="neutral">
                No Assignments Loaded
              </StatusBadge>
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              Security Analyst Review Workspace
            </h2>
            <p className="text-sm leading-relaxed text-slate-400">
              Review assigned small business workspaces, validate discovered
              external assets and findings, confirm risk impact, and track
              remediation progress.
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-3">
            <Button
              variant="primary"
              leftIcon={FolderKanban}
              rightIcon={ArrowRight}
              onClick={() => navigate('/analyst/businesses')}
            >
              Assigned Businesses
            </Button>
            <Button
              variant="outline"
              leftIcon={ShieldCheck}
              onClick={() => navigate('/analyst/finding-validation')}
            >
              Finding Validation
            </Button>
          </div>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {ANALYST_STAT_PLACEHOLDERS.map((item) => (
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
                Validation Queue
              </h3>
              <p className="text-xs text-slate-400">
                Assigned asset and finding validation tasks will appear here.
              </p>
            </div>
            <StatusBadge variant="neutral" size="sm">
              0 Records
            </StatusBadge>
          </div>

          <Table
            columns={ANALYST_TABLE_COLUMNS}
            data={[]}
            emptyState={{
              icon: ShieldCheck,
              title: 'No items in validation queue',
              description:
                'No client businesses or security findings have been assigned yet. Review items will populate once backend services are connected.',
              action: {
                label: 'View Assigned Businesses',
                variant: 'primary',
                icon: FolderKanban,
                onClick: () => navigate('/analyst/businesses'),
              },
            }}
          />
        </div>

        <Card
          title="Analyst Workflow"
          subtitle="Review stages available in this workbench"
        >
          <ul className="space-y-2.5">
            {ANALYST_WORKFLOW.map((step) => {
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
      </div>
    </div>
  );
}
