import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ClipboardCheck,
  FileSearch,
  FolderKanban,
  ShieldAlert,
  ShieldCheck,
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
import { assessmentService } from '../../services/assessmentService';
import { intelligenceService } from '../../services/intelligenceService';

const ANALYST_TABLE_COLUMNS = [
  { key: 'business_name', header: 'Business' },
  { key: 'primary_domain', header: 'Primary Domain' },
  { key: 'industry', header: 'Industry' },
  { key: 'country', header: 'Country' },
  {
    key: 'updated_at',
    header: 'Updated',
    align: 'right',
    render: (ts) => (
      <span className="text-xs text-slate-400">
        {ts ? new Date(ts).toLocaleDateString() : '—'}
      </span>
    ),
  },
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
 * Backend-connected Security Analyst Dashboard displaying real assigned businesses
 * without fabricated client organizations or security findings.
 */
export default function AnalystDashboardPage() {
  const navigate = useNavigate();
  const [assignedBusinesses, setAssignedBusinesses] = useState([]);
  const [shadowSummary, setShadowSummary] = useState(null);
  const [findingsTotal, setFindingsTotal] = useState(0);
  const [remediationTasks, setRemediationTasks] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');

  useEffect(() => {
    let active = true;
    Promise.all([
      apiClient.get('/businesses'),
      intelligenceService.listShadowAssets().catch(() => null),
      assessmentService
        .listFindings({ validationStatus: 'pending_validation', pageSize: 1 })
        .catch(() => null),
      intelligenceService.listRemediationTasks().catch(() => []),
    ])
      .then(([bizData, shadowData, findingsData, tasksData]) => {
        if (!active) return;
        setAssignedBusinesses(Array.isArray(bizData) ? bizData : []);
        setShadowSummary(shadowData?.summary || null);
        setFindingsTotal(findingsData?.total ?? 0);
        setRemediationTasks(Array.isArray(tasksData) ? tasksData : []);
      })
      .catch((err) => {
        if (active) {
          setErrorMessage(
            err.message || 'Unable to load assigned businesses.'
          );
        }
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
        title="Loading Analyst Workbench…"
        description="Checking assigned client organizations."
      />
    );
  }

  const statCards = [
    {
      label: 'Assigned Businesses',
      value: assignedBusinesses.length,
      helperText:
        assignedBusinesses.length > 0
          ? 'Organizations assigned to your review scope'
          : 'No businesses have been assigned by an Admin yet',
      icon: FolderKanban,
      badge: {
        label: assignedBusinesses.length > 0 ? 'Assigned' : 'Empty',
        variant: assignedBusinesses.length > 0 ? 'low' : 'neutral',
      },
    },
    {
      label: 'Shadow Assets Pending',
      value: shadowSummary ? shadowSummary.pending_review_count : 0,
      helperText: shadowSummary
        ? `${shadowSummary.total_shadow_assets} unmanaged host(s) detected`
        : 'Discovered hosts awaiting review across assigned businesses',
      icon: FileSearch,
      badge: {
        label:
          (shadowSummary?.pending_review_count ?? 0) > 0
            ? 'Needs Review'
            : 'Clear',
        variant:
          (shadowSummary?.pending_review_count ?? 0) > 0
            ? 'medium'
            : 'neutral',
      },
    },
    {
      label: 'Findings to Validate',
      value: findingsTotal,
      helperText: 'Pending findings awaiting analyst validation',
      icon: ShieldCheck,
      badge: {
        label: findingsTotal > 0 ? 'Queue Open' : 'Clear',
        variant: findingsTotal > 0 ? 'high' : 'low',
      },
    },
    {
      label: 'Remediation Queue',
      value: remediationTasks.filter((t) => t.status !== 'verified_resolved')
        .length,
      helperText: `${remediationTasks.filter((t) => t.status === 'fixed_pending_verification').length} awaiting verification`,
      icon: ClipboardCheck,
      badge: {
        label:
          remediationTasks.filter(
            (t) => t.status === 'fixed_pending_verification'
          ).length > 0
            ? 'Verify Fixes'
            : 'Active',
        variant: 'info',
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
              <StatusBadge variant="low" icon={ShieldCheck} dot>
                Analyst Workbench
              </StatusBadge>
              <StatusBadge variant="neutral">
                {assignedBusinesses.length} Assigned Business
                {assignedBusinesses.length === 1 ? '' : 'es'}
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
                Assigned Client Workspaces
              </h3>
              <p className="text-xs text-slate-400">
                Businesses explicitly assigned to your analyst account.
              </p>
            </div>
            <StatusBadge variant="neutral" size="sm">
              {assignedBusinesses.length} Record
              {assignedBusinesses.length === 1 ? '' : 's'}
            </StatusBadge>
          </div>

          <Table
            columns={ANALYST_TABLE_COLUMNS}
            data={assignedBusinesses}
            emptyState={{
              icon: ShieldCheck,
              title: 'No businesses assigned yet',
              description:
                'An Admin must assign client businesses to your account before they appear in your review queue.',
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
