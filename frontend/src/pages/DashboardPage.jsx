import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Building2,
  Database,
  Globe,
  Plus,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { AuthAlert } from '../components/auth';
import {
  Button,
  Card,
  DonutGauge,
  HorizontalBarChart,
  LoadingState,
  StatCard,
  StatusBadge,
  Table,
} from '../components/ui';
import { useClientWorkspace } from '../context/ClientWorkspaceContext';
import { assessmentService } from '../services/assessmentService';
import { DOMAIN_VERIFICATION_STATUS } from '../services/clientWorkspaceService';
import { intelligenceService } from '../services/intelligenceService';

const SEVERITY_BADGE = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Informational: 'informational',
};

const SCAN_STATUS_BADGE = {
  queued: 'neutral',
  running: 'info',
  completed: 'low',
  failed: 'critical',
  cancelled: 'medium',
};

const SCAN_COLUMNS = [
  { key: 'scan_type', header: 'Scan Type' },
  { key: 'target', header: 'Target' },
  {
    key: 'status',
    header: 'Status',
    render: (status, row) => (
      <StatusBadge
        variant={SCAN_STATUS_BADGE[status] || 'neutral'}
        size="sm"
        dot
      >
        {status} ({row.progress}%)
      </StatusBadge>
    ),
  },
  {
    key: 'start_time',
    header: 'Started',
    align: 'right',
    render: (ts) => (
      <span className="text-xs text-slate-400">
        {ts ? new Date(ts).toLocaleString() : '—'}
      </span>
    ),
  },
];

const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Informational'];

/**
 * Client Exposure Dashboard (Phase 5).
 * Shows real registered assets, discovered assets, completed assessments,
 * findings by severity, and recent scan activity with proper empty states.
 */
export default function DashboardPage() {
  const navigate = useNavigate();
  const {
    businessId,
    businessProfile,
    domains,
    assets,
    profileCompletion,
    isLoading,
    workspaceError,
  } = useClientWorkspace();

  const [discoveredCount, setDiscoveredCount] = useState(0);
  const [scans, setScans] = useState([]);
  const [severityCounts, setSeverityCounts] = useState({});
  const [totalFindings, setTotalFindings] = useState(0);
  const [posture, setPosture] = useState(null);
  const [execSummary, setExecSummary] = useState(null);

  useEffect(() => {
    let active = true;
    if (!businessId) {
      setDiscoveredCount(0);
      setScans([]);
      setSeverityCounts({});
      setTotalFindings(0);
      setPosture(null);
      setExecSummary(null);
      return undefined;
    }

    Promise.all([
      assessmentService.listDiscoveredAssets(businessId).catch(() => []),
      assessmentService.listBusinessScans(businessId).catch(() => []),
      assessmentService
        .listFindings({ businessId, page: 1, pageSize: 5 })
        .catch(() => ({ total: 0, severity_counts: {} })),
      intelligenceService.getSecurityPosture(businessId, false).catch(() => null),
      intelligenceService.getExecutiveSummary(businessId).catch(() => null),
    ]).then(([discList, scanList, findingsRes, postureRes, execRes]) => {
      if (!active) return;
      setDiscoveredCount(Array.isArray(discList) ? discList.length : 0);
      setScans(Array.isArray(scanList) ? scanList : []);
      setTotalFindings(findingsRes?.total ?? 0);
      setSeverityCounts(findingsRes?.severity_counts || {});
      setPosture(postureRes);
      setExecSummary(execRes);
    });

    return () => {
      active = false;
    };
  }, [businessId]);

  if (isLoading) {
    return (
      <LoadingState
        title="Loading Client Workspace…"
        description="Checking business profile, domains, assets, and assessment activity."
      />
    );
  }

  const verifiedCount = domains.filter(
    (d) => d.verificationStatus === DOMAIN_VERIFICATION_STATUS.VERIFIED
  ).length;
  const completedAssessments = scans.filter(
    (s) => s.status === 'completed'
  ).length;

  return (
    <div className="space-y-6">
      {workspaceError && (
        <AuthAlert
          type="info"
          title="Backend Sync Notice"
          message={workspaceError}
        />
      )}

      {/* Welcome & Quick Actions */}
      <Card>
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl space-y-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <StatusBadge variant="accent" dot>
                Client Workspace
              </StatusBadge>
              <StatusBadge
                variant={profileCompletion.isComplete ? 'low' : 'medium'}
              >
                {businessProfile
                  ? `${businessProfile.businessName} (${verifiedCount}/${domains.length} Verified Domains)`
                  : 'Business Profile Not Set'}
              </StatusBadge>
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              {businessProfile
                ? `${businessProfile.businessName} — Attack Surface Scope`
                : 'Welcome to SentinelScope'}
            </h2>
            <p className="text-sm leading-relaxed text-slate-400">
              Maintain your business profile, verify domain ownership, approve
              discovered assets, and run controlled service and vulnerability
              assessments.
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <Button
              variant="primary"
              leftIcon={Building2}
              onClick={() => navigate('/client/business-profile')}
            >
              {businessProfile ? 'Business Profile' : 'Setup Business Profile'}
            </Button>
            <Button
              variant="secondary"
              leftIcon={Globe}
              onClick={() => navigate('/client/asset-discovery')}
            >
              Asset Discovery
            </Button>
            <Button
              variant="outline"
              leftIcon={ShieldAlert}
              onClick={() => navigate('/client/security-assessment')}
            >
              Assessments
            </Button>
            <Button
              variant="outline"
              leftIcon={Plus}
              onClick={() => navigate('/client/asset-inventory?action=add')}
            >
              Add Asset
            </Button>
            <Button
              variant="outline"
              leftIcon={Upload}
              onClick={() => navigate('/client/asset-inventory?action=import')}
            >
              Import CSV
            </Button>
          </div>
        </div>
      </Card>

      {/* Exposure Summary Metrics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Registered Assets"
          value={assets.length}
          helperText="Client-provided authorized assets in inventory"
          icon={Database}
          badge={{
            label: assets.length > 0 ? 'Client-Provided' : 'Empty',
            variant: assets.length > 0 ? 'accent' : 'neutral',
          }}
        />

        <StatCard
          label="Discovered Assets"
          value={discoveredCount}
          helperText="Passively discovered subdomains from Amass"
          icon={Globe}
          badge={{
            label: discoveredCount > 0 ? 'Discovered' : 'None Yet',
            variant: discoveredCount > 0 ? 'info' : 'neutral',
          }}
        />

        <StatCard
          label="Completed Assessments"
          value={completedAssessments}
          helperText={`${scans.length} total scan job(s) recorded`}
          icon={Radar}
          badge={{
            label: completedAssessments > 0 ? 'Completed' : 'Standby',
            variant: completedAssessments > 0 ? 'low' : 'neutral',
          }}
        />

        <StatCard
          label="Security Findings"
          value={totalFindings}
          helperText={`Profile ${profileCompletion.percentage}% complete · ${verifiedCount} verified domain(s)`}
          icon={ShieldCheck}
          badge={{
            label: totalFindings > 0 ? 'Evidence Logged' : '0 Findings',
            variant: totalFindings > 0 ? 'medium' : 'neutral',
          }}
        />
      </div>

      {/* Posture & Automated Executive Summary */}
      {posture && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
          <Card title="Security Posture Score" subtitle="Weighted 0–100 external risk indicator">
            <div className="flex items-center gap-4">
              <DonutGauge score={posture.current_score} grade={posture.posture_grade} label="Posture" size={112} />
              <div className="space-y-1.5 text-xs">
                <StatusBadge variant={posture.current_score >= 70 ? 'low' : 'high'} size="sm">
                  {execSummary?.overall_security_status || `Grade ${posture.posture_grade}`}
                </StatusBadge>
                <p className="text-slate-400">{execSummary?.comparison_with_previous}</p>
                <Button variant="outline" size="sm" onClick={() => navigate('/client/security-posture')}>
                  View Posture Breakdown
                </Button>
              </div>
            </div>
          </Card>

          <Card
            title="Automated Executive Summary"
            subtitle={execSummary?.business_impact_summary || 'Management posture overview'}
            className="xl:col-span-2"
          >
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
              <div>
                <div className="mb-1.5 font-semibold text-slate-200">Top Recommended Actions</div>
                <ul className="list-disc space-y-1 pl-4 text-slate-300">
                  {(execSummary?.top_five_actions || posture.recommended_actions || []).slice(0, 5).map((act) => (
                    <li key={act}>{act}</li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="mb-1.5 font-semibold text-slate-200">Severity Distribution</div>
                <HorizontalBarChart
                  maxValue={Math.max(1, totalFindings)}
                  items={SEVERITY_ORDER.map((lvl) => ({
                    label: lvl,
                    value: severityCounts[lvl] ?? 0,
                    displayValue: String(severityCounts[lvl] ?? 0),
                  }))}
                />
              </div>
            </div>
          </Card>
        </div>
      )}

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-3 xl:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Recent Scan Activity
              </h3>
              <p className="text-xs text-slate-400">
                Real discovery, Nmap, and Nuclei scan jobs for your workspace.
              </p>
            </div>
            <Button
              variant="outline"
              size="sm"
              rightIcon={ArrowRight}
              onClick={() => navigate('/client/security-assessment')}
            >
              View Assessments
            </Button>
          </div>

          <Table
            columns={SCAN_COLUMNS}
            data={scans.slice(0, 5)}
            emptyState={{
              icon: Activity,
              title: 'No scan activity yet',
              description:
                'Verify a domain via DNS TXT and launch passive discovery or an authorized asset assessment.',
              action: {
                label: 'Open Asset Discovery',
                variant: 'primary',
                icon: Globe,
                onClick: () => navigate('/client/asset-discovery'),
              },
            }}
          />
        </div>

        <Card
          title="Findings by Severity"
          subtitle="Evidence-based detections from authorized scans"
        >
          {totalFindings === 0 ? (
            <div className="py-4 text-center text-xs text-slate-400">
              No findings recorded yet. Run an authorized assessment to inspect
              exposure findings.
            </div>
          ) : (
            <ul className="space-y-2.5">
              {SEVERITY_ORDER.map((level) => (
                <li
                  key={level}
                  className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#111827]/60 px-3.5 py-2.5"
                >
                  <StatusBadge
                    variant={SEVERITY_BADGE[level]}
                    size="sm"
                    dot
                  >
                    {level}
                  </StatusBadge>
                  <span className="text-sm font-semibold text-slate-100 tabular-nums">
                    {severityCounts[level] ?? 0}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}
