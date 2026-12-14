import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ExternalLink,
  Eye,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  LoadingState,
  Modal,
  StatusBadge,
  Table,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { assessmentService } from '../../services/assessmentService';

const SEVERITY_BADGE = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Informational: 'informational',
};

const VALIDATION_BADGE = {
  pending_validation: { label: 'Pending Validation', variant: 'medium' },
  confirmed: { label: 'Confirmed', variant: 'critical' },
  false_positive: { label: 'False Positive', variant: 'neutral' },
  remediated: { label: 'Remediated', variant: 'low' },
};

const SCAN_STATUS_BADGE = {
  queued: 'neutral',
  running: 'info',
  completed: 'low',
  failed: 'critical',
  cancelled: 'medium',
};

export default function SecurityAssessmentPage() {
  const navigate = useNavigate();
  const { businessId, businessProfile, assets, isLoading: workspaceLoading } =
    useClientWorkspace();
  const isDemo = Boolean(businessProfile?.isDemo);

  const [approvedDiscovered, setApprovedDiscovered] = useState([]);
  const [selectedTargetKey, setSelectedTargetKey] = useState('');
  const [scans, setScans] = useState([]);
  const [findings, setFindings] = useState([]);
  const [severityCounts, setSeverityCounts] = useState({});
  const [severityFilter, setSeverityFilter] = useState('');
  const [toolsStatus, setToolsStatus] = useState(null);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [cveDetails, setCveDetails] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isLaunching, setIsLaunching] = useState(false);
  const [feedback, setFeedback] = useState(null);

  const authorizedTargets = useMemo(() => {
    const invTargets = assets
      .filter((a) => a.ownershipStatus === 'Owned & Authorized')
      .map((a) => ({
        key: `inventory:${a.id}`,
        id: a.id,
        source: 'inventory',
        label: `${a.value} (${a.type} · Inventory)`,
      }));

    const discTargets = approvedDiscovered.map((d) => ({
      key: `discovered:${d.id}`,
      id: d.id,
      source: 'discovered',
      label: `${d.discovered_hostname} (Approved Discovered)`,
    }));

    return [...invTargets, ...discTargets];
  }, [assets, approvedDiscovered]);

  useEffect(() => {
    setSelectedTargetKey('');
    setSelectedFinding(null);
    setCveDetails(null);
    setFeedback(null);
  }, [businessId]);

  useEffect(() => {
    if (!selectedTargetKey && authorizedTargets.length > 0) {
      setSelectedTargetKey(authorizedTargets[0].key);
    }
  }, [authorizedTargets, selectedTargetKey]);

  const loadAssessmentData = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const [discData, scansData, findingsData, tools] = await Promise.all([
        assessmentService.listDiscoveredAssets(businessId, {
          reviewStatus: 'approved',
          authorizationStatus: 'authorized',
        }),
        assessmentService.listBusinessScans(businessId),
        assessmentService.listFindings({
          businessId,
          severity: severityFilter || undefined,
        }),
        assessmentService.getToolsStatus().catch(() => null),
      ]);
      setApprovedDiscovered(Array.isArray(discData) ? discData : []);
      setScans(Array.isArray(scansData) ? scansData : []);
      setFindings(Array.isArray(findingsData?.items) ? findingsData.items : []);
      setSeverityCounts(findingsData?.severity_counts || {});
      if (tools) setToolsStatus(tools);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load security assessment data.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [businessId, severityFilter]);

  useEffect(() => {
    if (!workspaceLoading) {
      loadAssessmentData();
    }
  }, [workspaceLoading, loadAssessmentData]);

  const handleLaunchAssessment = async (mode) => {
    const target = authorizedTargets.find((t) => t.key === selectedTargetKey);
    if (!businessId || !target) return;

    setFeedback(null);
    setIsLaunching(true);
    try {
      const scan =
        mode === 'service'
          ? await assessmentService.startServiceAssessment({
              businessId,
              assetId: target.id,
              assetSource: target.source,
            })
          : await assessmentService.startVulnerabilityAssessment({
              businessId,
              assetId: target.id,
              assetSource: target.source,
            });
      setFeedback({
        type: 'info',
        message: `${
          mode === 'service' ? 'Nmap service assessment' : 'Nuclei safe checks'
        } queued (${scan.id}) for ${scan.target}.`,
      });
      await loadAssessmentData();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to start security assessment.',
      });
    } finally {
      setIsLaunching(false);
    }
  };

  const handleCancelScan = async (scanId) => {
    setFeedback(null);
    try {
      await assessmentService.cancelScan(scanId);
      setFeedback({ type: 'info', message: 'Scan cancellation requested.' });
      await loadAssessmentData();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to cancel scan.',
      });
    }
  };

  const handleOpenFinding = async (finding) => {
    setSelectedFinding(finding);
    setCveDetails(null);
    if (finding.cve_id) {
      try {
        const details = await assessmentService.getCveDetails(finding.cve_id);
        setCveDetails(details);
      } catch {
        setCveDetails(null);
      }
    }
  };

  const scanColumns = [
    { key: 'scan_type', header: 'Assessment Type' },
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
      key: 'summary',
      header: 'Results / Notes',
      render: (summary, row) => {
        if (row.error_details) {
          return (
            <span className="text-xs text-red-300">{row.error_details}</span>
          );
        }
        if (row.scan_type === 'service_assessment') {
          return (
            <span className="text-xs text-slate-300">
              Open ports: {summary?.open_ports_count ?? 0} · CVE matches:{' '}
              {summary?.cve_candidates_logged ?? 0}
            </span>
          );
        }
        if (row.scan_type === 'vulnerability_assessment') {
          return (
            <span className="text-xs text-slate-300">
              Findings detected: {summary?.findings_count ?? 0}
            </span>
          );
        }
        return (
          <span className="text-xs text-slate-300">
            Subdomains: {summary?.total_discovered ?? 0}
          </span>
        );
      },
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (_, row) =>
        ['queued', 'running'].includes(row.status) ? (
          <Button
            variant="ghost"
            size="sm"
            leftIcon={XCircle}
            onClick={() => handleCancelScan(row.id)}
            className="text-red-400 hover:bg-red-500/10"
          >
            Cancel
          </Button>
        ) : (
          <span className="text-xs text-slate-500">—</span>
        ),
    },
  ];

  const findingColumns = [
    {
      key: 'finding_title',
      header: 'Finding',
      render: (title, row) => (
        <div>
          <div className="font-medium text-slate-100">{title}</div>
          <div className="text-xs text-slate-400">
            {row.affected_service || row.detection_source}
          </div>
        </div>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (sev) => (
        <StatusBadge
          variant={SEVERITY_BADGE[sev] || 'informational'}
          size="sm"
          dot
        >
          {sev}
        </StatusBadge>
      ),
    },
    {
      key: 'cve_id',
      header: 'CVE',
      render: (cve) =>
        cve ? (
          <StatusBadge variant="accent" size="sm">
            {cve}
          </StatusBadge>
        ) : (
          <span className="text-xs text-slate-500">—</span>
        ),
    },
    {
      key: 'validation_status',
      header: 'Validation',
      render: (status) => {
        const meta =
          VALIDATION_BADGE[status] || VALIDATION_BADGE.pending_validation;
        return (
          <StatusBadge variant={meta.variant} size="sm">
            {meta.label}
          </StatusBadge>
        );
      },
    },
    {
      key: 'actions',
      header: 'Evidence',
      align: 'right',
      render: (_, row) => (
        <Button
          variant="ghost"
          size="sm"
          leftIcon={Eye}
          onClick={() => handleOpenFinding(row)}
        >
          Details
        </Button>
      ),
    },
  ];

  if (workspaceLoading || isLoading) {
    return (
      <LoadingState
        title="Loading Security Assessment…"
        description="Fetching approved targets, scan jobs, and evidence-based findings."
      />
    );
  }

  if (!businessId) {
    return (
      <EmptyState
        icon={ShieldAlert}
        title="Business Profile Required"
        description="Set up your Business Profile, verify a domain, and register authorized assets before running assessments."
        action={{
          label: 'Go to Business Profile',
          onClick: () => navigate('/client/business-profile'),
        }}
      />
    );
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold tracking-tight text-slate-100">
                Controlled Security Assessment
              </h2>
              {toolsStatus && (
                <>
                  <StatusBadge
                    variant={toolsStatus.nmap ? 'low' : 'medium'}
                    size="sm"
                  >
                    Nmap: {toolsStatus.nmap ? 'Ready' : 'Not Installed'}
                  </StatusBadge>
                  <StatusBadge
                    variant={toolsStatus.nuclei ? 'low' : 'medium'}
                    size="sm"
                  >
                    Nuclei: {toolsStatus.nuclei ? 'Ready' : 'Not Installed'}
                  </StatusBadge>
                </>
              )}
            </div>
            <p className="text-sm text-slate-400">
              Run non-destructive Nmap service discovery and safe Nuclei checks
              strictly against approved assets within verified domain scope.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadAssessmentData}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {isDemo && (
        <AuthAlert
          type="info"
          title="DEMO DATA (Simulated Assessments)"
          message="Live Nmap and Nuclei execution is disabled for demo businesses. Displaying stored synthetic findings."
        />
      )}

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      {/* Launch Assessment */}
      <Card
        title="Start Authorized Assessment"
        subtitle="Only Owned & Authorized inventory assets or approved discovered assets are selectable"
      >
        {authorizedTargets.length === 0 ? (
          <EmptyState
            variant="inline"
            icon={ShieldCheck}
            title="No approved assessment targets available"
            description="Ensure a domain is verified via DNS TXT and add an 'Owned & Authorized' asset or approve a discovered subdomain."
            action={{
              label: 'Open Asset Inventory',
              onClick: () => navigate('/client/asset-inventory'),
            }}
          />
        ) : (
          <div className="flex flex-col gap-4 lg:flex-row lg:items-end">
            <div className="flex-1 space-y-1.5">
              <label
                htmlFor="assessment-target"
                className="block text-xs font-medium text-slate-300"
              >
                Approved Target Asset
              </label>
              <select
                id="assessment-target"
                value={selectedTargetKey}
                onChange={(e) => setSelectedTargetKey(e.target.value)}
                className="block w-full rounded-lg border border-slate-700/90 bg-[#111827] px-3.5 py-2.5 text-sm text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              >
                {authorizedTargets.map((target) => (
                  <option key={target.key} value={target.key}>
                    {target.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-wrap gap-3">
              <Button
                variant="secondary"
                leftIcon={Radar}
                isLoading={isLaunching}
                disabled={isDemo}
                onClick={() => handleLaunchAssessment('service')}
              >
                Run Service Discovery (Nmap)
              </Button>
              <Button
                variant="primary"
                leftIcon={ShieldAlert}
                isLoading={isLaunching}
                disabled={isDemo}
                onClick={() => handleLaunchAssessment('vulnerability')}
              >
                Run Safe Checks (Nuclei)
              </Button>
            </div>
          </div>
        )}
      </Card>

      {/* Scan History */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100">
            Scan Progress &amp; History
          </h3>
          <StatusBadge variant="neutral" size="sm">
            {scans.length} Job{scans.length === 1 ? '' : 's'}
          </StatusBadge>
        </div>
        <Table
          columns={scanColumns}
          data={scans}
          emptyState={{
            icon: Activity,
            title: 'No assessments executed yet',
            description:
              'Start a controlled Nmap or safe Nuclei assessment above to inspect real scan progress and results.',
          }}
        />
      </div>

      {/* Findings Section */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Evidence-Based Security Findings
            </h3>
            <p className="text-xs text-slate-400">
              Scanner detections require analyst validation before confirmation.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {Object.entries(severityCounts).map(([level, count]) => (
              <StatusBadge
                key={level}
                variant={SEVERITY_BADGE[level] || 'informational'}
                size="sm"
              >
                {level}: {count}
              </StatusBadge>
            ))}
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter findings by severity"
              className="rounded-lg border border-slate-700/90 bg-[#111827] px-3 py-1.5 text-xs text-slate-100 focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
          </div>
        </div>

        <Table
          columns={findingColumns}
          data={findings}
          emptyState={{
            icon: ShieldCheck,
            title: 'No security findings recorded yet',
            description:
              'Findings identified from authorized Nmap/NVD or safe Nuclei checks will appear here with evidence and remediation guidance.',
          }}
        />
      </div>

      {/* Finding Details Modal */}
      <Modal
        isOpen={Boolean(selectedFinding)}
        onClose={() => setSelectedFinding(null)}
        title={selectedFinding?.finding_title || 'Finding Details'}
        subtitle={selectedFinding?.affected_service || ''}
        size="lg"
        footer={
          <Button variant="outline" onClick={() => setSelectedFinding(null)}>
            Close
          </Button>
        }
      >
        {selectedFinding && (
          <div className="space-y-4 text-xs leading-relaxed">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge
                variant={
                  SEVERITY_BADGE[selectedFinding.severity] || 'informational'
                }
                dot
              >
                {selectedFinding.severity}
              </StatusBadge>
              <StatusBadge
                variant={
                  VALIDATION_BADGE[selectedFinding.validation_status]
                    ?.variant || 'medium'
                }
              >
                {VALIDATION_BADGE[selectedFinding.validation_status]?.label ||
                  selectedFinding.validation_status}
              </StatusBadge>
              {selectedFinding.template_id && (
                <StatusBadge variant="neutral">
                  Template: {selectedFinding.template_id} (v
                  {selectedFinding.template_version || 'unknown'})
                </StatusBadge>
              )}
            </div>

            <div>
              <div className="font-semibold text-slate-200">Description</div>
              <p className="mt-1 text-slate-400">
                {selectedFinding.description || 'No description provided.'}
              </p>
            </div>

            <div>
              <div className="font-semibold text-slate-200">Evidence</div>
              <div className="mt-1 rounded-lg border border-slate-800 bg-[#111827] p-3 font-mono text-[11px] text-slate-300">
                {selectedFinding.evidence || 'No raw evidence recorded.'}
              </div>
            </div>

            <div>
              <div className="font-semibold text-slate-200">
                Remediation Recommendation
              </div>
              <p className="mt-1 text-slate-300">
                {selectedFinding.remediation_recommendation ||
                  'Consult vendor security guidance.'}
              </p>
            </div>

            {cveDetails && (
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-3.5 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-[#06B6D4]">
                    NVD Reference: {cveDetails.cve_id}
                  </span>
                  {cveDetails.cvss_score !== null && (
                    <StatusBadge variant="info" size="sm">
                      CVSS {cveDetails.cvss_score}
                    </StatusBadge>
                  )}
                </div>
                <p className="text-slate-400">{cveDetails.description}</p>
                {cveDetails.reference_links?.length > 0 && (
                  <div className="flex flex-wrap gap-2 pt-1">
                    {cveDetails.reference_links.slice(0, 3).map((url) => (
                      <a
                        key={url}
                        href={url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-[11px] text-[#3B82F6] hover:underline"
                      >
                        <ExternalLink className="h-3 w-3" />
                        <span>Reference</span>
                      </a>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
