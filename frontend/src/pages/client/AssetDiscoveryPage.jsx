import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  Globe,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  LoadingState,
  StatusBadge,
  Table,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { assessmentService } from '../../services/assessmentService';
import { DOMAIN_VERIFICATION_STATUS } from '../../services/clientWorkspaceService';

const REVIEW_BADGE = {
  pending_review: { label: 'Pending Review', variant: 'medium' },
  approved: { label: 'Approved', variant: 'low' },
  rejected: { label: 'Rejected', variant: 'critical' },
};

const AUTH_BADGE = {
  pending_authorization: { label: 'Pending Auth', variant: 'neutral' },
  authorized: { label: 'Authorized', variant: 'accent' },
  unauthorized: { label: 'Unauthorized', variant: 'critical' },
};

const SCAN_STATUS_BADGE = {
  queued: 'neutral',
  running: 'info',
  completed: 'low',
  failed: 'critical',
  cancelled: 'medium',
};

export default function AssetDiscoveryPage() {
  const navigate = useNavigate();
  const { businessId, businessProfile, domains, isLoading: workspaceLoading } =
    useClientWorkspace();
  const isDemo = Boolean(businessProfile?.isDemo);

  const verifiedDomains = domains.filter(
    (d) => d.verificationStatus === DOMAIN_VERIFICATION_STATUS.VERIFIED
  );

  const [selectedDomainId, setSelectedDomainId] = useState('');
  const [discoveredAssets, setDiscoveredAssets] = useState([]);
  const [discoveryScans, setDiscoveryScans] = useState([]);
  const [toolsStatus, setToolsStatus] = useState(null);
  const [reviewFilter, setReviewFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [isLoading, setIsLoading] = useState(true);
  const [isLaunching, setIsLaunching] = useState(false);
  const [feedback, setFeedback] = useState(null);

  useEffect(() => {
    setSelectedDomainId('');
    setFeedback(null);
  }, [businessId]);

  useEffect(() => {
    if (!selectedDomainId && verifiedDomains.length > 0) {
      setSelectedDomainId(verifiedDomains[0].id);
    }
  }, [verifiedDomains, selectedDomainId]);

  const loadDiscoveryData = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const [assetsData, scansData, tools] = await Promise.all([
        assessmentService.listDiscoveredAssets(businessId, {
          reviewStatus: reviewFilter || undefined,
          search: searchQuery || undefined,
        }),
        assessmentService.listBusinessScans(businessId),
        assessmentService.getToolsStatus().catch(() => null),
      ]);
      setDiscoveredAssets(Array.isArray(assetsData) ? assetsData : []);
      setDiscoveryScans(
        (Array.isArray(scansData) ? scansData : []).filter(
          (s) => s.scan_type === 'passive_discovery'
        )
      );
      if (tools) setToolsStatus(tools);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load asset discovery data.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [businessId, reviewFilter, searchQuery]);

  useEffect(() => {
    if (!workspaceLoading) {
      loadDiscoveryData();
    }
  }, [workspaceLoading, loadDiscoveryData]);

  const handleStartDiscovery = async () => {
    if (!businessId || !selectedDomainId) return;
    setFeedback(null);
    setIsLaunching(true);
    try {
      const scan = await assessmentService.startDiscoveryScan({
        businessId,
        domainId: selectedDomainId,
      });
      setFeedback({
        type: 'info',
        message: `Passive discovery scan (${scan.id}) started for ${scan.target}. Refresh to check updated status.`,
      });
      await loadDiscoveryData();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to launch passive discovery scan.',
      });
    } finally {
      setIsLaunching(false);
    }
  };

  const handleReview = async (assetId, action) => {
    setFeedback(null);
    try {
      const updated = await assessmentService.reviewDiscoveredAsset(assetId, {
        action,
      });
      setDiscoveredAssets((prev) =>
        prev.map((item) => (item.id === assetId ? updated : item))
      );
      setFeedback({
        type: 'success',
        message: `Discovered asset "${updated.discovered_hostname}" marked as ${updated.review_status}.`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to update discovered asset status.',
      });
    }
  };

  const latestScan = discoveryScans[0] || null;

  const columns = [
    {
      key: 'discovered_hostname',
      header: 'Discovered Hostname',
      render: (host, row) => (
        <div>
          <div className="font-medium text-slate-100">{host}</div>
          <div className="text-xs text-slate-400">
            Parent: {row.parent_domain} · Source: {row.discovery_source}
          </div>
        </div>
      ),
    },
    {
      key: 'in_asset_inventory',
      header: 'Inventory Comparison',
      render: (inInv) => (
        <StatusBadge variant={inInv ? 'accent' : 'neutral'} size="sm">
          {inInv ? 'In Client Inventory' : 'Newly Discovered'}
        </StatusBadge>
      ),
    },
    {
      key: 'review_status',
      header: 'Review Status',
      render: (status) => {
        const meta = REVIEW_BADGE[status] || REVIEW_BADGE.pending_review;
        return (
          <StatusBadge variant={meta.variant} size="sm" dot>
            {meta.label}
          </StatusBadge>
        );
      },
    },
    {
      key: 'authorization_status',
      header: 'Scan Authorization',
      render: (status) => {
        const meta = AUTH_BADGE[status] || AUTH_BADGE.pending_authorization;
        return (
          <StatusBadge variant={meta.variant} size="sm">
            {meta.label}
          </StatusBadge>
        );
      },
    },
    {
      key: 'actions',
      header: 'Review Actions',
      align: 'right',
      render: (_, row) => (
        <div className="inline-flex items-center gap-1.5">
          <Button
            variant="secondary"
            size="sm"
            leftIcon={CheckCircle2}
            disabled={row.review_status === 'approved'}
            onClick={() => handleReview(row.id, 'approve')}
          >
            Approve
          </Button>
          <Button
            variant="ghost"
            size="sm"
            leftIcon={XCircle}
            disabled={row.review_status === 'rejected'}
            onClick={() => handleReview(row.id, 'reject')}
            className="text-red-400 hover:bg-red-500/10 hover:text-red-300"
          >
            Reject
          </Button>
        </div>
      ),
    },
  ];

  if (workspaceLoading || isLoading) {
    return (
      <LoadingState
        title="Loading Asset Discovery…"
        description="Checking verified domains and passive discovery records."
      />
    );
  }

  if (!businessId) {
    return (
      <EmptyState
        icon={Globe}
        title="Configure Business Profile First"
        description="Create your business profile and verify a domain via DNS TXT before launching passive subdomain discovery."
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
                Passive Asset Discovery (OWASP Amass)
              </h2>
              {toolsStatus && (
                <StatusBadge
                  variant={toolsStatus.amass ? 'low' : 'medium'}
                  size="sm"
                  dot
                >
                  {toolsStatus.amass ? 'Amass Ready' : 'Amass Not Installed'}
                </StatusBadge>
              )}
            </div>
            <p className="text-sm text-slate-400">
              Discover publicly exposed subdomains for DNS-verified domains.
              Discovered assets require explicit approval before security
              assessment.
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <Button
              variant="outline"
              size="sm"
              leftIcon={RefreshCw}
              onClick={loadDiscoveryData}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {isDemo && (
        <AuthAlert
          type="info"
          title="DEMO DATA (Simulated Discovery)"
          message="Live passive/active discovery (Amass) is disabled on synthetic example domains. Displaying stored demonstration discovery records."
        />
      )}

      {toolsStatus && !toolsStatus.amass && !isDemo && (
        <AuthAlert
          type="info"
          title="OWASP Amass Binary Unavailable"
          message="The backend did not detect the 'amass' executable in PATH. Discovery jobs will fail gracefully until Amass is installed on the server."
        />
      )}

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      {/* Launch Discovery Card */}
      <Card
        title="Start Passive Discovery"
        subtitle="Only domains verified via DNS TXT ownership can be discovered"
      >
        {verifiedDomains.length === 0 ? (
          <EmptyState
            variant="inline"
            icon={ShieldCheck}
            title="No DNS-verified domains available"
            description="Verify at least one domain in Domain Management before starting passive subdomain discovery."
            action={{
              label: 'Verify Domain in Business Profile',
              variant: 'primary',
              onClick: () => navigate('/client/business-profile?tab=domains'),
            }}
          />
        ) : (
          <div className="flex flex-col gap-4 sm:flex-row sm:items-end">
            <div className="flex-1 space-y-1.5">
              <label
                htmlFor="discovery-domain"
                className="block text-xs font-medium text-slate-300"
              >
                Verified Target Domain
              </label>
              <select
                id="discovery-domain"
                value={selectedDomainId}
                onChange={(e) => setSelectedDomainId(e.target.value)}
                className="block w-full rounded-lg border border-slate-700/90 bg-[#111827] px-3.5 py-2.5 text-sm text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              >
                {verifiedDomains.map((dom) => (
                  <option key={dom.id} value={dom.id}>
                    {dom.hostname}
                  </option>
                ))}
              </select>
            </div>

            <Button
              variant="primary"
              size="lg"
              leftIcon={Play}
              isLoading={isLaunching}
              disabled={isDemo}
              onClick={handleStartDiscovery}
            >
              Start Passive Discovery
            </Button>
          </div>
        )}

        {latestScan && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#111827]/70 px-4 py-3 text-xs">
            <div className="space-y-0.5">
              <div className="font-medium text-slate-200">
                Latest Discovery Job: {latestScan.target}
              </div>
              <div className="text-slate-400">
                {latestScan.error_details
                  ? latestScan.error_details
                  : `Discovered: ${
                      latestScan.summary?.total_discovered ?? 0
                    } · New: ${latestScan.summary?.new_discovered ?? 0}`}
              </div>
            </div>
            <StatusBadge
              variant={SCAN_STATUS_BADGE[latestScan.status] || 'neutral'}
              dot
            >
              {latestScan.status} ({latestScan.progress}%)
            </StatusBadge>
          </div>
        )}
      </Card>

      {/* Filters & Discovered Assets Table */}
      <Card>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <div className="relative md:col-span-8">
            <Search
              className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search discovered subdomains…"
              aria-label="Search discovered subdomains"
              className="block w-full rounded-lg border border-slate-700/90 bg-[#111827] py-2.5 pr-3.5 pl-10 text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#3B82F6] focus:outline-none"
            />
          </div>
          <div className="md:col-span-4">
            <select
              value={reviewFilter}
              onChange={(e) => setReviewFilter(e.target.value)}
              aria-label="Filter by review status"
              className="block w-full rounded-lg border border-slate-700/90 bg-[#111827] px-3.5 py-2.5 text-sm text-slate-100 focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">All Review Statuses</option>
              <option value="pending_review">Pending Review</option>
              <option value="approved">Approved</option>
              <option value="rejected">Rejected</option>
            </select>
          </div>
        </div>
      </Card>

      <Table
        columns={columns}
        data={discoveredAssets}
        emptyState={{
          icon: Globe,
          title: 'No discovered subdomains yet',
          description:
            'Run passive discovery on a verified domain to detect external subdomains and review them for authorization.',
        }}
      />
    </div>
  );
}
