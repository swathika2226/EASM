import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Eye,
  Layers,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  InputField,
  LoadingState,
  Modal,
  SelectField,
  StatCard,
  StatusBadge,
  Table,
  TextareaField,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

const RISK_VARIANT = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Informational: 'informational',
};

const REVIEW_BADGE = {
  pending_review: { label: 'Pending Review', variant: 'medium' },
  under_review: { label: 'Under Review', variant: 'info' },
  confirmed_shadow: { label: 'Confirmed Shadow', variant: 'high' },
  approved: { label: 'Approved', variant: 'low' },
  rejected: { label: 'Rejected', variant: 'neutral' },
  false_positive: { label: 'False Positive', variant: 'neutral' },
  decommissioned: { label: 'Decommissioned', variant: 'neutral' },
};

export default function ShadowAssetsPage() {
  const { businessId, businessProfile, refreshWorkspace } = useClientWorkspace();
  const [items, setItems] = useState([]);
  const [summary, setSummary] = useState(null);
  const [statusFilter, setStatusFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [classFilter, setClassFilter] = useState('');
  const [includeInventory, setIncludeInventory] = useState(false);
  const [search, setSearch] = useState('');
  const [selectedAsset, setSelectedAsset] = useState(null);
  const [notes, setNotes] = useState('');
  const [importance, setImportance] = useState('Medium');
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);

  const loadShadowAssets = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const res = await intelligenceService.listShadowAssets({
        businessId,
        status: statusFilter || undefined,
        riskLevel: riskFilter || undefined,
        classification: classFilter || undefined,
        search: search || undefined,
        includeInventory,
      });
      setItems(Array.isArray(res?.items) ? res.items : []);
      setSummary(res?.summary || null);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load shadow asset records.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [businessId, statusFilter, riskFilter, classFilter, search, includeInventory]);

  const handleDeepAnalysis = async () => {
    if (!businessId) return;
    setIsAnalyzing(true);
    setFeedback(null);
    try {
      const res = await intelligenceService.analyzeShadowAssets(businessId);
      setItems(Array.isArray(res?.items) ? res.items : []);
      setSummary(res?.summary || null);
      setFeedback({
        type: res?.mode === 'demo_simulated' ? 'info' : 'success',
        message:
          res?.notice ||
          'Completed passive CT, DNS, SSL/TLS, and HTTP header shadow analysis.',
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to run deep shadow analysis.',
      });
    } finally {
      setIsAnalyzing(false);
    }
  };

  useEffect(() => {
    setSelectedAsset(null);
    setFeedback(null);
    loadShadowAssets();
  }, [loadShadowAssets]);

  const handleApprove = async () => {
    if (!selectedAsset) return;
    setIsSaving(true);
    try {
      await intelligenceService.approveShadowAsset(selectedAsset.id, {
        add_to_inventory: true,
        importance,
        notes,
      });
      setFeedback({
        type: 'success',
        message: `Approved "${selectedAsset.discovered_hostname}" and added it to authorized asset inventory.`,
      });
      setSelectedAsset(null);
      setNotes('');
      await Promise.all([loadShadowAssets(), refreshWorkspace()]);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to approve shadow asset.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  const handleReject = async (classification = 'rejected') => {
    if (!selectedAsset) return;
    setIsSaving(true);
    try {
      await intelligenceService.rejectShadowAsset(selectedAsset.id, {
        classification,
        notes,
      });
      setFeedback({
        type: 'info',
        message: `Marked "${selectedAsset.discovered_hostname}" as ${classification.replace('_', ' ')}.`,
      });
      setSelectedAsset(null);
      setNotes('');
      await loadShadowAssets();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to update shadow asset.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={Layers}
        title="Business profile required"
        description="Configure your Business Profile and verify a domain before reviewing shadow assets."
      />
    );
  }

  if (isLoading && !summary) {
    return (
      <LoadingState
        title="Loading Shadow Asset Intelligence…"
        description="Comparing passive discoveries against your approved asset inventory."
      />
    );
  }

  const columns = [
    {
      key: 'discovered_hostname',
      header: 'Asset & Classification',
      render: (host, row) => (
        <div className="space-y-1">
          <div className="font-medium text-slate-100">{host}</div>
          <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
            <StatusBadge variant="accent" size="sm">
              {row.asset_classification || 'Potential Shadow Asset'}
            </StatusBadge>
            {row.uncertain && (
              <StatusBadge variant="neutral" size="sm">Uncertain</StatusBadge>
            )}
            <span>IPs: {row.ip_addresses?.length ? row.ip_addresses.join(', ') : 'Pending DNS'}</span>
          </div>
        </div>
      ),
    },
    {
      key: 'confidence_score',
      header: 'Confidence',
      render: (score, row) => (
        <div className="text-xs">
          <span className="font-semibold text-cyan-300">{score ?? 50}/100</span>
          <div className="text-[11px] text-slate-500">{row.discovery_source}</div>
        </div>
      ),
    },
    {
      key: 'risk_indicator',
      header: 'Risk Level',
      render: (risk) => (
        <StatusBadge variant={RISK_VARIANT[risk] || 'low'} size="sm" dot>
          {risk}
        </StatusBadge>
      ),
    },
    {
      key: 'review_status',
      header: 'Review Status',
      render: (st) => {
        const meta = REVIEW_BADGE[st] || { label: st, variant: 'neutral' };
        return (
          <StatusBadge variant={meta.variant} size="sm">
            {meta.label}
          </StatusBadge>
        );
      },
    },
    {
      key: 'recommended_action',
      header: 'Recommended Action',
      render: (action, row) => (
        <div className="max-w-xs text-xs text-slate-300">
          {action || row.risk_reason}
        </div>
      ),
    },
    {
      key: 'id',
      header: 'Actions',
      align: 'right',
      render: (_, row) => (
        <Button
          variant="outline"
          size="sm"
          leftIcon={Eye}
          onClick={() => {
            setSelectedAsset(row);
            setNotes(row.review_notes || '');
          }}
        >
          Review
        </Button>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Shadow Asset Detection — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              Externally discovered hostnames missing from your approved asset
              inventory. Approve legitimate assets to bring them under managed
              assessment or reject unknown/decommissioned hosts.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="primary"
              size="sm"
              leftIcon={ShieldAlert}
              isLoading={isAnalyzing}
              onClick={handleDeepAnalysis}
            >
              Run Deep CT/DNS/SSL Check
            </Button>
            <Button
              variant="outline"
              size="sm"
              leftIcon={RefreshCw}
              onClick={loadShadowAssets}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Unmanaged Shadow Assets"
          value={summary?.total_shadow_assets ?? 0}
          helperText={`${summary?.total_discovered ?? 0} total discovered`}
          icon={Layers}
        />
        <StatCard
          label="Pending Client Review"
          value={summary?.pending_review_count ?? 0}
          helperText="Awaiting authorization or rejection"
          icon={ShieldAlert}
        />
        <StatCard
          label="High / Critical Risk"
          value={summary?.high_risk_shadow_count ?? 0}
          helperText="Sensitive naming, ports, or linked findings"
          icon={ShieldAlert}
        />
        <StatCard
          label="In Approved Inventory"
          value={summary?.in_inventory_count ?? 0}
          helperText="Registered & managed hosts"
          icon={CheckCircle2}
        />
      </div>

      <Card title="Filter Shadow Assets">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <InputField
            id="shadow-search"
            label="Search Hostname, IP, or Reason"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="e.g., staging, vpn, admin..."
          />
          <SelectField
            id="shadow-class-filter"
            label="Asset Classification"
            value={classFilter}
            onChange={(e) => setClassFilter(e.target.value)}
            options={[
              'Verified Asset',
              'Potential Shadow Asset',
              'Unverified Asset',
              'Potentially Abandoned Asset',
              'Newly Discovered Asset',
            ]}
            placeholder="All Classifications"
          />
          <SelectField
            id="shadow-status-filter"
            label="Review Status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            options={[
              { value: 'pending_review', label: 'Pending Review' },
              { value: 'under_review', label: 'Under Review' },
              { value: 'confirmed_shadow', label: 'Confirmed Shadow' },
              { value: 'rejected', label: 'Rejected' },
              { value: 'decommissioned', label: 'Decommissioned' },
            ]}
            placeholder="All Statuses"
          />
          <SelectField
            id="shadow-risk-filter"
            label="Risk Indicator"
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            options={['Critical', 'High', 'Medium', 'Low', 'Informational']}
            placeholder="All Risk Levels"
          />
        </div>
        <label className="mt-3 inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={includeInventory}
            onChange={(e) => setIncludeInventory(e.target.checked)}
          />
          Include verified assets already registered in inventory
        </label>
      </Card>

      <Table
        columns={columns}
        data={items}
        emptyState={{
          icon: Layers,
          title: 'No shadow assets detected',
          description:
            'Run passive discovery on a verified domain to compare discovered subdomains against your approved inventory.',
        }}
      />

      <Modal
        isOpen={Boolean(selectedAsset)}
        onClose={() => setSelectedAsset(null)}
        title={selectedAsset?.discovered_hostname || 'Shadow Asset Review'}
        subtitle={`Parent domain: ${selectedAsset?.parent_domain || ''}`}
        size="lg"
        footer={
          selectedAsset && (
            <>
              <Button
                variant="outline"
                onClick={() => setSelectedAsset(null)}
                disabled={isSaving}
              >
                Close
              </Button>
              <Button
                variant="danger"
                leftIcon={XCircle}
                isLoading={isSaving}
                onClick={() => handleReject('decommissioned')}
              >
                Mark Decommissioned
              </Button>
              <Button
                variant="outline"
                isLoading={isSaving}
                onClick={() => handleReject('rejected')}
              >
                Reject
              </Button>
              <Button
                variant="primary"
                leftIcon={CheckCircle2}
                isLoading={isSaving}
                onClick={handleApprove}
              >
                Approve to Inventory
              </Button>
            </>
          )
        }
      >
        {selectedAsset && (
          <div className="space-y-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-3 text-slate-300 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-100">
                  {selectedAsset.asset_classification} · Confidence {selectedAsset.confidence_score}/100 ({selectedAsset.risk_indicator} Risk)
                </span>
                {selectedAsset.duplicate_of && (
                  <StatusBadge variant="medium" size="sm">
                    Overlaps with {selectedAsset.duplicate_of}
                  </StatusBadge>
                )}
              </div>
              <p className="text-slate-400">{selectedAsset.risk_reason}</p>
              <div className="grid grid-cols-1 gap-1 pt-1 text-[11px] text-slate-400 sm:grid-cols-2">
                <div>First Seen: {selectedAsset.first_discovered_at ? new Date(selectedAsset.first_discovered_at).toLocaleString() : '—'}</div>
                <div>Last Seen: {selectedAsset.last_seen_at ? new Date(selectedAsset.last_seen_at).toLocaleString() : '—'}</div>
                <div>IPs: {selectedAsset.ip_addresses?.join(', ') || 'None resolved'}</div>
                <div>SSL: {selectedAsset.ssl_info?.status || 'Not checked'}</div>
              </div>
              {selectedAsset.evidence_items?.length > 0 && (
                <ul className="list-disc space-y-0.5 pl-4 pt-1 text-[11px] text-slate-300">
                  {selectedAsset.evidence_items.map((ev) => (
                    <li key={ev}>{ev}</li>
                  ))}
                </ul>
              )}
              {selectedAsset.recommended_action && (
                <div className="pt-1 text-[11px] text-cyan-300">
                  Recommended Action: {selectedAsset.recommended_action}
                </div>
              )}
            </div>
            <SelectField
              id="approve-importance"
              label="Importance if Approved into Asset Inventory"
              value={importance}
              onChange={(e) => setImportance(e.target.value)}
              options={['Critical', 'High', 'Medium', 'Low']}
            />
            <TextareaField
              id="shadow-notes"
              label="Review Notes"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Document ownership context or why this host should be ignored/decommissioned..."
              rows={3}
            />
          </div>
        )}
      </Modal>
    </div>
  );
}
