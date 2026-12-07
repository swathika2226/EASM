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
  const [search, setSearch] = useState('');
  const [selectedAsset, setSelectedAsset] = useState(null);
  const [notes, setNotes] = useState('');
  const [importance, setImportance] = useState('Medium');
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);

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
        search: search || undefined,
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
  }, [businessId, statusFilter, riskFilter, search]);

  useEffect(() => {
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
    { key: 'discovered_hostname', header: 'Discovered Host' },
    { key: 'parent_domain', header: 'Parent Domain' },
    {
      key: 'risk_indicator',
      header: 'Risk Indicator',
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
      key: 'linked_findings_count',
      header: 'Findings',
      render: (cnt) => <span className="text-xs text-slate-300">{cnt}</span>,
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
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadShadowAssets}
          >
            Refresh
          </Button>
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
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <InputField
            id="shadow-search"
            label="Search Hostname or Reason"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="e.g., staging, vpn, admin..."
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
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-3 text-slate-300">
              <div className="font-semibold text-slate-100">
                Why Flagged ({selectedAsset.risk_indicator} Risk)
              </div>
              <p className="mt-1 text-slate-400">{selectedAsset.risk_reason}</p>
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
