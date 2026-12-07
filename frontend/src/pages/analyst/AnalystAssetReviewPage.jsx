import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Eye, FileSearch, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  LoadingState,
  Modal,
  SelectField,
  StatusBadge,
  Table,
  TextareaField,
} from '../../components/ui';
import { intelligenceService } from '../../services/intelligenceService';

const RISK_VARIANT = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Informational: 'informational',
};

export default function AnalystAssetReviewPage() {
  const [items, setItems] = useState([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [selected, setSelected] = useState(null);
  const [notes, setNotes] = useState('');
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);

  const loadQueue = useCallback(async () => {
    setIsLoading(true);
    try {
      const res = await intelligenceService.listShadowAssets({
        status: statusFilter || undefined,
        includeInventory: true,
      });
      setItems(Array.isArray(res?.items) ? res.items : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load asset review queue.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    loadQueue();
  }, [loadQueue]);

  const handleReviewAction = async (status) => {
    if (!selected) return;
    setIsSaving(true);
    setFeedback(null);
    try {
      await intelligenceService.reviewShadowAsset(selected.id, {
        status,
        notes,
      });
      setFeedback({
        type: 'success',
        message: `Updated "${selected.discovered_hostname}" to ${status.replace(/_/g, ' ')}.`,
      });
      setSelected(null);
      setNotes('');
      await loadQueue();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to update asset review.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  if (isLoading && items.length === 0) {
    return (
      <LoadingState
        title="Loading Analyst Asset Review Queue…"
        description="Fetching discovered subdomains and shadow assets across assigned businesses."
      />
    );
  }

  const columns = [
    { key: 'business_name', header: 'Business' },
    { key: 'discovered_hostname', header: 'Discovered Host' },
    {
      key: 'risk_indicator',
      header: 'Risk',
      render: (r) => (
        <StatusBadge variant={RISK_VARIANT[r] || 'low'} size="sm" dot>
          {r}
        </StatusBadge>
      ),
    },
    {
      key: 'in_asset_inventory',
      header: 'Inventory Match',
      render: (inInv) => (
        <StatusBadge variant={inInv ? 'low' : 'high'} size="sm">
          {inInv ? 'Managed' : 'Shadow Asset'}
        </StatusBadge>
      ),
    },
    { key: 'review_status', header: 'Review Status' },
    {
      key: 'id',
      header: 'Action',
      align: 'right',
      render: (_, row) => (
        <Button
          variant="outline"
          size="sm"
          leftIcon={Eye}
          onClick={() => {
            setSelected(row);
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
              Analyst Discovered & Shadow Asset Review
            </h2>
            <p className="text-sm text-slate-400">
              Verify shadow infrastructure, confirm exposures, mark false
              positives/decommissioned hosts, or approve assets into scope.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <SelectField
              id="analyst-asset-status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              options={[
                { value: 'pending_review', label: 'Pending Review' },
                { value: 'under_review', label: 'Under Review' },
                { value: 'confirmed_shadow', label: 'Confirmed Shadow' },
                { value: 'approved', label: 'Approved' },
                { value: 'decommissioned', label: 'Decommissioned' },
              ]}
              placeholder="All Statuses"
            />
            <Button
              variant="outline"
              size="sm"
              leftIcon={RefreshCw}
              onClick={loadQueue}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      <Table
        columns={columns}
        data={items}
        emptyState={{
          icon: FileSearch,
          title: 'No discovered assets awaiting review',
          description:
            'Discovered subdomains from assigned businesses will populate this queue automatically.',
        }}
      />

      <Modal
        isOpen={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected?.discovered_hostname || 'Asset Review'}
        subtitle={`${selected?.business_name || ''} | ${selected?.parent_domain || ''}`}
        size="lg"
        footer={
          selected && (
            <>
              <Button
                variant="outline"
                onClick={() => setSelected(null)}
                disabled={isSaving}
              >
                Close
              </Button>
              <Button
                variant="outline"
                isLoading={isSaving}
                onClick={() => handleReviewAction('false_positive')}
              >
                False Positive
              </Button>
              <Button
                variant="outline"
                isLoading={isSaving}
                onClick={() => handleReviewAction('confirmed_shadow')}
              >
                Confirm Shadow
              </Button>
              <Button
                variant="primary"
                leftIcon={CheckCircle2}
                isLoading={isSaving}
                onClick={() => handleReviewAction('approved')}
              >
                Approve
              </Button>
            </>
          )
        }
      >
        {selected && (
          <div className="space-y-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-3 text-slate-300">
              {selected.risk_reason}
            </div>
            <TextareaField
              id="analyst-shadow-notes"
              label="Analyst Review Notes"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              rows={3}
            />
          </div>
        )}
      </Modal>
    </div>
  );
}
