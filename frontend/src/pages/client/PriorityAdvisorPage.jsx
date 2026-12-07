import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, ClipboardList, ListChecks, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  LoadingState,
  StatCard,
  StatusBadge,
  Table,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

const BUCKET_VARIANT = {
  'Immediate Action': 'critical',
  'Short-Term Priority': 'high',
  'Scheduled Maintenance': 'medium',
  'Monitor / Informational': 'low',
};

export default function PriorityAdvisorPage() {
  const navigate = useNavigate();
  const { businessId, businessProfile } = useClientWorkspace();
  const [roadmap, setRoadmap] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [creatingId, setCreatingId] = useState('');

  const loadRoadmap = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const data = await intelligenceService.getPriorityRoadmap(businessId);
      setRoadmap(data);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load remediation priority roadmap.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [businessId]);

  useEffect(() => {
    loadRoadmap();
  }, [loadRoadmap]);

  const handleCreateTask = async (item) => {
    if (!businessId) return;
    setCreatingId(item.finding_id);
    setFeedback(null);
    try {
      await intelligenceService.createRemediationTask({
        business_id: businessId,
        finding_id: item.finding_id,
        notes: item.actionable_steps?.[0] || '',
      });
      setFeedback({
        type: 'success',
        message: `Created remediation task for "${item.finding_title}".`,
      });
      await loadRoadmap();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to create remediation task.',
      });
    } finally {
      setCreatingId('');
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={ListChecks}
        title="Business profile required"
        description="Configure your Business Profile first to view prioritized security fixes."
      />
    );
  }

  if (isLoading) {
    return (
      <LoadingState
        title="Building Security Fix Priority Roadmap…"
        description="Ranking findings by severity, asset criticality, exploitability, and effort."
      />
    );
  }

  const counts = roadmap?.bucket_counts || {};
  const items = roadmap?.items || [];

  const columns = [
    {
      key: 'rank',
      header: '#',
      render: (r) => <span className="font-semibold text-slate-200">#{r}</span>,
    },
    {
      key: 'finding_title',
      header: 'Finding & Why Fix First',
      render: (title, row) => (
        <div className="max-w-md space-y-1">
          <div className="font-medium text-slate-100">{title}</div>
          <div className="text-[11px] text-slate-400">{row.why_fix_first}</div>
        </div>
      ),
    },
    { key: 'asset_name', header: 'Target Asset' },
    {
      key: 'priority_bucket',
      header: 'Priority Tier',
      render: (bucket, row) => (
        <StatusBadge variant={BUCKET_VARIANT[bucket] || 'neutral'} size="sm">
          {bucket} ({row.priority_score})
        </StatusBadge>
      ),
    },
    { key: 'estimated_effort', header: 'Effort' },
    {
      key: 'finding_id',
      header: 'Tracking',
      align: 'right',
      render: (_, row) =>
        row.has_remediation_task ? (
          <Button
            variant="outline"
            size="sm"
            leftIcon={CheckCircle2}
            onClick={() => navigate('/client/remediation-tracking')}
          >
            {row.remediation_task_status?.replace(/_/g, ' ') || 'Tracked'}
          </Button>
        ) : (
          <Button
            variant="primary"
            size="sm"
            leftIcon={ClipboardList}
            isLoading={creatingId === row.finding_id}
            onClick={() => handleCreateTask(row)}
          >
            Track Fix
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
              Security Fix Priority Advisor — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              {roadmap?.data_availability_note}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => navigate('/client/remediation-tracking')}
            >
              Remediation Tracker
            </Button>
            <Button
              variant="outline"
              size="sm"
              leftIcon={RefreshCw}
              onClick={loadRoadmap}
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
          label="Immediate Action"
          value={counts['Immediate Action'] ?? 0}
          helperText="Fix now (Critical / highest exposure)"
          icon={ListChecks}
        />
        <StatCard
          label="Short-Term Priority"
          value={counts['Short-Term Priority'] ?? 0}
          helperText="Address within current sprint"
          icon={ListChecks}
        />
        <StatCard
          label="Scheduled Maintenance"
          value={counts['Scheduled Maintenance'] ?? 0}
          helperText="Plan into routine hardening"
          icon={ListChecks}
        />
        <StatCard
          label="Monitor / Informational"
          value={counts['Monitor / Informational'] ?? 0}
          helperText="Low urgency / observation"
          icon={ListChecks}
        />
      </div>

      <Table
        columns={columns}
        data={items}
        emptyState={{
          icon: ListChecks,
          title: 'No open findings to prioritize',
          description:
            'Run controlled vulnerability assessments on verified targets to generate prioritized remediation steps.',
        }}
      />
    </div>
  );
}
