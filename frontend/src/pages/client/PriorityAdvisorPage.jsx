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
  const [activeTab, setActiveTab] = useState('all');
  const [selectedItem, setSelectedItem] = useState(null);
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
  const quickWins = roadmap?.quick_wins || [];
  const criticalIssues = roadmap?.critical_issues || [];
  const overdueFixes = roadmap?.overdue_fixes || [];
  const roadmapBuckets = roadmap?.roadmap_7_30_90 || {};
  const beforeAfter = roadmap?.before_after_comparison || {};

  const visibleItems =
    activeTab === 'quick_wins'
      ? quickWins
      : activeTab === 'critical'
        ? criticalIssues
        : activeTab === '7_day'
          ? roadmapBuckets['7_day'] || []
          : activeTab === '30_day'
            ? roadmapBuckets['30_day'] || []
            : activeTab === '90_day'
              ? roadmapBuckets['90_day'] || []
              : items;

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
          <div className="text-[11px] text-slate-400">{row.what_to_fix_first || row.why_fix_first}</div>
        </div>
      ),
    },
    { key: 'asset_name', header: 'Target Asset' },
    {
      key: 'priority_bucket',
      header: 'Priority Tier',
      render: (bucket, row) => (
        <div className="space-y-1">
          <StatusBadge variant={BUCKET_VARIANT[bucket] || 'neutral'} size="sm">
            {row.priority_classification || bucket} ({row.priority_score})
          </StatusBadge>
          <div className="text-[11px] text-slate-500">
            {row.timeline_bucket?.replace('_', '-')} window · {row.estimated_effort}
          </div>
        </div>
      ),
    },
    {
      key: 'finding_id',
      header: 'Guide & Tracking',
      align: 'right',
      render: (_, row) => (
        <div className="inline-flex items-center gap-1.5">
          <Button variant="outline" size="sm" onClick={() => setSelectedItem(row)}>
            7-Step Guide
          </Button>
          {row.has_remediation_task ? (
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
          )}
        </div>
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
          helperText={`${criticalIssues.length} critical/urgent issue(s)`}
          icon={ListChecks}
        />
        <StatCard
          label="Quick Wins"
          value={quickWins.length}
          helperText="Fast configuration fixes"
          icon={ListChecks}
        />
        <StatCard
          label="Overdue Fixes"
          value={overdueFixes.length}
          helperText="Tasks past due date"
          icon={ListChecks}
        />
        <StatCard
          label="Before → Projected Posture"
          value={`${beforeAfter.current_posture_score ?? 0} → ${beforeAfter.projected_posture_after_top_fixes ?? 0}`}
          helperText={`${beforeAfter.verified_resolved_tasks ?? 0} verified resolved`}
          icon={CheckCircle2}
        />
      </div>

      <Card title="7-Day, 30-Day & 90-Day Improvement Roadmap">
        <div className="flex flex-wrap gap-2">
          {[
            { id: 'all', label: `All (${items.length})` },
            { id: 'critical', label: `Critical Issues (${criticalIssues.length})` },
            { id: 'quick_wins', label: `Quick Wins (${quickWins.length})` },
            { id: '7_day', label: `7-Day Plan (${(roadmapBuckets['7_day'] || []).length})` },
            { id: '30_day', label: `30-Day Plan (${(roadmapBuckets['30_day'] || []).length})` },
            { id: '90_day', label: `90-Day Plan (${(roadmapBuckets['90_day'] || []).length})` },
          ].map((tab) => (
            <Button
              key={tab.id}
              variant={activeTab === tab.id ? 'primary' : 'outline'}
              size="sm"
              onClick={() => setActiveTab(tab.id)}
            >
              {tab.label}
            </Button>
          ))}
        </div>
      </Card>

      <Table
        columns={columns}
        data={visibleItems}
        emptyState={{
          icon: ListChecks,
          title: 'No open findings in this priority view',
          description:
            'Run controlled vulnerability assessments on verified targets to generate prioritized remediation steps.',
        }}
      />

      {selectedItem && (
        <Card title={`7-Part Fix Guidance: ${selectedItem.finding_title}`} action={<Button variant="outline" size="sm" onClick={() => setSelectedItem(null)}>Close</Button>}>
          <div className="grid grid-cols-1 gap-3 text-xs text-slate-300 md:grid-cols-2">
            <div><strong className="text-slate-100">1. What is wrong?</strong><p className="mt-0.5 text-slate-400">{selectedItem.what_is_wrong}</p></div>
            <div><strong className="text-slate-100">2. Why does it matter?</strong><p className="mt-0.5 text-slate-400">{selectedItem.why_it_matters}</p></div>
            <div><strong className="text-slate-100">3. Which asset is affected?</strong><p className="mt-0.5 text-slate-400">{selectedItem.affected_asset}</p></div>
            <div><strong className="text-slate-100">4. What should be fixed first?</strong><p className="mt-0.5 text-slate-400">{selectedItem.what_to_fix_first}</p></div>
            <div><strong className="text-slate-100">5. How can it be fixed?</strong><p className="mt-0.5 text-slate-400">{selectedItem.how_to_fix}</p></div>
            <div><strong className="text-slate-100">6. How can the fix be verified?</strong><p className="mt-0.5 text-slate-400">{selectedItem.how_to_verify}</p></div>
            <div className="md:col-span-2"><strong className="text-slate-100">7. Expected improvement:</strong> <span className="text-emerald-300">{selectedItem.expected_improvement}</span></div>
          </div>
        </Card>
      )}
    </div>
  );
}
