import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, UserCheck } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  LoadingState,
  StatusBadge,
  Table,
} from '../../components/ui';
import { intelligenceService } from '../../services/intelligenceService';

export default function AdminAnalystsPage() {
  const [analysts, setAnalysts] = useState([]);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadAnalysts = useCallback(async () => {
    setIsLoading(true);
    try {
      const list = await intelligenceService.listAdminAnalysts();
      setAnalysts(Array.isArray(list) ? list : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load analyst workload metrics.',
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAnalysts();
  }, [loadAnalysts]);

  if (isLoading && analysts.length === 0) {
    return (
      <LoadingState
        title="Loading Analyst Workload…"
        description="Calculating assigned organizations and review queues."
      />
    );
  }

  const columns = [
    { key: 'name', header: 'Analyst Name' },
    { key: 'email', header: 'Email' },
    {
      key: 'is_active',
      header: 'Status',
      render: (active) => (
        <StatusBadge variant={active ? 'low' : 'neutral'} size="sm" dot>
          {active ? 'Active' : 'Inactive'}
        </StatusBadge>
      ),
    },
    {
      key: 'assigned_business_count',
      header: 'Assigned Businesses',
      render: (cnt, row) => (
        <span className="text-xs text-slate-300">
          {cnt}{' '}
          {row.assigned_businesses?.length
            ? `(${row.assigned_businesses.map((b) => b.business_name).join(', ')})`
            : ''}
        </span>
      ),
    },
    {
      key: 'pending_validation_findings',
      header: 'Findings Queue',
    },
    {
      key: 'open_remediation_tasks',
      header: 'Open Remediations',
    },
  ];

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Security Analyst Capacity & Assignments
            </h2>
            <p className="text-sm text-slate-400">
              Live workload across assigned client businesses, pending finding
              validations, and remediation verification items.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadAnalysts}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      <Table
        columns={columns}
        data={analysts}
        emptyState={{
          icon: UserCheck,
          title: 'No Security Analysts registered',
          description:
            'Provision an analyst account in User Management to assign client businesses.',
        }}
      />
    </div>
  );
}
