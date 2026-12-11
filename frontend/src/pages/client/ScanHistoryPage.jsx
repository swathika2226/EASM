import { useCallback, useEffect, useState } from 'react';
import { History, RefreshCw, XCircle } from 'lucide-react';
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
import { assessmentService } from '../../services/assessmentService';

const SCAN_BADGE = {
  queued: 'neutral',
  running: 'info',
  completed: 'low',
  failed: 'critical',
  cancelled: 'medium',
};

export default function ScanHistoryPage() {
  const { businessId, businessProfile } = useClientWorkspace();
  const [scans, setScans] = useState([]);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadScans = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const data = await assessmentService.listBusinessScans(businessId);
      setScans(Array.isArray(data) ? data : []);
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to load scan history.' });
    } finally {
      setIsLoading(false);
    }
  }, [businessId]);

  useEffect(() => {
    loadScans();
  }, [loadScans]);

  const handleCancel = async (scanId) => {
    try {
      await assessmentService.cancelScan(scanId);
      setFeedback({ type: 'info', message: 'Scan cancellation requested.' });
      await loadScans();
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to cancel scan.' });
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={History}
        title="Business profile required"
        description="Configure your Business Profile first to view discovery and assessment scan history."
      />
    );
  }

  if (isLoading) {
    return <LoadingState title="Loading Scan History…" description="Retrieving executed discovery, Nmap, and Nuclei jobs." />;
  }

  const completed = scans.filter((s) => s.status === 'completed').length;
  const failed = scans.filter((s) => s.status === 'failed').length;

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Scan History — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              Audit trail of passive discovery, Nmap service scans, and Nuclei vulnerability assessments.
            </p>
          </div>
          <Button variant="outline" size="sm" leftIcon={RefreshCw} onClick={loadScans}>
            Refresh
          </Button>
        </div>
      </Card>

      {feedback && <AuthAlert type={feedback.type} message={feedback.message} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard label="Total Scans" value={scans.length} icon={History} />
        <StatCard label="Completed" value={completed} icon={History} />
        <StatCard label="Failed" value={failed} icon={History} />
      </div>

      <Table
        columns={[
          { key: 'scan_type', header: 'Scan Type' },
          { key: 'target', header: 'Target' },
          {
            key: 'status',
            header: 'Status',
            render: (st, row) => (
              <StatusBadge variant={SCAN_BADGE[st] || 'neutral'} size="sm" dot>
                {st} ({row.progress}%)
              </StatusBadge>
            ),
          },
          {
            key: 'error_details',
            header: 'Summary / Error',
            render: (err, row) => (
              <span className="text-xs text-slate-300">
                {err || JSON.stringify(row.summary || {})}
              </span>
            ),
          },
          {
            key: 'start_time',
            header: 'Started',
            render: (ts) => (
              <span className="text-xs text-slate-400">
                {ts ? new Date(ts).toLocaleString() : '—'}
              </span>
            ),
          },
          {
            key: 'id',
            header: 'Action',
            align: 'right',
            render: (id, row) =>
              ['queued', 'running'].includes(row.status) ? (
                <Button variant="ghost" size="sm" leftIcon={XCircle} onClick={() => handleCancel(id)}>
                  Cancel
                </Button>
              ) : (
                <span className="text-xs text-slate-500">—</span>
              ),
          },
        ]}
        data={scans}
        emptyState={{
          icon: History,
          title: 'No scan jobs recorded',
          description: 'Launch passive discovery or security assessments on verified targets to see history here.',
        }}
      />
    </div>
  );
}
