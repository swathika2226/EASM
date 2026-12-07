import { useCallback, useEffect, useState } from 'react';
import { Activity, RefreshCw, XCircle } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  LoadingState,
  StatusBadge,
  Table,
} from '../../components/ui';
import { assessmentService } from '../../services/assessmentService';

const SCAN_STATUS_BADGE = {
  queued: 'neutral',
  running: 'info',
  completed: 'low',
  failed: 'critical',
  cancelled: 'medium',
};

/**
 * Admin Scan Monitoring page (/admin/scans).
 */
export default function AdminScansPage() {
  const [scans, setScans] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [feedback, setFeedback] = useState(null);

  const loadScans = useCallback(async () => {
    setIsLoading(true);
    try {
      const data = await assessmentService.listScans();
      setScans(Array.isArray(data) ? data : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load scan jobs.',
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadScans();
  }, [loadScans]);

  const handleCancel = async (scanId) => {
    setFeedback(null);
    try {
      await assessmentService.cancelScan(scanId);
      setFeedback({ type: 'info', message: 'Scan cancelled.' });
      await loadScans();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to cancel scan.',
      });
    }
  };

  const columns = [
    { key: 'scan_type', header: 'Scan Type' },
    { key: 'target', header: 'Target' },
    { key: 'business_id', header: 'Business ID' },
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
      key: 'error_details',
      header: 'Details',
      render: (err) => (
        <span className="text-xs text-slate-400">{err || '—'}</span>
      ),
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
            onClick={() => handleCancel(row.id)}
            className="text-red-400 hover:bg-red-500/10"
          >
            Cancel
          </Button>
        ) : (
          <span className="text-xs text-slate-500">—</span>
        ),
    },
  ];

  if (isLoading) {
    return <LoadingState title="Loading Scan Monitoring…" />;
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Platform Scan Monitoring
            </h2>
            <p className="text-sm text-slate-400">
              Monitor passive discovery, Nmap service scans, and Nuclei checks
              across client businesses.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadScans}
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
        data={scans}
        emptyState={{
          icon: Activity,
          title: 'No scan jobs recorded yet',
          description:
            'Discovery and security assessment jobs will appear here once initiated.',
        }}
      />
    </div>
  );
}
