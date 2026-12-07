import { useCallback, useEffect, useState } from 'react';
import { Activity, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  InputField,
  LoadingState,
  SelectField,
  StatusBadge,
  Table,
} from '../../components/ui';
import { intelligenceService } from '../../services/intelligenceService';

export default function AdminAuditLogsPage() {
  const [logs, setLogs] = useState([]);
  const [actionFilter, setActionFilter] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadLogs = useCallback(async () => {
    setIsLoading(true);
    try {
      const res = await intelligenceService.listAuditLogs({
        action: actionFilter || undefined,
        actorRole: roleFilter || undefined,
        page,
        pageSize: 25,
      });
      setLogs(Array.isArray(res?.items) ? res.items : []);
      setTotalPages(res?.total_pages || 1);
      setTotal(res?.total || 0);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load audit logs.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [actionFilter, roleFilter, page]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  if (isLoading && logs.length === 0) {
    return (
      <LoadingState
        title="Loading System Audit Logs…"
        description="Fetching non-sensitive platform governance records."
      />
    );
  }

  const columns = [
    { key: 'action', header: 'Action' },
    {
      key: 'resource_type',
      header: 'Resource',
      render: (rt, row) => (
        <span className="text-xs text-slate-300">
          {rt}
          {row.resource_id ? ` (${row.resource_id})` : ''}
        </span>
      ),
    },
    {
      key: 'actor_email',
      header: 'Actor',
      render: (em, row) => (
        <span className="text-xs text-slate-300">
          {em || row.user_id || 'System'}
        </span>
      ),
    },
    {
      key: 'actor_role',
      header: 'Role',
      render: (r) => (
        <StatusBadge variant="info" size="sm">
          {r || 'system'}
        </StatusBadge>
      ),
    },
    {
      key: 'timestamp',
      header: 'Timestamp',
      align: 'right',
      render: (ts) => (
        <span className="text-xs text-slate-400">
          {ts ? new Date(ts).toLocaleString() : '—'}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              System Activity & Audit Logs ({total})
            </h2>
            <p className="text-sm text-slate-400">
              Non-sensitive trace of authentication events, domain
              verifications, scans, shadow asset reviews, and report exports.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadLogs}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      <Card>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <InputField
            id="audit-action-filter"
            label="Filter by Exact Action"
            value={actionFilter}
            onChange={(e) => {
              setPage(1);
              setActionFilter(e.target.value);
            }}
            placeholder="e.g., report_generated, shadow_asset_approved..."
          />
          <SelectField
            id="audit-role-filter"
            label="Actor Role"
            value={roleFilter}
            onChange={(e) => {
              setPage(1);
              setRoleFilter(e.target.value);
            }}
            options={['admin', 'client', 'analyst']}
            placeholder="All Roles"
          />
        </div>
      </Card>

      <Table
        columns={columns}
        data={logs}
        emptyState={{
          icon: Activity,
          title: 'No audit log entries match filters',
          description: 'Platform activity is recorded automatically.',
        }}
      />

      {totalPages > 1 && (
        <div className="flex items-center justify-end gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
          >
            Previous
          </Button>
          <span className="text-xs text-slate-400">
            Page {page} of {totalPages}
          </span>
          <Button
            variant="outline"
            size="sm"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
          >
            Next
          </Button>
        </div>
      )}
    </div>
  );
}
