import { useCallback, useEffect, useState } from 'react';
import { Bell, CheckCheck, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  LoadingState,
  SelectField,
  StatCard,
  StatusBadge,
  Table,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

const SEV_VARIANT = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Informational: 'informational',
};

const STATUS_VARIANT = {
  unread: 'high',
  read: 'neutral',
  acknowledged: 'info',
  resolved: 'low',
};

export default function NotificationsPage() {
  const { businessId, businessProfile } = useClientWorkspace();
  const [items, setItems] = useState([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadAlerts = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const data = await intelligenceService.listNotifications(
        businessId,
        statusFilter || undefined
      );
      setItems(Array.isArray(data) ? data : []);
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to load notifications.' });
    } finally {
      setIsLoading(false);
    }
  }, [businessId, statusFilter]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleStatusChange = async (id, nextStatus) => {
    try {
      await intelligenceService.updateNotificationStatus(id, nextStatus);
      await loadAlerts();
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to update alert.' });
    }
  };

  const handleMarkAllRead = async () => {
    if (!businessId) return;
    try {
      await intelligenceService.markAllNotificationsRead(businessId);
      setFeedback({ type: 'success', message: 'All unread alerts marked as read.' });
      await loadAlerts();
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to update alerts.' });
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={Bell}
        title="Business profile required"
        description="Configure your Business Profile to view security alert notifications."
      />
    );
  }

  if (isLoading && !items.length) {
    return <LoadingState title="Loading Security Alerts…" description="Checking shadow asset, SSL, and vulnerability notifications." />;
  }

  const unreadCount = items.filter((i) => i.status === 'unread').length;
  const criticalCount = items.filter((i) => i.severity === 'Critical').length;

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Security Alert Notifications — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              Alerts for newly discovered shadow assets, critical findings, expiring SSL certificates, exposed services, and posture drops.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <SelectField
              id="notif-status-filter"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              options={[
                { value: 'unread', label: 'Unread' },
                { value: 'read', label: 'Read' },
                { value: 'acknowledged', label: 'Acknowledged' },
                { value: 'resolved', label: 'Resolved' },
              ]}
              placeholder="All Statuses"
            />
            <Button variant="outline" size="sm" leftIcon={CheckCheck} onClick={handleMarkAllRead}>
              Mark All Read
            </Button>
            <Button variant="outline" size="sm" leftIcon={RefreshCw} onClick={loadAlerts}>
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {feedback && <AuthAlert type={feedback.type} message={feedback.message} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard label="Total Alerts" value={items.length} icon={Bell} />
        <StatCard label="Unread Alerts" value={unreadCount} icon={Bell} />
        <StatCard label="Critical Alerts" value={criticalCount} icon={Bell} />
      </div>

      <Table
        columns={[
          {
            key: 'title',
            header: 'Alert',
            render: (title, row) => (
              <div>
                <div className="font-medium text-slate-100">{title}</div>
                <div className="text-xs text-slate-400">{row.message}</div>
              </div>
            ),
          },
          {
            key: 'severity',
            header: 'Severity',
            render: (sev) => (
              <StatusBadge variant={SEV_VARIANT[sev] || 'medium'} size="sm" dot>
                {sev}
              </StatusBadge>
            ),
          },
          {
            key: 'status',
            header: 'Status',
            render: (st) => (
              <StatusBadge variant={STATUS_VARIANT[st] || 'neutral'} size="sm">
                {st}
              </StatusBadge>
            ),
          },
          {
            key: 'id',
            header: 'Actions',
            align: 'right',
            render: (_, row) => (
              <div className="inline-flex gap-1.5">
                {row.status === 'unread' && (
                  <Button variant="outline" size="sm" onClick={() => handleStatusChange(row.id, 'acknowledged')}>
                    Acknowledge
                  </Button>
                )}
                {row.status !== 'resolved' && (
                  <Button variant="secondary" size="sm" onClick={() => handleStatusChange(row.id, 'resolved')}>
                    Resolve
                  </Button>
                )}
              </div>
            ),
          },
        ]}
        data={items}
        emptyState={{
          icon: Bell,
          title: 'No security alerts yet',
          description: 'Alerts are generated automatically as scans and shadow checks detect new exposures.',
        }}
      />
    </div>
  );
}
