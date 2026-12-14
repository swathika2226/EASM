import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CalendarClock,
  PauseCircle,
  PlayCircle,
  Plus,
  RefreshCw,
} from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  InputField,
  LoadingState,
  SelectField,
  StatCard,
  StatusBadge,
  Table,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

export default function ExposureMonitoringPage() {
  const { businessId, businessProfile, domains } = useClientWorkspace();
  const [overview, setOverview] = useState(null);
  const [schedules, setSchedules] = useState([]);
  const [domainId, setDomainId] = useState('');
  const [frequency, setFrequency] = useState('weekly');
  const [notes, setNotes] = useState('');
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);

  const verifiedDomains = (domains || []).filter(
    (d) => d.verificationStatus === 'verified'
  );

  const loadMonitoring = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const [ov, schedList] = await Promise.all([
        intelligenceService.getExposureOverview(businessId),
        intelligenceService.listMonitoringSchedules(businessId),
      ]);
      setOverview(ov);
      setSchedules(Array.isArray(schedList) ? schedList : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load exposure monitoring data.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [businessId]);

  useEffect(() => {
    loadMonitoring();
  }, [loadMonitoring]);

  useEffect(() => {
    if (!domainId && verifiedDomains.length > 0) {
      setDomainId(verifiedDomains[0].id);
    }
  }, [domainId, verifiedDomains]);

  const handleCreateSchedule = async (e) => {
    e.preventDefault();
    if (!businessId || !domainId) return;
    setIsSaving(true);
    setFeedback(null);
    try {
      await intelligenceService.createMonitoringSchedule({
        business_id: businessId,
        scan_type: 'discovery',
        domain_id: domainId,
        frequency,
        notes,
      });
      setFeedback({
        type: 'success',
        message: 'Recurring passive discovery schedule created.',
      });
      setNotes('');
      await loadMonitoring();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to create monitoring schedule.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  const togglePause = async (schedule) => {
    try {
      await intelligenceService.updateMonitoringSchedule(schedule.id, {
        is_paused: !schedule.is_paused,
      });
      await loadMonitoring();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to update schedule state.',
      });
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={Activity}
        title="Business profile required"
        description="Configure your Business Profile and verify a domain before setting up exposure monitoring."
      />
    );
  }

  if (isLoading && !overview) {
    return (
      <LoadingState
        title="Loading Exposure Monitoring…"
        description="Inspecting historical surface changes and monitoring schedules."
      />
    );
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Exposure Monitoring & Change Detection — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              {overview?.data_availability_note}
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadMonitoring}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {businessProfile?.isDemo && (
        <AuthAlert
          type="info"
          title="DEMO DATA (Simulated Monitoring)"
          message="Recurring monitoring schedules are paused/simulated in Demo Mode because external scanning is disabled on example domains and no background worker runs for demo data."
        />
      )}

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="New Subdomains (7d)"
          value={overview?.new_subdomains_last_7_days ?? 0}
          helperText={`${overview?.total_discovered_subdomains ?? 0} total discovered`}
          icon={Activity}
        />
        <StatCard
          label="New Findings (7d)"
          value={overview?.new_findings_last_7_days ?? 0}
          helperText={`${overview?.open_findings_count ?? 0} open, ${overview?.remediated_findings_count ?? 0} closed`}
          icon={Activity}
        />
        <StatCard
          label="Completed Scans"
          value={overview?.total_scans_completed ?? 0}
          helperText={`${overview?.verified_domains_count ?? 0} verified domain(s)`}
          icon={CalendarClock}
        />
        <StatCard
          label="Active Schedules"
          value={overview?.active_schedules_count ?? 0}
          helperText="Authorized recurring monitors"
          icon={CalendarClock}
        />
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card
          title="Schedule Recurring Monitoring"
          subtitle="Allowed only on verified domains"
        >
          {verifiedDomains.length === 0 ? (
            <p className="text-xs text-slate-400">
              Verify at least one domain under Business Profile → Domain
              Management to create a recurring monitoring schedule.
            </p>
          ) : (
            <form onSubmit={handleCreateSchedule} className="space-y-4">
              <SelectField
                id="sched-domain"
                label="Verified Domain"
                value={domainId}
                onChange={(e) => setDomainId(e.target.value)}
                options={verifiedDomains.map((d) => ({
                  value: d.id,
                  label: d.hostname,
                }))}
              />
              <SelectField
                id="sched-frequency"
                label="Frequency"
                value={frequency}
                onChange={(e) => setFrequency(e.target.value)}
                options={[
                  { value: 'daily', label: 'Daily' },
                  { value: 'weekly', label: 'Weekly' },
                  { value: 'monthly', label: 'Monthly' },
                ]}
              />
              <InputField
                id="sched-notes"
                label="Schedule Notes"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="e.g., Weekly external subdomain drift check"
              />
              <Button
                type="submit"
                variant="primary"
                leftIcon={Plus}
                isLoading={isSaving}
              >
                Create Schedule
              </Button>
            </form>
          )}
        </Card>

        <div className="xl:col-span-2">
          <Table
            columns={[
              { key: 'target_label', header: 'Target' },
              { key: 'scan_type', header: 'Scan Type' },
              { key: 'frequency', header: 'Frequency' },
              {
                key: 'status',
                header: 'Status',
                render: (st) => (
                  <StatusBadge
                    variant={st === 'active' ? 'low' : 'neutral'}
                    size="sm"
                    dot
                  >
                    {st}
                  </StatusBadge>
                ),
              },
              {
                key: 'id',
                header: 'Control',
                align: 'right',
                render: (_, row) => (
                  <Button
                    variant="outline"
                    size="sm"
                    leftIcon={row.is_paused ? PlayCircle : PauseCircle}
                    onClick={() => togglePause(row)}
                  >
                    {row.is_paused ? 'Resume' : 'Pause'}
                  </Button>
                ),
              },
            ]}
            data={schedules}
            emptyState={{
              icon: CalendarClock,
              title: 'No monitoring schedules',
              description:
                'Add a recurring schedule on a verified domain to track exposure changes over time.',
            }}
          />
        </div>
      </div>

      <Card title="Recent Attack Surface Change Timeline">
        <Table
          columns={[
            { key: 'title', header: 'Change Event' },
            {
              key: 'severity',
              header: 'Severity',
              render: (sev) => (
                <StatusBadge
                  variant={sev === 'High' ? 'high' : sev === 'Medium' ? 'medium' : 'informational'}
                  size="sm"
                >
                  {sev}
                </StatusBadge>
              ),
            },
            { key: 'description', header: 'Details' },
            {
              key: 'timestamp',
              header: 'Detected',
              align: 'right',
              render: (ts) => (
                <span className="text-xs text-slate-400">
                  {ts ? new Date(ts).toLocaleString() : '—'}
                </span>
              ),
            },
          ]}
          data={overview?.recent_changes || []}
          emptyState={{
            icon: Activity,
            title: 'No change events recorded yet',
            description:
              'Discovery runs, asset approvals, scans, and newly detected findings appear here chronologically.',
          }}
        />
      </Card>
    </div>
  );
}
