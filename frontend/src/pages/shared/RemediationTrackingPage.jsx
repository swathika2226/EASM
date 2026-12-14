import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  ClipboardCheck,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  InputField,
  LoadingState,
  Modal,
  SelectField,
  StatCard,
  StatusBadge,
  Table,
  TextareaField,
} from '../../components/ui';
import { useAuth } from '../../context/AuthContext';
import { useOptionalClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

const STATUS_BADGE = {
  open: { label: 'Open', variant: 'high' },
  in_progress: { label: 'In Progress', variant: 'info' },
  fixed_pending_verification: { label: 'Pending Verification', variant: 'medium' },
  verified_resolved: { label: 'Verified Resolved', variant: 'low' },
  reopened: { label: 'Reopened', variant: 'critical' },
  deferred: { label: 'Deferred', variant: 'neutral' },
};

export default function RemediationTrackingPage() {
  const { user } = useAuth();
  const clientWorkspace = useOptionalClientWorkspace();
  const activeBusinessId = clientWorkspace?.businessId || null;
  const isAnalystOrAdmin = user?.role === 'analyst' || user?.role === 'admin';

  const [tasks, setTasks] = useState([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [selectedTask, setSelectedTask] = useState(null);
  const [ownerInput, setOwnerInput] = useState('');
  const [notesInput, setNotesInput] = useState('');
  const [verifyNotes, setVerifyNotes] = useState('');
  const [triggerScan, setTriggerScan] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);

  const loadTasks = useCallback(async () => {
    setIsLoading(true);
    try {
      const list = await intelligenceService.listRemediationTasks({
        businessId: activeBusinessId || undefined,
        status: statusFilter || undefined,
      });
      setTasks(Array.isArray(list) ? list : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load remediation tasks.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [activeBusinessId, statusFilter]);

  useEffect(() => {
    setSelectedTask(null);
    setFeedback(null);
    loadTasks();
  }, [loadTasks]);

  const openModal = (task) => {
    setSelectedTask(task);
    setOwnerInput(task.assigned_to_name || '');
    setNotesInput(task.notes || '');
    setVerifyNotes(task.verification_notes || '');
    setTriggerScan(false);
  };

  const handleUpdate = async (newStatus) => {
    if (!selectedTask) return;
    setIsSaving(true);
    setFeedback(null);
    try {
      await intelligenceService.updateRemediationTask(selectedTask.id, {
        status: newStatus,
        assigned_to_name: ownerInput,
        notes: notesInput,
        verification_notes: verifyNotes,
      });
      setFeedback({
        type: 'success',
        message: `Task "${selectedTask.finding_title}" updated to ${newStatus.replace(/_/g, ' ')}.`,
      });
      setSelectedTask(null);
      await loadTasks();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to update remediation task.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  const handleRequestVerification = async () => {
    if (!selectedTask) return;
    setIsSaving(true);
    setFeedback(null);
    try {
      const updated = await intelligenceService.requestRemediationVerification(
        selectedTask.id,
        {
          notes: notesInput,
          trigger_scan: triggerScan,
        }
      );
      setFeedback({
        type: 'info',
        message:
          updated.verification_scan_note ||
          'Submitted for Security Analyst verification.',
      });
      setSelectedTask(null);
      await loadTasks();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to request verification.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  const handleAutomatedVerifyCheck = async () => {
    if (!selectedTask) return;
    setIsSaving(true);
    setFeedback(null);
    try {
      const res = await intelligenceService.runRemediationVerifyCheck(selectedTask.id);
      setFeedback({
        type: res.outcome === 'verified_fixed' ? 'success' : 'info',
        message: `Verification check (${res.check_type}) outcome: ${res.outcome.replace(/_/g, ' ')} — ${res.latest_evidence}`,
      });
      setSelectedTask(null);
      await loadTasks();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to run verification check.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  if (isLoading && tasks.length === 0) {
    return (
      <LoadingState
        title="Loading Remediation Tracker…"
        description="Fetching prioritized fix items and verification states."
      />
    );
  }

  const openCount = tasks.filter(
    (t) => t.status === 'open' || t.status === 'in_progress' || t.status === 'reopened'
  ).length;
  const pendingVerifyCount = tasks.filter(
    (t) => t.status === 'fixed_pending_verification'
  ).length;
  const resolvedCount = tasks.filter(
    (t) => t.status === 'verified_resolved'
  ).length;

  const columns = [
    { key: 'finding_title', header: 'Finding' },
    { key: 'asset_name', header: 'Target Asset' },
    { key: 'priority_bucket', header: 'Priority' },
    { key: 'assigned_to_name', header: 'Owner' },
    {
      key: 'status',
      header: 'Status & Verification',
      render: (st, row) => {
        const meta = STATUS_BADGE[st] || { label: st, variant: 'neutral' };
        return (
          <div className="space-y-1">
            <StatusBadge variant={meta.variant} size="sm" dot>
              {meta.label}
            </StatusBadge>
            {row.verification_outcome && (
              <div className="text-[11px] text-slate-400">
                Check: {row.verification_outcome.replace(/_/g, ' ')}
              </div>
            )}
          </div>
        );
      },
    },
    {
      key: 'id',
      header: 'Manage',
      align: 'right',
      render: (_, row) => (
        <Button variant="outline" size="sm" onClick={() => openModal(row)}>
          Manage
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
              Remediation Tracking & Verification
            </h2>
            <p className="text-sm text-slate-400">
              {isAnalystOrAdmin
                ? 'Review client fix submissions, run controlled verification checks, and mark findings verified resolved or reopened.'
                : 'Assign engineering owners, update remediation progress, and request analyst verification once fixed.'}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <SelectField
              id="rem-status-filter"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              options={[
                { value: 'open', label: 'Open' },
                { value: 'in_progress', label: 'In Progress' },
                {
                  value: 'fixed_pending_verification',
                  label: 'Pending Verification',
                },
                { value: 'verified_resolved', label: 'Verified Resolved' },
                { value: 'reopened', label: 'Reopened' },
                { value: 'deferred', label: 'Deferred' },
              ]}
              placeholder="All Statuses"
            />
            <Button
              variant="outline"
              size="sm"
              leftIcon={RefreshCw}
              onClick={loadTasks}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard
          label="Open / In Progress"
          value={openCount}
          helperText="Active fixes underway"
          icon={ClipboardCheck}
        />
        <StatCard
          label="Awaiting Verification"
          value={pendingVerifyCount}
          helperText="Submitted for analyst review"
          icon={ShieldCheck}
        />
        <StatCard
          label="Verified Resolved"
          value={resolvedCount}
          helperText="Confirmed closed exposures"
          icon={CheckCircle2}
        />
      </div>

      <Table
        columns={columns}
        data={tasks}
        emptyState={{
          icon: ClipboardCheck,
          title: 'No remediation tasks yet',
          description:
            'Create remediation tasks from Priority Advisor findings to track owners, due dates, and closure verification.',
        }}
      />

      <Modal
        isOpen={Boolean(selectedTask)}
        onClose={() => setSelectedTask(null)}
        title={selectedTask?.finding_title || 'Remediation Task'}
        subtitle={`Asset: ${selectedTask?.asset_name || ''} | Priority: ${selectedTask?.priority_bucket || ''}`}
        size="lg"
        footer={
          selectedTask && (
            <>
              <Button
                variant="outline"
                onClick={() => setSelectedTask(null)}
                disabled={isSaving}
              >
                Close
              </Button>
              {!isAnalystOrAdmin ? (
                <>
                  <Button
                    variant="outline"
                    isLoading={isSaving}
                    onClick={() => handleUpdate('in_progress')}
                  >
                    Save In Progress
                  </Button>
                  <Button
                    variant="secondary"
                    isLoading={isSaving}
                    onClick={handleAutomatedVerifyCheck}
                  >
                    Run Verify Check
                  </Button>
                  <Button
                    variant="primary"
                    leftIcon={ShieldCheck}
                    isLoading={isSaving}
                    onClick={handleRequestVerification}
                  >
                    Request Verification
                  </Button>
                </>
              ) : (
                <>
                  <Button
                    variant="danger"
                    leftIcon={RotateCcw}
                    isLoading={isSaving}
                    onClick={() => handleUpdate('reopened')}
                  >
                    Reopen
                  </Button>
                  <Button
                    variant="primary"
                    leftIcon={CheckCircle2}
                    isLoading={isSaving}
                    onClick={() => handleUpdate('verified_resolved')}
                  >
                    Verify Resolved
                  </Button>
                </>
              )}
            </>
          )
        }
      >
        {selectedTask && (
          <div className="space-y-4 text-xs">
            <InputField
              id="task-owner"
              label="Assigned Owner / Team"
              value={ownerInput}
              onChange={(e) => setOwnerInput(e.target.value)}
            />
            <TextareaField
              id="task-notes"
              label="Remediation Notes"
              value={notesInput}
              onChange={(e) => setNotesInput(e.target.value)}
              rows={3}
            />
            {selectedTask.verification_scan_note && (
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-3 text-slate-300">
                {selectedTask.verification_scan_note}
              </div>
            )}
            {selectedTask.history?.length > 0 && (
              <div className="rounded-lg border border-slate-800 bg-[#0B1120] p-3">
                <div className="mb-1.5 font-semibold text-slate-200">Remediation History</div>
                <ul className="max-h-32 space-y-1 overflow-y-auto text-[11px] text-slate-400">
                  {selectedTask.history.map((h, i) => (
                    <li key={i}>
                      <span className="text-slate-300">{String(h.status).replace(/_/g, ' ')}</span> ({String(h.outcome || '').replace(/_/g, ' ')}) — {h.note}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {!isAnalystOrAdmin ? (
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={triggerScan}
                  onChange={(e) => setTriggerScan(e.target.checked)}
                />
                Attempt controlled Nuclei verification re-scan on target asset
              </label>
            ) : (
              <TextareaField
                id="analyst-verify-notes"
                label="Analyst Verification Notes"
                value={verifyNotes}
                onChange={(e) => setVerifyNotes(e.target.value)}
                rows={2}
              />
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
