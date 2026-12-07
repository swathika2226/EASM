import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Eye, RefreshCw, ShieldCheck, XCircle } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  LoadingState,
  Modal,
  StatusBadge,
  Table,
  TextareaField,
} from '../../components/ui';
import { assessmentService } from '../../services/assessmentService';

const SEVERITY_BADGE = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Informational: 'informational',
};

const VALIDATION_BADGE = {
  pending_validation: { label: 'Pending Validation', variant: 'medium' },
  confirmed: { label: 'Confirmed', variant: 'critical' },
  requires_investigation: { label: 'Needs Investigation', variant: 'high' },
  false_positive: { label: 'False Positive', variant: 'neutral' },
  remediated: { label: 'Remediated', variant: 'low' },
};

/**
 * Security Analyst Finding Validation page (/analyst/finding-validation).
 */
export default function AnalystFindingValidationPage() {
  const [findings, setFindings] = useState([]);
  const [severityFilter, setSeverityFilter] = useState('');
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [fpReason, setFpReason] = useState('');
  const [validationNotes, setValidationNotes] = useState('');
  const [modalError, setModalError] = useState('');
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);

  const loadFindings = useCallback(async () => {
    setIsLoading(true);
    try {
      const res = await assessmentService.listFindings({
        severity: severityFilter || undefined,
      });
      setFindings(Array.isArray(res?.items) ? res.items : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load assigned findings.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [severityFilter]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  const handleValidate = async (validationStatus) => {
    if (!selectedFinding) return;
    setModalError('');
    setIsSaving(true);
    try {
      await assessmentService.validateFinding(selectedFinding.id, {
        validationStatus,
        falsePositiveReason:
          validationStatus === 'false_positive' ? fpReason : '',
        validationNotes,
      });
      setFeedback({
        type: 'success',
        message: `Finding "${selectedFinding.finding_title}" updated to ${validationStatus}.`,
      });
      setSelectedFinding(null);
      setFpReason('');
      setValidationNotes('');
      await loadFindings();
    } catch (err) {
      setModalError(err.message || 'Unable to update finding validation.');
    } finally {
      setIsSaving(false);
    }
  };

  const columns = [
    { key: 'finding_title', header: 'Finding' },
    {
      key: 'severity',
      header: 'Severity',
      render: (sev) => (
        <StatusBadge
          variant={SEVERITY_BADGE[sev] || 'informational'}
          size="sm"
          dot
        >
          {sev}
        </StatusBadge>
      ),
    },
    { key: 'detection_source', header: 'Source' },
    {
      key: 'validation_status',
      header: 'Status',
      render: (status) => {
        const meta =
          VALIDATION_BADGE[status] || VALIDATION_BADGE.pending_validation;
        return (
          <StatusBadge variant={meta.variant} size="sm">
            {meta.label}
          </StatusBadge>
        );
      },
    },
    {
      key: 'actions',
      header: 'Validate',
      align: 'right',
      render: (_, row) => (
        <Button
          variant="secondary"
          size="sm"
          leftIcon={Eye}
          onClick={() => {
            setSelectedFinding(row);
            setFpReason(row.false_positive_reason || '');
            setModalError('');
          }}
        >
          Review
        </Button>
      ),
    },
  ];

  if (isLoading) {
    return <LoadingState title="Loading Findings Queue…" />;
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Finding Validation
            </h2>
            <p className="text-sm text-slate-400">
              Review evidence from assigned client assessments and confirm true
              positives or mark false positives with justification.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter findings by severity"
              className="rounded-lg border border-slate-700/90 bg-[#111827] px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
            <Button
              variant="outline"
              size="sm"
              leftIcon={RefreshCw}
              onClick={loadFindings}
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
        data={findings}
        emptyState={{
          icon: ShieldCheck,
          title: 'No findings awaiting validation',
          description:
            'Findings detected across your assigned businesses will appear here for analyst review.',
        }}
      />

      <Modal
        isOpen={Boolean(selectedFinding)}
        onClose={() => setSelectedFinding(null)}
        title={selectedFinding?.finding_title || 'Validate Finding'}
        subtitle={selectedFinding?.affected_service || ''}
        size="lg"
        footer={
          selectedFinding && (
            <>
              <Button
                variant="outline"
                onClick={() => setSelectedFinding(null)}
                disabled={isSaving}
              >
                Close
              </Button>
              <Button
                variant="outline"
                isLoading={isSaving}
                onClick={() => handleValidate('requires_investigation')}
              >
                Needs Investigation
              </Button>
              <Button
                variant="danger"
                leftIcon={XCircle}
                isLoading={isSaving}
                onClick={() => handleValidate('false_positive')}
              >
                Mark False Positive
              </Button>
              <Button
                variant="primary"
                leftIcon={CheckCircle2}
                isLoading={isSaving}
                onClick={() => handleValidate('confirmed')}
              >
                Confirm Finding
              </Button>
            </>
          )
        }
      >
        {selectedFinding && (
          <div className="space-y-4 text-xs">
            {modalError && <AuthAlert type="error" message={modalError} />}
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-3 font-mono text-[11px] text-slate-300">
              {selectedFinding.evidence || 'No raw evidence recorded.'}
            </div>
            <TextareaField
              id="validation-notes"
              label="Analyst Validation Notes"
              value={validationNotes}
              onChange={(e) => setValidationNotes(e.target.value)}
              placeholder="Document technical verification notes, triage context, or follow-up steps..."
              rows={2}
            />
            <TextareaField
              id="fp-reason"
              label="False Positive Reason (required if marking false positive)"
              value={fpReason}
              onChange={(e) => setFpReason(e.target.value)}
              placeholder="Explain why this detection does not apply to the target service..."
              rows={3}
            />
          </div>
        )}
      </Modal>
    </div>
  );
}
