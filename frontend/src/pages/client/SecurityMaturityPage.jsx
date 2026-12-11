import { useCallback, useEffect, useState } from 'react';
import { Award, CheckCircle2, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  DonutGauge,
  EmptyState,
  HorizontalBarChart,
  LoadingState,
  SelectField,
  StatusBadge,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

const MATURITY_QUESTIONS = [
  { key: 'domain_management', label: 'Domain Management', prompt: 'Centralized domain inventory, registrar locks, and DNS ownership verification' },
  { key: 'website_security', label: 'Website Security', prompt: 'HTTPS enforcement, valid TLS certificates, and browser security headers' },
  { key: 'email_security', label: 'Email Security', prompt: 'SPF, DKIM, and DMARC policies configured to prevent spoofing' },
  { key: 'asset_inventory', label: 'Asset Inventory', prompt: 'Up-to-date registry of all external servers, websites, APIs, and subdomains' },
  { key: 'vulnerability_management', label: 'Vulnerability Management', prompt: 'Regular patching, prioritized triage, and timely remediation tracking' },
  { key: 'backup_practices', label: 'Backup Practices', prompt: 'Automated encrypted backups stored offline/immutably and restore-tested' },
  { key: 'incident_response', label: 'Incident Response Readiness', prompt: 'Documented incident contact list, playbooks, and recovery steps' },
  { key: 'security_monitoring', label: 'Security Monitoring', prompt: 'Recurring external surface scans and alert monitoring for exposure drift' },
];

const SCORE_OPTIONS = [
  { value: '0', label: '0 — Not Implemented' },
  { value: '1', label: '1 — Ad-hoc / Informal' },
  { value: '2', label: '2 — Partially Implemented' },
  { value: '3', label: '3 — Consistently Implemented' },
  { value: '4', label: '4 — Verified & Continuously Managed' },
];

export default function SecurityMaturityPage() {
  const { businessId, businessProfile } = useClientWorkspace();
  const [answers, setAnswers] = useState(
    Object.fromEntries(MATURITY_QUESTIONS.map((q) => [q.key, 2]))
  );
  const [latest, setLatest] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const loadLatest = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const data = await intelligenceService.getLatestMaturity(businessId);
      setLatest(data);
      if (data?.domain_scores?.length) {
        const next = {};
        data.domain_scores.forEach((d) => {
          next[d.domain_key] = d.raw_score;
        });
        setAnswers((prev) => ({ ...prev, ...next }));
      }
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to load maturity assessment.' });
    } finally {
      setIsLoading(false);
    }
  }, [businessId]);

  useEffect(() => {
    loadLatest();
  }, [loadLatest]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!businessId) return;
    setIsSubmitting(true);
    setFeedback(null);
    try {
      const res = await intelligenceService.submitMaturityAssessment({
        business_id: businessId,
        answers: MATURITY_QUESTIONS.map((q) => ({
          domain_key: q.key,
          score: Number(answers[q.key] ?? 0),
          notes: '',
        })),
      });
      setLatest(res);
      setFeedback({
        type: 'success',
        message: `Maturity assessment saved: ${res.maturity_level} (${res.overall_score}/100).`,
      });
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to save maturity assessment.' });
    } finally {
      setIsSubmitting(false);
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={Award}
        title="Business profile required"
        description="Configure your Business Profile first to complete the security maturity questionnaire."
      />
    );
  }

  if (isLoading) {
    return <LoadingState title="Loading Security Maturity Assessment…" description="Checking saved questionnaire responses." />;
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Business Security Maturity Assessment — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              Self-reported governance & operational readiness across 8 security domains (clearly separated from technically verified external scan findings).
            </p>
          </div>
          <Button variant="outline" size="sm" leftIcon={RefreshCw} onClick={loadLatest}>
            Refresh
          </Button>
        </div>
      </Card>

      {feedback && <AuthAlert type={feedback.type} message={feedback.message} />}

      {latest && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <Card title="Maturity Level (Questionnaire)">
            <div className="flex flex-col items-center gap-3 py-2 text-center">
              <DonutGauge score={latest.overall_score} label={latest.maturity_level} />
              <StatusBadge variant="accent" size="md">
                {latest.maturity_level}
              </StatusBadge>
              <p className="text-[11px] text-slate-400">
                {latest.technical_vs_questionnaire_note}
              </p>
            </div>
          </Card>

          <Card title="Domain Maturity Breakdown" className="lg:col-span-2">
            <HorizontalBarChart
              items={(latest.domain_scores || []).map((d) => ({
                label: d.label,
                value: d.percent_score,
                displayValue: `${d.raw_score}/4 (${d.percent_score}%)`,
              }))}
            />
          </Card>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card title="8-Domain Security Maturity Questionnaire">
          <form onSubmit={handleSubmit} className="space-y-4">
            {MATURITY_QUESTIONS.map((q) => (
              <SelectField
                key={q.key}
                id={`mat-${q.key}`}
                label={`${q.label} — ${q.prompt}`}
                value={String(answers[q.key] ?? 2)}
                onChange={(e) =>
                  setAnswers((prev) => ({ ...prev, [q.key]: Number(e.target.value) }))
                }
                options={SCORE_OPTIONS}
              />
            ))}
            <Button type="submit" variant="primary" leftIcon={CheckCircle2} isLoading={isSubmitting}>
              Evaluate Maturity Level
            </Button>
          </form>
        </Card>

        <Card title="Practical Improvement Recommendations">
          {latest?.recommendations?.length ? (
            <ul className="list-disc space-y-2 pl-4 text-xs leading-relaxed text-slate-300">
              {latest.recommendations.map((rec) => (
                <li key={rec}>{rec}</li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-slate-400">
              Submit the 8-domain questionnaire on the left to generate tailored governance recommendations.
            </p>
          )}
        </Card>
      </div>
    </div>
  );
}
