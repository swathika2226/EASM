import { useCallback, useEffect, useState } from 'react';
import { Gauge, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  DonutGauge,
  EmptyState,
  HorizontalBarChart,
  LoadingState,
  SparklineTrendChart,
  StatusBadge,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

export default function SecurityPosturePage() {
  const { businessId, businessProfile } = useClientWorkspace();
  const [posture, setPosture] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadPosture = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const data = await intelligenceService.getSecurityPosture(businessId, true);
      setPosture(data);
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to load security posture score.' });
    } finally {
      setIsLoading(false);
    }
  }, [businessId]);

  useEffect(() => {
    loadPosture();
  }, [loadPosture]);

  if (!businessId) {
    return (
      <EmptyState
        icon={Gauge}
        title="Business profile required"
        description="Configure your Business Profile first to evaluate your Security Posture Score."
      />
    );
  }

  if (isLoading && !posture) {
    return <LoadingState title="Calculating Security Posture Score…" description="Evaluating exposure, SSL/TLS, headers, email DNS, findings, shadow assets, and remediation progress." />;
  }

  const categories = posture?.categories || [];
  const chartItems = categories.map((c) => ({
    label: `${c.category} (${c.weight_percent}%)`,
    value: c.score,
    sublabel: c.summary,
  }));

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Security Posture Score — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              {posture?.methodology_note}
            </p>
          </div>
          <Button variant="outline" size="sm" leftIcon={RefreshCw} onClick={loadPosture}>
            Recalculate
          </Button>
        </div>
      </Card>

      {feedback && <AuthAlert type={feedback.type} message={feedback.message} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card title="Current Posture Score">
          <div className="flex flex-col items-center gap-3 py-2 text-center">
            <DonutGauge
              score={posture?.current_score ?? 0}
              grade={posture?.posture_grade}
              label="Posture"
            />
            <div className="flex flex-wrap justify-center gap-2">
              <StatusBadge
                variant={posture?.score_delta >= 0 ? 'low' : 'high'}
                size="sm"
              >
                {posture?.previous_score !== null && posture?.previous_score !== undefined
                  ? `Previous: ${posture.previous_score} (${posture.score_delta >= 0 ? '+' : ''}${posture.score_delta})`
                  : 'Baseline Snapshot'}
              </StatusBadge>
              <StatusBadge variant="info" size="sm">
                Trend: {posture?.trend}
              </StatusBadge>
            </div>
            <p className="text-[11px] leading-relaxed text-slate-400">
              {posture?.non_certification_disclaimer}
            </p>
          </div>
        </Card>

        <Card title="7-Dimension Posture Breakdown" className="lg:col-span-2">
          <HorizontalBarChart items={chartItems} maxValue={100} />
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card title="Historical Posture Trend">
          <SparklineTrendChart points={posture?.history || []} />
        </Card>

        <Card title="Key Factors & Recommended Improvements">
          <div className="space-y-3 text-xs">
            <div>
              <div className="mb-1 font-semibold text-slate-200">Main Factors Affecting Score</div>
              <ul className="list-disc space-y-1 pl-4 text-slate-400">
                {(posture?.main_factors || []).map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
            </div>
            <div>
              <div className="mb-1 font-semibold text-slate-200">Recommended Improvement Actions</div>
              <ul className="list-disc space-y-1 pl-4 text-cyan-300">
                {(posture?.recommended_actions || []).map((a) => (
                  <li key={a}>{a}</li>
                ))}
              </ul>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
