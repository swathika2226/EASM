import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, ShieldAlert } from 'lucide-react';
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
import { apiClient } from '../../services/apiClient';
import { intelligenceService } from '../../services/intelligenceService';

export default function AnalystRiskReviewPage() {
  const [businesses, setBusinesses] = useState([]);
  const [selectedBizId, setSelectedBizId] = useState('');
  const [impact, setImpact] = useState(null);
  const [roadmap, setRoadmap] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadAssigned = useCallback(async () => {
    setIsLoading(true);
    try {
      const list = await apiClient.get('/businesses');
      const arr = Array.isArray(list) ? list : [];
      setBusinesses(arr);
      if (arr.length > 0) {
        setSelectedBizId((prev) => prev || arr[0].id);
      }
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load assigned businesses.',
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAssigned();
  }, [loadAssigned]);

  const loadRiskContext = useCallback(async () => {
    if (!selectedBizId) return;
    try {
      const [imp, road] = await Promise.all([
        intelligenceService.getBusinessImpact(selectedBizId),
        intelligenceService.getPriorityRoadmap(selectedBizId),
      ]);
      setImpact(imp);
      setRoadmap(road);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load risk assessment context.',
      });
    }
  }, [selectedBizId]);

  useEffect(() => {
    loadRiskContext();
  }, [loadRiskContext]);

  if (isLoading) {
    return (
      <LoadingState
        title="Loading Risk Assessment Review…"
        description="Inspecting business impact posture and priority order."
      />
    );
  }

  if (businesses.length === 0) {
    return (
      <EmptyState
        icon={ShieldAlert}
        title="No assigned businesses"
        description="Ask an Admin to assign client organizations to inspect risk assessments."
      />
    );
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Risk Assessment & Priority Review
            </h2>
            <p className="text-sm text-slate-400">
              Validate qualitative business impact and remediation sequencing
              for assigned client organizations before executive report delivery.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <SelectField
              id="risk-review-biz"
              value={selectedBizId}
              onChange={(e) => setSelectedBizId(e.target.value)}
              options={businesses.map((b) => ({
                value: b.id,
                label: b.business_name,
              }))}
            />
            <Button
              variant="outline"
              size="sm"
              leftIcon={RefreshCw}
              onClick={loadRiskContext}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      {impact && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <StatCard
            label="Business Impact Score"
            value={`${impact.overall_impact_score}/100`}
            helperText={`Level: ${impact.overall_impact_level}`}
            icon={ShieldAlert}
          />
          <StatCard
            label="Actionable Findings"
            value={roadmap?.total_actionable_findings ?? 0}
            helperText={`${roadmap?.bucket_counts?.['Immediate Action'] ?? 0} Immediate Action`}
            icon={ShieldAlert}
          />
          <StatCard
            label="Shadow Assets"
            value={impact.shadow_assets_count}
            helperText={`Downtime sensitivity: ${impact.downtime_sensitivity}`}
            icon={ShieldAlert}
          />
        </div>
      )}

      <Card title="Prioritized Findings Requiring Analyst Attention">
        <Table
          columns={[
            { key: 'rank', header: 'Rank', render: (r) => `#${r}` },
            { key: 'finding_title', header: 'Finding' },
            { key: 'asset_name', header: 'Asset' },
            {
              key: 'priority_bucket',
              header: 'Priority',
              render: (b, row) => (
                <StatusBadge
                  variant={b === 'Immediate Action' ? 'critical' : 'medium'}
                  size="sm"
                >
                  {b} ({row.priority_score})
                </StatusBadge>
              ),
            },
            { key: 'validation_status', header: 'Validation Status' },
          ]}
          data={roadmap?.items || []}
          emptyState={{
            icon: ShieldAlert,
            title: 'No open findings in risk queue',
            description:
              'Findings and priority scores will appear once authorized assessments detect issues.',
          }}
        />
      </Card>
    </div>
  );
}
