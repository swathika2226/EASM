import { useCallback, useEffect, useState } from 'react';
import { Play, RefreshCw, ShieldAlert, TrendingDown, TrendingUp } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  HorizontalBarChart,
  InputField,
  LoadingState,
  SelectField,
  StatCard,
  StatusBadge,
  Table,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

const IMPACT_VARIANT = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
};

export default function BusinessImpactPage() {
  const { businessId, businessProfile } = useClientWorkspace();
  const [impact, setImpact] = useState(null);
  const [history, setHistory] = useState([]);
  const [selectedFindingIds, setSelectedFindingIds] = useState([]);
  const [scenarioName, setScenarioName] = useState('Mitigate Top Critical/High Findings');
  const [downtimeOverride, setDowntimeOverride] = useState('');
  const [dailyRevenue, setDailyRevenue] = useState('');
  const [employeeCount, setEmployeeCount] = useState('');
  const [customerCount, setCustomerCount] = useState('');
  const [downtimeTolerance, setDowntimeTolerance] = useState('');
  const [criticalServicesInput, setCriticalServicesInput] = useState('');
  const [latestSimulation, setLatestSimulation] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSimulating, setIsSimulating] = useState(false);

  const loadData = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const [overviewData, historyData] = await Promise.all([
        intelligenceService.getBusinessImpact(businessId),
        intelligenceService.getBusinessImpactHistory(businessId),
      ]);
      setImpact(overviewData);
      setHistory(Array.isArray(historyData) ? historyData : []);
      setLatestSimulation(null);
      setSelectedFindingIds([]);
      setFeedback(null);
      setDailyRevenue(
        overviewData?.estimated_daily_revenue != null
          ? String(overviewData.estimated_daily_revenue)
          : ''
      );
      setEmployeeCount(
        overviewData?.employee_count != null
          ? String(overviewData.employee_count)
          : ''
      );
      setCustomerCount(
        overviewData?.customer_count != null
          ? String(overviewData.customer_count)
          : ''
      );
      setDowntimeTolerance(
        overviewData?.downtime_tolerance_hours != null
          ? String(overviewData.downtime_tolerance_hours)
          : ''
      );
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to compute business impact context.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [businessId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const toggleFindingSelection = (findingId) => {
    setSelectedFindingIds((prev) =>
      prev.includes(findingId)
        ? prev.filter((id) => id !== findingId)
        : [...prev, findingId]
    );
  };

  const handleSimulate = async (e) => {
    e.preventDefault();
    if (!businessId) return;
    setIsSimulating(true);
    setFeedback(null);
    try {
      const parsedServices = criticalServicesInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await intelligenceService.simulateBusinessImpact({
        business_id: businessId,
        scenario_name: scenarioName.trim() || 'Remediation Scenario',
        remediated_finding_ids: selectedFindingIds,
        downtime_sensitivity_override: downtimeOverride || undefined,
        estimated_daily_revenue: dailyRevenue ? Number(dailyRevenue) : undefined,
        employee_count: employeeCount ? Number(employeeCount) : undefined,
        customer_count: customerCount ? Number(customerCount) : undefined,
        downtime_tolerance_hours: downtimeTolerance ? Number(downtimeTolerance) : undefined,
        critical_business_services: parsedServices.length ? parsedServices : undefined,
      });
      setLatestSimulation(res);
      setFeedback({
        type: 'success',
        message: res.simulation_notes,
      });
      const updatedHistory =
        await intelligenceService.getBusinessImpactHistory(businessId);
      setHistory(Array.isArray(updatedHistory) ? updatedHistory : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to run business impact simulation.',
      });
    } finally {
      setIsSimulating(false);
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={TrendingUp}
        title="Business profile required"
        description="Configure your Business Profile first to analyze business impact."
      />
    );
  }

  if (isLoading) {
    return (
      <LoadingState
        title="Analyzing Qualitative Business Impact…"
        description="Evaluating findings, asset criticality, and operational downtime sensitivity."
      />
    );
  }

  const dimensions = impact?.dimensions || {};

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Business Impact Simulator — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              {impact?.plain_language_summary}
            </p>
            {impact?.data_availability_note && (
              <p className="mt-1 text-xs text-slate-500">
                {impact.data_availability_note}
              </p>
            )}
          </div>
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadData}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Qualitative Impact Score"
          value={`${impact?.overall_impact_score ?? 0}/100`}
          helperText={`Impact Level: ${impact?.overall_impact_level || 'Low'}`}
          icon={TrendingUp}
        />
        <StatCard
          label="Active Findings Evaluated"
          value={impact?.active_findings_count ?? 0}
          helperText={`${impact?.shadow_assets_count ?? 0} unmanaged shadow asset(s)`}
          icon={ShieldAlert}
        />
        <StatCard
          label="Data Exposure Risk"
          value={dimensions.data_exposure_risk || 'Low'}
          helperText={`Customer Data: ${impact?.customer_data_sensitivity || 'Moderate'}`}
          icon={ShieldAlert}
        />
        <StatCard
          label="Service Disruption Risk"
          value={dimensions.service_disruption_risk || 'Low'}
          helperText={`Downtime Sensitivity: ${impact?.downtime_sensitivity || 'Medium'}`}
          icon={TrendingDown}
        />
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card
          title="Interactive Remediation Impact Simulator"
          subtitle="Select open findings below to model qualitative risk reduction before engineering effort"
        >
          <form onSubmit={handleSimulate} className="space-y-4">
            <InputField
              id="sim-scenario-name"
              label="Scenario Name"
              value={scenarioName}
              onChange={(e) => setScenarioName(e.target.value)}
            />
            <SelectField
              id="sim-downtime-override"
              label="Optional Downtime Sensitivity Modeling"
              value={downtimeOverride}
              onChange={(e) => setDowntimeOverride(e.target.value)}
              options={['Low', 'Medium', 'High', 'Critical']}
              placeholder="Use saved business profile sensitivity"
            />
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <InputField
                id="sim-daily-revenue"
                type="number"
                min="0"
                label="Estimated Daily Revenue (USD)"
                value={dailyRevenue}
                onChange={(e) => setDailyRevenue(e.target.value)}
                placeholder="e.g., 5000"
              />
              <InputField
                id="sim-downtime-tolerance"
                type="number"
                min="0"
                step="0.5"
                label="Downtime Tolerance (Hours)"
                value={downtimeTolerance}
                onChange={(e) => setDowntimeTolerance(e.target.value)}
                placeholder="e.g., 4"
              />
              <InputField
                id="sim-employees"
                type="number"
                min="1"
                label="Number of Employees"
                value={employeeCount}
                onChange={(e) => setEmployeeCount(e.target.value)}
                placeholder="e.g., 25"
              />
              <InputField
                id="sim-customers"
                type="number"
                min="0"
                label="Number of Customers"
                value={customerCount}
                onChange={(e) => setCustomerCount(e.target.value)}
                placeholder="e.g., 1200"
              />
            </div>
            <InputField
              id="sim-critical-services"
              label="Critical Business Services (comma-separated)"
              value={criticalServicesInput}
              onChange={(e) => setCriticalServicesInput(e.target.value)}
              placeholder="e.g., Online Checkout, Customer Portal"
            />

            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-300">
                Select Findings to Simulate Remediating ({selectedFindingIds.length} selected)
              </div>
              {impact?.top_finding_impacts?.length > 0 ? (
                <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
                  {impact.top_finding_impacts.map((item) => {
                    const checked = selectedFindingIds.includes(item.finding_id);
                    return (
                      <label
                        key={item.finding_id}
                        className={`flex cursor-pointer items-start gap-3 rounded-lg border p-3 text-xs ${
                          checked
                            ? 'border-blue-500/60 bg-blue-500/10'
                            : 'border-slate-800 bg-[#111827]'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleFindingSelection(item.finding_id)}
                          className="mt-0.5"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-slate-100">
                              {item.finding_title}
                            </span>
                            <StatusBadge
                              variant={IMPACT_VARIANT[item.impact_level] || 'low'}
                              size="sm"
                            >
                              {item.impact_score}/100
                            </StatusBadge>
                          </div>
                          <p className="mt-1 text-slate-400">
                            {item.plain_language_impact}
                          </p>
                        </div>
                      </label>
                    );
                  })}
                </div>
              ) : (
                <div className="rounded-lg border border-slate-800 bg-[#111827] p-3 text-xs text-slate-400">
                  No open findings are currently recorded. You can still run sensitivity scenario modeling.
                </div>
              )}
            </div>

            <Button
              type="submit"
              variant="primary"
              leftIcon={Play}
              isLoading={isSimulating}
            >
              Run Impact Simulation
            </Button>
          </form>
        </Card>

        <Card
          title="Simulation Comparison & Drivers"
          subtitle="Qualitative before-vs-after comparison stored in MongoDB"
        >
          {latestSimulation ? (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-3 gap-3 rounded-lg border border-slate-800 bg-[#111827] p-4 text-center">
                <div>
                  <div className="text-slate-400">Baseline</div>
                  <div className="mt-1 text-xl font-bold text-slate-100">
                    {latestSimulation.baseline_score}
                  </div>
                  <div className="text-slate-400">
                    {latestSimulation.baseline_level}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">Simulated</div>
                  <div className="mt-1 text-xl font-bold text-emerald-400">
                    {latestSimulation.simulated_score}
                  </div>
                  <div className="text-emerald-300">
                    {latestSimulation.simulated_level}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">Risk Reduction</div>
                  <div className="mt-1 text-xl font-bold text-cyan-300">
                    -{latestSimulation.risk_reduction_points} pts
                  </div>
                  <div className="text-slate-400">
                    {latestSimulation.remediated_findings_count} fix(es)
                  </div>
                </div>
              </div>
              <p className="text-slate-300">{latestSimulation.simulation_notes}</p>
            </div>
          ) : (
            <div className="space-y-4 text-xs text-slate-300">
              <HorizontalBarChart
                items={[
                  { label: 'Overall Qualitative Impact', value: impact?.overall_impact_score ?? 0 },
                  { label: 'Active Findings Count (scaled)', value: Math.min(100, (impact?.active_findings_count ?? 0) * 15), displayValue: `${impact?.active_findings_count ?? 0} finding(s)` },
                  { label: 'Shadow Asset Exposure (scaled)', value: Math.min(100, (impact?.shadow_assets_count ?? 0) * 20), displayValue: `${impact?.shadow_assets_count ?? 0} shadow(s)` },
                ]}
              />
              <div className="font-semibold text-slate-100">Key Risk Drivers</div>
              <ul className="list-disc space-y-1 pl-4 text-slate-400">
                {(impact?.key_risk_drivers || []).map((drv) => (
                  <li key={drv}>{drv}</li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      </div>

      {/* Three Scenario Levels + Assumptions */}
      {(latestSimulation?.scenario_levels || impact?.scenario_levels)?.length > 0 && (
        <Card
          title="Three Impact Scenario Levels (Illustrative)"
          subtitle={(latestSimulation?.illustrative_disclaimer || impact?.illustrative_disclaimer)}
        >
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {(latestSimulation?.scenario_levels || impact?.scenario_levels).map((sc) => (
              <div
                key={sc.scenario_level}
                className="space-y-2 rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">{sc.scenario_level}</span>
                  <StatusBadge
                    variant={
                      sc.scenario_level.startsWith('High')
                        ? 'critical'
                        : sc.scenario_level.startsWith('Moderate')
                          ? 'medium'
                          : 'low'
                    }
                    size="sm"
                  >
                    {sc.estimated_downtime_hours}
                  </StatusBadge>
                </div>
                <div className="font-medium text-cyan-300">{sc.illustrative_financial_exposure}</div>
                <p className="text-slate-300"><strong>Operational:</strong> {sc.operational_impact}</p>
                <p className="text-slate-400"><strong>Customer:</strong> {sc.customer_impact}</p>
                <p className="text-slate-400"><strong>Reputation:</strong> {sc.reputation_impact}</p>
                <p className="text-slate-400"><strong>Regulatory:</strong> {sc.regulatory_considerations}</p>
                <p className="text-emerald-300"><strong>Preventive Action:</strong> {sc.recommended_preventive_action}</p>
              </div>
            ))}
          </div>
          {(latestSimulation?.methodology_and_assumptions || impact?.methodology_and_assumptions)?.length > 0 && (
            <div className="mt-4 rounded-lg border border-slate-800 bg-[#0B1120] p-3 text-[11px] text-slate-400">
              <div className="mb-1 font-semibold text-slate-200">Calculation Methodology & Assumptions</div>
              <ul className="list-disc space-y-0.5 pl-4">
                {(latestSimulation?.methodology_and_assumptions || impact?.methodology_and_assumptions).map((a) => (
                  <li key={a}>{a}</li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      )}

      <Card title="Saved Simulation History">
        <Table
          columns={[
            { key: 'scenario_name', header: 'Scenario' },
            {
              key: 'baseline_score',
              header: 'Before → After',
              render: (_, row) => (
                <span className="text-xs text-slate-200">
                  {row.baseline_score} ({row.baseline_level}) →{' '}
                  {row.simulated_score} ({row.simulated_level})
                </span>
              ),
            },
            {
              key: 'risk_reduction_points',
              header: 'Delta',
              render: (pts) => (
                <StatusBadge variant={pts > 0 ? 'low' : 'neutral'} size="sm">
                  -{pts} pts
                </StatusBadge>
              ),
            },
            {
              key: 'created_at',
              header: 'Saved At',
              align: 'right',
              render: (ts) => (
                <span className="text-xs text-slate-400">
                  {ts ? new Date(ts).toLocaleString() : '—'}
                </span>
              ),
            },
          ]}
          data={history}
          emptyState={{
            icon: TrendingUp,
            title: 'No saved simulations yet',
            description:
              'Run an impact simulation above to store a scenario snapshot.',
          }}
        />
      </Card>
    </div>
  );
}
