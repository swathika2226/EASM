import { useCallback, useEffect, useState } from 'react';
import { Download, FilePlus2, FileText, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  InputField,
  LoadingState,
  SelectField,
  StatusBadge,
  Table,
} from '../../components/ui';
import { useOptionalClientWorkspace } from '../../context/ClientWorkspaceContext';
import { apiClient } from '../../services/apiClient';
import { intelligenceService } from '../../services/intelligenceService';

const REPORT_TYPES = [
  { value: 'executive', label: 'Executive Security Summary Report' },
  { value: 'technical', label: 'Technical Vulnerability Assessment Report' },
  { value: 'remediation', label: 'Remediation Progress Report' },
  { value: 'asset_exposure', label: 'Asset & Shadow Exposure Report' },
];

export default function ReportsPage() {
  const clientWorkspace = useOptionalClientWorkspace();
  const workspaceBusinessId = clientWorkspace?.businessId || '';

  const [businesses, setBusinesses] = useState([]);
  const [selectedBusinessId, setSelectedBusinessId] = useState(workspaceBusinessId);
  const [reportType, setReportType] = useState('executive');
  const [customTitle, setCustomTitle] = useState('');
  const [reports, setReports] = useState([]);
  const [execSummary, setExecSummary] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isGenerating, setIsGenerating] = useState(false);
  const [downloadingId, setDownloadingId] = useState('');

  useEffect(() => {
    if (workspaceBusinessId) {
      setSelectedBusinessId(workspaceBusinessId);
      setFeedback(null);
    }
  }, [workspaceBusinessId]);

  const loadBusinessesAndReports = useCallback(async () => {
    setIsLoading(true);
    try {
      const targetBizId = workspaceBusinessId || selectedBusinessId || '';
      const [bizList, reportList] = await Promise.all([
        apiClient.get('/businesses'),
        intelligenceService.listReports(targetBizId || undefined),
      ]);
      const normalizedBiz = Array.isArray(bizList) ? bizList : [];
      setBusinesses(normalizedBiz);
      if (normalizedBiz.length > 0 && !targetBizId) {
        setSelectedBusinessId(normalizedBiz[0].id);
      }
      setReports(Array.isArray(reportList) ? reportList : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load reports.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [workspaceBusinessId, selectedBusinessId]);

  useEffect(() => {
    loadBusinessesAndReports();
  }, [loadBusinessesAndReports]);

  useEffect(() => {
    if (!selectedBusinessId) {
      setExecSummary(null);
      return;
    }
    intelligenceService
      .getExecutiveSummary(selectedBusinessId)
      .then((data) => setExecSummary(data))
      .catch(() => setExecSummary(null));
  }, [selectedBusinessId]);

  const handleGenerate = async (e) => {
    e.preventDefault();
    if (!selectedBusinessId) return;
    setIsGenerating(true);
    setFeedback(null);
    try {
      const created = await intelligenceService.generateReport({
        business_id: selectedBusinessId,
        report_type: reportType,
        custom_title: customTitle.trim() || undefined,
        include_remediated: true,
      });
      setFeedback({
        type: 'success',
        message: `Generated PDF report "${created.title}" (${Math.max(1, Math.round(created.file_size_bytes / 1024))} KB).`,
      });
      setCustomTitle('');
      const refreshed = await intelligenceService.listReports(selectedBusinessId || undefined);
      setReports(Array.isArray(refreshed) ? refreshed : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to generate PDF report.',
      });
    } finally {
      setIsGenerating(false);
    }
  };

  const handleDownload = async (report) => {
    setDownloadingId(report.id);
    setFeedback(null);
    try {
      await intelligenceService.downloadReportPdf(report.id, report.file_name);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to download PDF report.',
      });
    } finally {
      setDownloadingId('');
    }
  };

  if (isLoading) {
    return (
      <LoadingState
        title="Loading Security Reports…"
        description="Checking authorized organizations and generated PDF archives."
      />
    );
  }

  if (businesses.length === 0) {
    return (
      <EmptyState
        icon={FileText}
        title="No accessible businesses found"
        description="Create or get assigned to a business workspace before generating ReportLab PDF reports."
      />
    );
  }

  const columns = [
    { key: 'title', header: 'Report Title' },
    { key: 'business_name', header: 'Organization' },
    {
      key: 'report_type',
      header: 'Type',
      render: (t) => (
        <StatusBadge variant="info" size="sm">
          {t.replace('_', ' ')}
        </StatusBadge>
      ),
    },
    {
      key: 'file_size_bytes',
      header: 'PDF Size',
      render: (bytes) => (
        <span className="text-xs text-slate-300">
          {Math.max(1, Math.round((bytes || 0) / 1024))} KB
        </span>
      ),
    },
    {
      key: 'generated_at',
      header: 'Generated',
      render: (ts) => (
        <span className="text-xs text-slate-400">
          {ts ? new Date(ts).toLocaleString() : '—'}
        </span>
      ),
    },
    {
      key: 'id',
      header: 'Download',
      align: 'right',
      render: (_, row) => (
        <Button
          variant="primary"
          size="sm"
          leftIcon={Download}
          isLoading={downloadingId === row.id}
          onClick={() => handleDownload(row)}
        >
          PDF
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
              PDF Security Reports (ReportLab)
            </h2>
            <p className="text-sm text-slate-400">
              Generate real executive, technical, remediation, or asset exposure
              PDFs strictly from verified database records.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadBusinessesAndReports}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      {execSummary && (
        <Card
          title="Automated Executive Summary"
          subtitle={`${execSummary.overall_security_status} — Posture Score: ${execSummary.posture_score}/100`}
        >
          <div className="grid grid-cols-1 gap-4 text-xs text-slate-300 md:grid-cols-2">
            <div className="space-y-1.5">
              <p className="text-slate-200">{execSummary.business_impact_summary}</p>
              <p className="text-slate-400">{execSummary.comparison_with_previous}</p>
              <div className="pt-1 text-slate-400">
                Discovered: {execSummary.total_assets_discovered} | Approved: {execSummary.approved_inventory_count} | Shadow: {execSummary.shadow_assets_identified} | Findings: {execSummary.total_security_findings}
              </div>
            </div>
            <div>
              <div className="mb-1 font-semibold text-slate-100">Top 5 Recommended Actions</div>
              <ul className="list-disc space-y-0.5 pl-4 text-slate-300">
                {(execSummary.top_five_actions || []).map((act) => (
                  <li key={act}>{act}</li>
                ))}
              </ul>
            </div>
          </div>
        </Card>
      )}

      <Card title="Generate New PDF Report">
        <form
          onSubmit={handleGenerate}
          className="grid grid-cols-1 gap-4 md:grid-cols-3"
        >
          <SelectField
            id="report-business"
            label="Target Organization"
            value={selectedBusinessId}
            onChange={(e) => setSelectedBusinessId(e.target.value)}
            options={businesses.map((b) => ({
              value: b.id,
              label: `${b.business_name} (${b.primary_domain})`,
            }))}
          />
          <SelectField
            id="report-type"
            label="Report Format"
            value={reportType}
            onChange={(e) => setReportType(e.target.value)}
            options={REPORT_TYPES}
          />
          <InputField
            id="report-custom-title"
            label="Custom Title (Optional)"
            value={customTitle}
            onChange={(e) => setCustomTitle(e.target.value)}
            placeholder="Default title based on report type"
          />
          <div className="md:col-span-3">
            <Button
              type="submit"
              variant="primary"
              leftIcon={FilePlus2}
              isLoading={isGenerating}
            >
              Generate PDF Report
            </Button>
          </div>
        </form>
      </Card>

      <Table
        columns={columns}
        data={reports}
        emptyState={{
          icon: FileText,
          title: 'No generated reports yet',
          description:
            'Use the generator above to compile a structured PDF report from live SentinelScope data.',
        }}
      />
    </div>
  );
}
