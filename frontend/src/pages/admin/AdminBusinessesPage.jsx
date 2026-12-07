import { useCallback, useEffect, useState } from 'react';
import { Building2, RefreshCw, UserCheck } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  LoadingState,
  Modal,
  StatusBadge,
  Table,
} from '../../components/ui';
import { intelligenceService } from '../../services/intelligenceService';

export default function AdminBusinessesPage() {
  const [businesses, setBusinesses] = useState([]);
  const [analysts, setAnalysts] = useState([]);
  const [selectedBiz, setSelectedBiz] = useState(null);
  const [selectedAnalystIds, setSelectedAnalystIds] = useState([]);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);

  const loadData = useCallback(async () => {
    setIsLoading(true);
    try {
      const [bizList, analystList] = await Promise.all([
        intelligenceService.listAdminBusinesses(),
        intelligenceService.listAdminAnalysts(),
      ]);
      setBusinesses(Array.isArray(bizList) ? bizList : []);
      setAnalysts(Array.isArray(analystList) ? analystList : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load businesses.',
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const openAssignModal = (biz) => {
    setSelectedBiz(biz);
    setSelectedAnalystIds(
      Array.isArray(biz.assigned_analyst_ids) ? biz.assigned_analyst_ids : []
    );
  };

  const toggleAnalyst = (id) => {
    setSelectedAnalystIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const saveAssignment = async () => {
    if (!selectedBiz) return;
    setIsSaving(true);
    setFeedback(null);
    try {
      await intelligenceService.assignBusinessAnalysts(
        selectedBiz.id,
        selectedAnalystIds
      );
      setFeedback({
        type: 'success',
        message: `Updated analyst assignments for "${selectedBiz.business_name}".`,
      });
      setSelectedBiz(null);
      await loadData();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to save analyst assignments.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  if (isLoading && businesses.length === 0) {
    return (
      <LoadingState
        title="Loading Business Directory…"
        description="Fetching registered client organizations and analyst assignments."
      />
    );
  }

  const columns = [
    { key: 'business_name', header: 'Business Name' },
    { key: 'primary_domain', header: 'Primary Domain' },
    { key: 'industry', header: 'Industry' },
    {
      key: 'assigned_analyst_ids',
      header: 'Assigned Analysts',
      render: (ids) => (
        <StatusBadge variant={ids?.length ? 'low' : 'neutral'} size="sm">
          {ids?.length || 0} assigned
        </StatusBadge>
      ),
    },
    {
      key: 'id',
      header: 'Assignment',
      align: 'right',
      render: (_, row) => (
        <Button
          variant="outline"
          size="sm"
          leftIcon={UserCheck}
          onClick={() => openAssignModal(row)}
        >
          Assign Analysts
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
              Business Management & Analyst Assignment
            </h2>
            <p className="text-sm text-slate-400">
              Inspect client organizations and assign Security Analysts to
              governed workspaces.
            </p>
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

      <Table
        columns={columns}
        data={businesses}
        emptyState={{
          icon: Building2,
          title: 'No registered client businesses',
          description:
            'Businesses appear here once clients onboard their organization profile.',
        }}
      />

      <Modal
        isOpen={Boolean(selectedBiz)}
        onClose={() => setSelectedBiz(null)}
        title={`Assign Analysts — ${selectedBiz?.business_name || ''}`}
        subtitle={selectedBiz?.primary_domain || ''}
        footer={
          selectedBiz && (
            <>
              <Button
                variant="outline"
                onClick={() => setSelectedBiz(null)}
                disabled={isSaving}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                isLoading={isSaving}
                onClick={saveAssignment}
              >
                Save Assignments
              </Button>
            </>
          )
        }
      >
        <div className="space-y-2 text-xs">
          {analysts.length === 0 ? (
            <p className="text-slate-400">
              No analyst accounts exist yet. Create an analyst in User
              Management first.
            </p>
          ) : (
            analysts.map((analyst) => (
              <label
                key={analyst.id}
                className="flex cursor-pointer items-center justify-between rounded-lg border border-slate-800 bg-[#111827] px-3 py-2.5"
              >
                <div>
                  <div className="font-medium text-slate-100">
                    {analyst.name}
                  </div>
                  <div className="text-slate-400">{analyst.email}</div>
                </div>
                <input
                  type="checkbox"
                  checked={selectedAnalystIds.includes(analyst.id)}
                  onChange={() => toggleAnalyst(analyst.id)}
                />
              </label>
            ))
          )}
        </div>
      </Modal>
    </div>
  );
}
