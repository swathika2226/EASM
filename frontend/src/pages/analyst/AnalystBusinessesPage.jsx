import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Eye, FolderKanban, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  LoadingState,
  Modal,
  StatusBadge,
  Table,
} from '../../components/ui';
import { apiClient } from '../../services/apiClient';

export default function AnalystBusinessesPage() {
  const navigate = useNavigate();
  const [businesses, setBusinesses] = useState([]);
  const [selectedBiz, setSelectedBiz] = useState(null);
  const [domains, setDomains] = useState([]);
  const [assets, setAssets] = useState([]);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isDetailLoading, setIsDetailLoading] = useState(false);

  const loadBusinesses = useCallback(async () => {
    setIsLoading(true);
    try {
      const data = await apiClient.get('/businesses');
      setBusinesses(Array.isArray(data) ? data : []);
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
    loadBusinesses();
  }, [loadBusinesses]);

  const inspectBusiness = async (biz) => {
    setSelectedBiz(biz);
    setIsDetailLoading(true);
    try {
      const [doms, ast] = await Promise.all([
        apiClient.get(`/domains/business/${biz.id}`),
        apiClient.get(`/assets/business/${biz.id}?page_size=50`),
      ]);
      setDomains(Array.isArray(doms) ? doms : []);
      setAssets(Array.isArray(ast?.items) ? ast.items : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to inspect business scope.',
      });
    } finally {
      setIsDetailLoading(false);
    }
  };

  if (isLoading) {
    return (
      <LoadingState
        title="Loading Assigned Businesses…"
        description="Fetching organizations assigned to your Security Analyst queue."
      />
    );
  }

  const columns = [
    { key: 'business_name', header: 'Business' },
    { key: 'primary_domain', header: 'Primary Domain' },
    { key: 'industry', header: 'Industry' },
    { key: 'business_size', header: 'Size' },
    {
      key: 'id',
      header: 'Inspect',
      align: 'right',
      render: (_, row) => (
        <Button
          variant="outline"
          size="sm"
          leftIcon={Eye}
          onClick={() => inspectBusiness(row)}
        >
          View Scope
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
              Assigned Client Businesses
            </h2>
            <p className="text-sm text-slate-400">
              Only client organizations explicitly assigned by an Administrator
              appear in your Security Analyst workspace.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            leftIcon={RefreshCw}
            onClick={loadBusinesses}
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
          icon: FolderKanban,
          title: 'No businesses assigned',
          description:
            'Ask an Administrator to assign client organizations to your analyst account.',
        }}
      />

      <Modal
        isOpen={Boolean(selectedBiz)}
        onClose={() => setSelectedBiz(null)}
        title={selectedBiz?.business_name || 'Business Scope'}
        subtitle={selectedBiz?.primary_domain || ''}
        size="lg"
        footer={
          selectedBiz && (
            <>
              <Button variant="outline" onClick={() => setSelectedBiz(null)}>
                Close
              </Button>
              <Button
                variant="outline"
                onClick={() => navigate('/analyst/asset-review')}
              >
                Asset Review
              </Button>
              <Button
                variant="primary"
                onClick={() => navigate('/analyst/finding-validation')}
              >
                Finding Validation
              </Button>
            </>
          )
        }
      >
        {isDetailLoading ? (
          <LoadingState title="Loading domains & assets…" />
        ) : (
          selectedBiz && (
            <div className="space-y-4 text-xs">
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-3 text-slate-300">
                <div>
                  IT Availability: {selectedBiz.IT_team_availability} |
                  Downtime Sensitivity: {selectedBiz.downtime_sensitivity || 'Medium'}
                </div>
                <div className="mt-1 text-slate-400">
                  Services: {(selectedBiz.important_services || []).join(', ')}
                </div>
              </div>
              <div>
                <div className="mb-1.5 font-semibold text-slate-200">
                  Registered Domains ({domains.length})
                </div>
                <div className="flex flex-wrap gap-2">
                  {domains.map((d) => (
                    <StatusBadge
                      key={d.id}
                      variant={
                        d.verification_status === 'verified' ? 'low' : 'medium'
                      }
                      size="sm"
                    >
                      {d.domain_name} ({d.verification_status})
                    </StatusBadge>
                  ))}
                </div>
              </div>
              <div>
                <div className="mb-1.5 font-semibold text-slate-200">
                  Registered Assets ({assets.length})
                </div>
                <div className="max-h-40 space-y-1 overflow-y-auto text-slate-400">
                  {assets.map((a) => (
                    <div key={a.id}>
                      {a.asset_name} ({a.asset_type} — {a.importance})
                    </div>
                  ))}
                  {assets.length === 0 && <div>No client-registered assets yet.</div>}
                </div>
              </div>
            </div>
          )
        )}
      </Modal>
    </div>
  );
}
