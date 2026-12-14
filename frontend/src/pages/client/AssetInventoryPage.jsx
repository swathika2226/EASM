import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Edit3,
  Eye,
  Plus,
  Search,
  Server,
  Trash2,
  Upload,
} from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import AssetDetailsModal from '../../components/client/AssetDetailsModal';
import AssetFormModal from '../../components/client/AssetFormModal';
import CsvImportModal from '../../components/client/CsvImportModal';
import {
  Button,
  Card,
  ConfirmDialog,
  LoadingState,
  StatusBadge,
  Table,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import {
  ASSET_TYPES,
  IMPORTANCE_LEVELS,
} from '../../services/clientWorkspaceService';

const IMPORTANCE_BADGE_MAP = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
};

export default function AssetInventoryPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    businessProfile,
    assets,
    isLoading,
    workspaceError,
    createAsset,
    updateAsset,
    deleteAsset,
    importAssets,
  } = useClientWorkspace();

  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState('All');
  const [importanceFilter, setImportanceFilter] = useState('All');

  const [formModalOpen, setFormModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState(null);
  const [viewingAsset, setViewingAsset] = useState(null);
  const [assetToDelete, setAssetToDelete] = useState(null);
  const [csvModalOpen, setCsvModalOpen] = useState(false);
  const [feedback, setFeedback] = useState(null);

  // Support quick actions from Client Dashboard (?action=add or ?action=import)
  useEffect(() => {
    const action = searchParams.get('action');
    if (action === 'add') {
      setEditingAsset(null);
      setFormModalOpen(true);
      setSearchParams({}, { replace: true });
    } else if (action === 'import') {
      setCsvModalOpen(true);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams]);

  const filteredAssets = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return assets.filter((asset) => {
      if (typeFilter !== 'All' && asset.type !== typeFilter) return false;
      if (importanceFilter !== 'All' && asset.importance !== importanceFilter) {
        return false;
      }
      if (!query) return true;
      return (
        asset.value.toLowerCase().includes(query) ||
        asset.businessPurpose.toLowerCase().includes(query) ||
        (asset.description || '').toLowerCase().includes(query)
      );
    });
  }, [assets, searchQuery, typeFilter, importanceFilter]);

  const handleSaveAsset = async (formData) => {
    if (editingAsset) {
      await updateAsset(editingAsset.id, formData);
      setFeedback({
        type: 'success',
        message: `Updated asset "${formData.value.trim()}".`,
      });
    } else {
      await createAsset(formData);
      setFeedback({
        type: 'success',
        message: `Added "${formData.value.trim()}" to client-provided asset inventory.`,
      });
    }
  };

  const handleConfirmDelete = async () => {
    if (!assetToDelete) return;
    await deleteAsset(assetToDelete.id);
    setFeedback({
      type: 'success',
      message: `Deleted asset "${assetToDelete.value}".`,
    });
    if (viewingAsset?.id === assetToDelete.id) {
      setViewingAsset(null);
    }
    setAssetToDelete(null);
  };

  const handleImportCsv = async (validRows) => {
    await importAssets(validRows);
    setFeedback({
      type: 'success',
      message: `Imported ${validRows.length} client-provided asset${
        validRows.length === 1 ? '' : 's'
      } from CSV.`,
    });
  };

  const columns = [
    {
      key: 'value',
      header: 'Asset Name / Value',
      render: (value, row) => (
        <div className="min-w-0">
          <div className="font-medium text-slate-100">{value}</div>
          <div className="mt-0.5 text-xs text-slate-400 truncate max-w-xs">
            {row.businessPurpose}
          </div>
        </div>
      ),
    },
    {
      key: 'type',
      header: 'Type',
      render: (type) => (
        <StatusBadge variant="info" size="sm">
          {type}
        </StatusBadge>
      ),
    },
    {
      key: 'importance',
      header: 'Importance',
      render: (importance) => (
        <StatusBadge
          variant={IMPORTANCE_BADGE_MAP[importance] || 'neutral'}
          size="sm"
          dot
        >
          {importance}
        </StatusBadge>
      ),
    },
    {
      key: 'ownershipStatus',
      header: 'Authorization',
      render: (status) => (
        <span className="text-xs text-slate-300">{status}</span>
      ),
    },
    {
      key: 'source',
      header: 'Source',
      render: (src) => (
        <StatusBadge variant={src === 'demo_synthetic' ? 'medium' : 'accent'} size="sm">
          {src === 'demo_synthetic' ? 'DEMO DATA' : 'Client-Provided'}
        </StatusBadge>
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (_, row) => (
        <div className="inline-flex items-center justify-end gap-1">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setViewingAsset(row)}
            aria-label={`View details for ${row.value}`}
            title="View details"
          >
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setEditingAsset(row);
              setFormModalOpen(true);
            }}
            aria-label={`Edit ${row.value}`}
            title="Edit asset"
          >
            <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setAssetToDelete(row)}
            aria-label={`Delete ${row.value}`}
            title="Delete asset"
            className="text-red-400 hover:bg-red-500/10 hover:text-red-300"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        </div>
      ),
    },
  ];

  if (isLoading) {
    return (
      <LoadingState
        title="Loading Asset Inventory…"
        description="Retrieving saved client-provided assets."
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* Header & Source Distinction */}
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold tracking-tight text-slate-100">
                Authorized Asset Inventory
              </h2>
              <StatusBadge variant="accent" size="sm" dot>
                Client-Provided: {assets.length}
              </StatusBadge>
              <StatusBadge variant={businessProfile?.isDemo ? 'medium' : 'neutral'} size="sm">
                {businessProfile?.isDemo ? 'DEMO DATA Workspace' : 'Discovery Managed Separately'}
              </StatusBadge>
            </div>
            <p className="text-sm text-slate-400">
              Manage internet-facing assets explicitly provided and authorized
              by your business. Automated external discovery remains separate
              and will populate in a later phase.
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-3">
            <Button
              variant="outline"
              leftIcon={Upload}
              onClick={() => setCsvModalOpen(true)}
            >
              Import CSV
            </Button>
            <Button
              variant="primary"
              leftIcon={Plus}
              onClick={() => {
                setEditingAsset(null);
                setFormModalOpen(true);
              }}
            >
              Add Asset
            </Button>
          </div>
        </div>
      </Card>

      {workspaceError && (
        <AuthAlert
          type="info"
          title="Backend Sync Notice"
          message={workspaceError}
        />
      )}

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      {/* Search & Filter Controls */}
      <Card>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <div className="relative md:col-span-6">
            <Search
              className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by asset name, business purpose, or description…"
              aria-label="Search assets"
              className="block w-full rounded-lg border border-slate-700/90 bg-[#111827] py-2.5 pr-3.5 pl-10 text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#3B82F6] focus:outline-none focus:ring-2 focus:ring-[#3B82F6]/30"
            />
          </div>

          <div className="md:col-span-3">
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              aria-label="Filter by asset type"
              className="block w-full rounded-lg border border-slate-700/90 bg-[#111827] px-3.5 py-2.5 text-sm text-slate-100 focus:border-[#3B82F6] focus:outline-none focus:ring-2 focus:ring-[#3B82F6]/30"
            >
              <option value="All">All Asset Types</option>
              {ASSET_TYPES.map((type) => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3">
            <select
              value={importanceFilter}
              onChange={(e) => setImportanceFilter(e.target.value)}
              aria-label="Filter by importance"
              className="block w-full rounded-lg border border-slate-700/90 bg-[#111827] px-3.5 py-2.5 text-sm text-slate-100 focus:border-[#3B82F6] focus:outline-none focus:ring-2 focus:ring-[#3B82F6]/30"
            >
              <option value="All">All Importance Levels</option>
              {IMPORTANCE_LEVELS.map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
            </select>
          </div>
        </div>
      </Card>

      {/* Asset Table */}
      <Table
        columns={columns}
        data={filteredAssets}
        emptyState={
          assets.length === 0
            ? {
                icon: Server,
                title: 'No client-provided assets yet',
                description:
                  'Add your authorized domains, subdomains, IPs, websites, API endpoints, or servers manually or via CSV import.',
                action: {
                  label: 'Add First Asset',
                  variant: 'primary',
                  icon: Plus,
                  onClick: () => {
                    setEditingAsset(null);
                    setFormModalOpen(true);
                  },
                },
                secondaryAction: {
                  label: 'Import CSV',
                  variant: 'outline',
                  icon: Upload,
                  onClick: () => setCsvModalOpen(true),
                },
              }
            : {
                icon: Search,
                title: 'No assets match your filters',
                description:
                  'Try adjusting your search query, asset type, or importance filter.',
                action: {
                  label: 'Reset Filters',
                  variant: 'outline',
                  onClick: () => {
                    setSearchQuery('');
                    setTypeFilter('All');
                    setImportanceFilter('All');
                  },
                },
              }
        }
      />

      <AssetFormModal
        isOpen={formModalOpen}
        onClose={() => {
          setFormModalOpen(false);
          setEditingAsset(null);
        }}
        initialAsset={editingAsset}
        onSubmit={handleSaveAsset}
      />

      <AssetDetailsModal
        asset={viewingAsset}
        onClose={() => setViewingAsset(null)}
        onEdit={(asset) => {
          setViewingAsset(null);
          setEditingAsset(asset);
          setFormModalOpen(true);
        }}
        onDelete={(asset) => setAssetToDelete(asset)}
      />

      <CsvImportModal
        isOpen={csvModalOpen}
        onClose={() => setCsvModalOpen(false)}
        existingAssets={assets}
        onImportValidRows={handleImportCsv}
      />

      <ConfirmDialog
        isOpen={Boolean(assetToDelete)}
        onClose={() => setAssetToDelete(null)}
        onConfirm={handleConfirmDelete}
        title="Delete Authorized Asset"
        description={
          assetToDelete
            ? `Are you sure you want to delete "${assetToDelete.value}" (${assetToDelete.type}) from your asset inventory?`
            : ''
        }
        confirmLabel="Delete Asset"
      />
    </div>
  );
}
