import { Edit3, Trash2 } from 'lucide-react';
import { Button, Modal, StatusBadge } from '../ui';

const IMPORTANCE_BADGE_MAP = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
};

export default function AssetDetailsModal({
  asset,
  onClose,
  onEdit,
  onDelete,
}) {
  return (
    <Modal
      isOpen={Boolean(asset)}
      onClose={onClose}
      title="Asset Details"
      subtitle="Client-provided authorized external asset record"
      size="md"
      footer={
        asset && (
          <>
            <Button
              variant="ghost"
              leftIcon={Trash2}
              onClick={() => onDelete(asset)}
              className="mr-auto text-red-400 hover:bg-red-500/10 hover:text-red-300"
            >
              Delete
            </Button>
            <Button variant="outline" onClick={onClose}>
              Close
            </Button>
            <Button
              variant="primary"
              leftIcon={Edit3}
              onClick={() => onEdit(asset)}
            >
              Edit Asset
            </Button>
          </>
        )
      }
    >
      {asset && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="break-all text-base font-semibold text-slate-100">
                {asset.value}
              </span>
              <StatusBadge
                variant={IMPORTANCE_BADGE_MAP[asset.importance] || 'neutral'}
                dot
              >
                {asset.importance}
              </StatusBadge>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <StatusBadge variant="info" size="sm">
                {asset.type}
              </StatusBadge>
              <StatusBadge variant="accent" size="sm">
                Client-Provided
              </StatusBadge>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <DetailItem label="Business Purpose" value={asset.businessPurpose} />
            <DetailItem
              label="Authorization Status"
              value={asset.ownershipStatus}
            />
            <DetailItem
              label="Created"
              value={
                asset.createdAt
                  ? new Date(asset.createdAt).toLocaleString()
                  : '—'
              }
            />
            <DetailItem
              label="Last Updated"
              value={
                asset.updatedAt
                  ? new Date(asset.updatedAt).toLocaleString()
                  : '—'
              }
            />
          </div>

          <DetailItem
            label="Description"
            value={asset.description || 'No description provided.'}
          />
        </div>
      )}
    </Modal>
  );
}

function DetailItem({ label, value }) {
  return (
    <div className="rounded-lg border border-slate-800/80 bg-[#111827]/60 px-3.5 py-2.5">
      <div className="text-[11px] font-medium uppercase tracking-wide text-slate-400">
        {label}
      </div>
      <div className="mt-1 text-xs leading-relaxed text-slate-200">{value}</div>
    </div>
  );
}
