import { useCallback, useEffect, useState } from 'react';
import { Camera, GitCompare, RefreshCw } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  LoadingState,
  StatCard,
  StatusBadge,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

export default function ChangeDetectionPage() {
  const { businessId, businessProfile } = useClientWorkspace();
  const [diff, setDiff] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSnapshotting, setIsSnapshotting] = useState(false);

  const loadDiff = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const data = await intelligenceService.getAttackSurfaceDiff(businessId);
      setDiff(data);
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to load change detection diff.' });
    } finally {
      setIsLoading(false);
    }
  }, [businessId]);

  useEffect(() => {
    loadDiff();
  }, [loadDiff]);

  const handleCaptureSnapshot = async () => {
    if (!businessId) return;
    setIsSnapshotting(true);
    try {
      await intelligenceService.captureAttackSurfaceSnapshot(businessId);
      setFeedback({ type: 'success', message: 'Captured new attack surface snapshot.' });
      await loadDiff();
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to capture snapshot.' });
    } finally {
      setIsSnapshotting(false);
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={GitCompare}
        title="Business profile required"
        description="Configure your Business Profile first to compare attack surface assessments."
      />
    );
  }

  if (isLoading && !diff) {
    return <LoadingState title="Comparing Attack Surface Snapshots…" description="Detecting new assets, ports, DNS/SSL changes, and resolved findings." />;
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Attack Surface Change Detection — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              {diff?.has_previous_snapshot
                ? `Comparing current state against prior snapshot (${new Date(diff.previous_snapshot_at).toLocaleString()}).`
                : 'Baseline snapshot recorded. Capture another snapshot after scans or changes to compare deltas.'}
            </p>
          </div>
          <div className="flex gap-2">
            <Button variant="primary" size="sm" leftIcon={Camera} isLoading={isSnapshotting} onClick={handleCaptureSnapshot}>
              Capture Snapshot
            </Button>
            <Button variant="outline" size="sm" leftIcon={RefreshCw} onClick={loadDiff}>
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {feedback && <AuthAlert type={feedback.type} message={feedback.message} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="New Assets" value={diff?.newly_discovered_assets?.length ?? 0} icon={GitCompare} />
        <StatCard label="Removed Assets" value={diff?.removed_assets?.length ?? 0} icon={GitCompare} />
        <StatCard label="New Findings" value={diff?.new_security_findings?.length ?? 0} icon={GitCompare} />
        <StatCard
          label="Posture Score Delta"
          value={`${diff?.risk_score_change >= 0 ? '+' : ''}${diff?.risk_score_change ?? 0}`}
          helperText={`Current: ${diff?.current_posture_score ?? 0}/100`}
          icon={GitCompare}
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card title="Detected Surface Deltas">
          <div className="space-y-3 text-xs text-slate-300">
            <div>
              <strong className="text-slate-100">Newly Discovered Assets:</strong>{' '}
              {diff?.newly_discovered_assets?.length ? diff.newly_discovered_assets.join(', ') : 'None'}
            </div>
            <div>
              <strong className="text-slate-100">Removed Assets:</strong>{' '}
              {diff?.removed_assets?.length ? diff.removed_assets.join(', ') : 'None'}
            </div>
            <div>
              <strong className="text-slate-100">Newly Exposed Ports:</strong>{' '}
              {diff?.newly_exposed_ports?.length
                ? diff.newly_exposed_ports.map((p) => `${p.hostname}:${p.port}`).join(', ')
                : 'None'}
            </div>
            <div>
              <strong className="text-slate-100">DNS Changes:</strong>{' '}
              {diff?.dns_changes?.length
                ? diff.dns_changes.map((c) => `${c.hostname} (${c.previous_ips.join(',')} -> ${c.current_ips.join(',')})`).join('; ')
                : 'None'}
            </div>
            <div>
              <strong className="text-slate-100">SSL Changes:</strong>{' '}
              {diff?.ssl_changes?.length
                ? diff.ssl_changes.map((c) => `${c.hostname} (${c.previous_status} -> ${c.current_status})`).join('; ')
                : 'None'}
            </div>
            <div>
              <strong className="text-slate-100">Resolved Findings:</strong>{' '}
              {diff?.resolved_security_findings?.length
                ? diff.resolved_security_findings.map((f) => f.title).join(', ')
                : 'None'}
            </div>
          </div>
        </Card>

        <Card title="Attack Surface Change Timeline">
          {diff?.change_timeline?.length ? (
            <div className="max-h-80 space-y-2.5 overflow-y-auto pr-1">
              {diff.change_timeline.map((evt) => (
                <div key={evt.id} className="rounded-lg border border-slate-800 bg-[#111827] p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100">{evt.title}</span>
                    <StatusBadge variant="info" size="sm">{evt.severity}</StatusBadge>
                  </div>
                  <p className="mt-1 text-slate-400">{evt.description}</p>
                  <div className="mt-1 text-[11px] text-slate-500">
                    {new Date(evt.timestamp).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-400">No timeline events recorded yet.</p>
          )}
        </Card>
      </div>
    </div>
  );
}
