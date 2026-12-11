import { useCallback, useEffect, useState } from 'react';
import { Network, RefreshCw } from 'lucide-react';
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

const NODE_COLORS = {
  business: { fill: '#1E3A8A', stroke: '#3B82F6', text: '#EFF6FF' },
  domain: { fill: '#0E7490', stroke: '#06B6D4', text: '#ECFEFF' },
  verified_asset: { fill: '#065F46', stroke: '#10B981', text: '#ECFDF5' },
  shadow_asset: { fill: '#92400E', stroke: '#F59E0B', text: '#FFFBEB' },
  finding: { fill: '#7F1D1D', stroke: '#EF4444', text: '#FEF2F2' },
};

export default function AttackSurfaceMapPage() {
  const { businessId, businessProfile } = useClientWorkspace();
  const [graph, setGraph] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadMap = useCallback(async () => {
    if (!businessId) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    try {
      const data = await intelligenceService.getAttackSurfaceMap(businessId);
      setGraph(data);
    } catch (err) {
      setFeedback({ type: 'error', message: err.message || 'Unable to load attack surface map.' });
    } finally {
      setIsLoading(false);
    }
  }, [businessId]);

  useEffect(() => {
    loadMap();
  }, [loadMap]);

  if (!businessId) {
    return (
      <EmptyState
        icon={Network}
        title="Business profile required"
        description="Configure your Business Profile first to visualize your attack surface map."
      />
    );
  }

  if (isLoading && !graph) {
    return <LoadingState title="Building Attack Surface Map…" description="Mapping domains, assets, services, and findings." />;
  }

  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  const summary = graph?.summary || {};

  // Layout nodes in 4 horizontal tiers: Business -> Domains -> Assets (Verified/Shadow) -> Findings
  const tiers = [
    nodes.filter((n) => n.type === 'business'),
    nodes.filter((n) => n.type === 'domain'),
    nodes.filter((n) => n.type === 'verified_asset' || n.type === 'shadow_asset').slice(0, 14),
    nodes.filter((n) => n.type === 'finding').slice(0, 14),
  ];

  const width = 920;
  const tierY = [55, 165, 295, 425];
  const posById = {};
  tiers.forEach((tierNodes, tIdx) => {
    const count = Math.max(1, tierNodes.length);
    tierNodes.forEach((n, i) => {
      const x = ((i + 1) / (count + 1)) * width;
      posById[n.id] = { x, y: tierY[tIdx], node: n };
    });
  });

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Attack Surface Map — {businessProfile?.businessName}
            </h2>
            <p className="text-sm text-slate-400">
              Visual relationship diagram linking your organization, verified domains, authorized assets, shadow assets, and open findings.
            </p>
          </div>
          <Button variant="outline" size="sm" leftIcon={RefreshCw} onClick={loadMap}>
            Refresh
          </Button>
        </div>
      </Card>

      {feedback && <AuthAlert type={feedback.type} message={feedback.message} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Domains" value={summary.domains ?? 0} icon={Network} />
        <StatCard label="Verified Assets" value={summary.verified_assets ?? 0} icon={Network} />
        <StatCard label="Shadow Assets" value={summary.shadow_assets ?? 0} icon={Network} />
        <StatCard label="Open Findings" value={summary.open_findings ?? 0} icon={Network} />
      </div>

      <Card title="Interactive Asset Relationship Diagram" subtitle="Click any node to inspect details">
        <div className="mb-3 flex flex-wrap gap-2 text-xs">
          <StatusBadge variant="info" size="sm">Business</StatusBadge>
          <StatusBadge variant="accent" size="sm">Domain</StatusBadge>
          <StatusBadge variant="low" size="sm">Verified Asset</StatusBadge>
          <StatusBadge variant="medium" size="sm">Shadow Asset</StatusBadge>
          <StatusBadge variant="critical" size="sm">Finding</StatusBadge>
        </div>
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0B1120] p-2">
          <svg viewBox={`0 0 ${width} 490`} className="min-w-[740px] w-full">
            {edges.map((e, idx) => {
              const src = posById[e.source];
              const tgt = posById[e.target];
              if (!src || !tgt) return null;
              return (
                <line
                  key={`${e.source}-${e.target}-${idx}`}
                  x1={src.x}
                  y1={src.y}
                  x2={tgt.x}
                  y2={tgt.y}
                  stroke="#334155"
                  strokeWidth="1.5"
                />
              );
            })}
            {Object.values(posById).map(({ x, y, node }) => {
              const style = NODE_COLORS[node.type] || NODE_COLORS.domain;
              const isSelected = selectedNode?.id === node.id;
              return (
                <g
                  key={node.id}
                  className="cursor-pointer"
                  onClick={() => setSelectedNode(node)}
                >
                  <rect
                    x={x - 58}
                    y={y - 20}
                    width="116"
                    height="40"
                    rx="8"
                    fill={style.fill}
                    stroke={isSelected ? '#FFFFFF' : style.stroke}
                    strokeWidth={isSelected ? 2.5 : 1.5}
                  />
                  <text
                    x={x}
                    y={y + 4}
                    textAnchor="middle"
                    fill={style.text}
                    fontSize="10"
                    fontWeight="600"
                  >
                    {node.label.length > 17 ? `${node.label.slice(0, 15)}…` : node.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {selectedNode && (
          <div className="mt-4 rounded-lg border border-slate-700 bg-[#111827] p-4 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-slate-100">{selectedNode.label}</span>
              <StatusBadge variant="accent" size="sm">
                {selectedNode.type.replace('_', ' ')} · {selectedNode.status}
              </StatusBadge>
            </div>
            <pre className="mt-2 overflow-x-auto text-slate-400">
              {JSON.stringify(selectedNode.meta || {}, null, 2)}
            </pre>
          </div>
        )}
      </Card>
    </div>
  );
}
