import { useNavigate } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { Button, Card, EmptyState, StatusBadge } from '../components/ui';

/**
 * Clean structural placeholder for upcoming SentinelScope modules.
 * Keeps every role navigation route functional without fabricated data.
 */
export default function ModulePlaceholderPage({
  route,
  dashboardPath = '/',
  roleLabel,
}) {
  const navigate = useNavigate();
  const Icon = route.icon;

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-lg font-semibold tracking-tight text-slate-100">
                {route.label}
              </h2>
              <StatusBadge variant="info" size="sm">
                Foundation Ready
              </StatusBadge>
              {roleLabel && (
                <StatusBadge variant="neutral" size="sm">
                  {roleLabel}
                </StatusBadge>
              )}
            </div>
            <p className="text-sm text-slate-400">{route.description}</p>
          </div>

          <Button
            variant="outline"
            size="sm"
            leftIcon={ArrowLeft}
            onClick={() => navigate(dashboardPath)}
          >
            Back to Dashboard
          </Button>
        </div>
      </Card>

      <EmptyState
        icon={Icon}
        title={`${route.label} module is ready for implementation`}
        description="This view is part of the role-based SentinelScope navigation shell. No scan data, findings, or backend integrations are connected in this phase."
        action={{
          label: 'Return to Dashboard',
          variant: 'primary',
          icon: ArrowLeft,
          onClick: () => navigate(dashboardPath),
        }}
      />
    </div>
  );
}
