import StatusBadge from './StatusBadge';

/**
 * Reusable Statistic Card for KPIs and summary metrics.
 * Renders clean placeholder states when no data has been collected yet.
 */
export default function StatCard({
  label,
  value = '—',
  helperText,
  icon: Icon,
  badge,
  isLoading = false,
  className = '',
}) {
  if (isLoading) {
    return (
      <div
        className={`rounded-xl border border-slate-800 bg-[#172033] p-5 ${className}`}
        aria-busy="true"
      >
        <div className="flex items-center justify-between">
          <div className="h-3.5 w-28 rounded bg-slate-800" />
          <div className="h-9 w-9 rounded-lg bg-slate-800" />
        </div>
        <div className="mt-4 h-7 w-20 rounded bg-slate-800" />
        <div className="mt-2.5 h-3 w-36 rounded bg-slate-800/80" />
      </div>
    );
  }

  return (
    <div
      className={`rounded-xl border border-slate-800 bg-[#172033] p-5 ${className}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium tracking-wide text-slate-400 uppercase">
            {label}
          </p>
          <div className="mt-2.5 flex items-baseline gap-2.5">
            <span className="text-2xl font-semibold tracking-tight text-slate-100 tabular-nums">
              {value ?? '—'}
            </span>
            {badge && (
              <StatusBadge
                variant={badge.variant || 'neutral'}
                size="sm"
                dot={badge.dot}
              >
                {badge.label}
              </StatusBadge>
            )}
          </div>
        </div>

        {Icon && (
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-slate-700/70 bg-[#111827] text-[#06B6D4]">
            <Icon className="h-5 w-5" aria-hidden="true" />
          </div>
        )}
      </div>

      {helperText && (
        <p className="mt-3 text-xs text-slate-400">{helperText}</p>
      )}
    </div>
  );
}
