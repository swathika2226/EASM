const BADGE_VARIANTS = {
  critical: {
    container: 'bg-red-500/10 text-red-400 border-red-500/25',
    dot: 'bg-red-400',
  },
  high: {
    container: 'bg-orange-500/10 text-orange-400 border-orange-500/25',
    dot: 'bg-orange-400',
  },
  medium: {
    container: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/25',
    dot: 'bg-yellow-400',
  },
  low: {
    container: 'bg-green-500/10 text-green-400 border-green-500/25',
    dot: 'bg-green-400',
  },
  informational: {
    container: 'bg-slate-700/50 text-slate-300 border-slate-600/80',
    dot: 'bg-slate-400',
  },
  info: {
    container: 'bg-[#3B82F6]/10 text-[#60A5FA] border-[#3B82F6]/25',
    dot: 'bg-[#3B82F6]',
  },
  accent: {
    container: 'bg-[#06B6D4]/10 text-[#22D3EE] border-[#06B6D4]/25',
    dot: 'bg-[#06B6D4]',
  },
  neutral: {
    container: 'bg-slate-800/80 text-slate-300 border-slate-700',
    dot: 'bg-slate-400',
  },
};

const SIZE_CLASSES = {
  sm: 'px-2 py-0.5 text-[11px] gap-1.5',
  md: 'px-2.5 py-1 text-xs gap-1.5',
};

/**
 * Reusable StatusBadge supporting severity levels (critical/high/medium/low)
 * and general operational statuses (info/accent/neutral).
 */
export default function StatusBadge({
  children,
  variant = 'neutral',
  size = 'md',
  dot = false,
  icon: Icon,
  className = '',
}) {
  const styles = BADGE_VARIANTS[variant] || BADGE_VARIANTS.neutral;
  const sizeClass = SIZE_CLASSES[size] || SIZE_CLASSES.md;

  return (
    <span
      className={`inline-flex items-center rounded-full border font-medium leading-none whitespace-nowrap ${styles.container} ${sizeClass} ${className}`}
    >
      {dot && (
        <span
          className={`h-1.5 w-1.5 rounded-full shrink-0 ${styles.dot}`}
          aria-hidden="true"
        />
      )}
      {Icon && <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />}
      <span>{children}</span>
    </span>
  );
}
