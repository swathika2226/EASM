import { Inbox } from 'lucide-react';
import Button from './Button';

/**
 * Reusable EmptyState for unconfigured modules, zero-result views, and empty tables.
 */
export default function EmptyState({
  icon: Icon = Inbox,
  title = 'No data available yet',
  description,
  action,
  secondaryAction,
  variant = 'card',
  className = '',
}) {
  const wrapperClass =
    variant === 'card'
      ? 'rounded-xl border border-slate-800 bg-[#172033] px-6 py-12'
      : 'px-6 py-10';

  const renderActionButton = (cfg, defaultVariant) => {
    if (!cfg) return null;
    if (typeof cfg === 'object' && 'label' in cfg) {
      return (
        <Button
          variant={cfg.variant || defaultVariant}
          size={cfg.size || 'md'}
          leftIcon={cfg.icon}
          onClick={cfg.onClick}
        >
          {cfg.label}
        </Button>
      );
    }
    return cfg;
  };

  return (
    <div
      className={`flex flex-col items-center justify-center text-center ${wrapperClass} ${className}`}
    >
      <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-slate-700/80 bg-[#111827] text-[#06B6D4]">
        <Icon className="h-5 w-5" aria-hidden="true" />
      </div>
      <h3 className="mt-4 text-sm font-semibold text-slate-100">{title}</h3>
      {description && (
        <p className="mt-1.5 max-w-md text-xs leading-relaxed text-slate-400">
          {description}
        </p>
      )}
      {(action || secondaryAction) && (
        <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
          {renderActionButton(action, 'primary')}
          {renderActionButton(secondaryAction, 'outline')}
        </div>
      )}
    </div>
  );
}
