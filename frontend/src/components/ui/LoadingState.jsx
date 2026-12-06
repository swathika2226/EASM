import { Loader2 } from 'lucide-react';

/**
 * Reusable LoadingState supporting spinner, inline, and skeleton layouts.
 */
export default function LoadingState({
  variant = 'spinner',
  title = 'Loading data…',
  description,
  rows = 3,
  className = '',
}) {
  if (variant === 'inline') {
    return (
      <div
        className={`inline-flex items-center gap-2 text-sm text-slate-400 ${className}`}
        role="status"
        aria-live="polite"
      >
        <Loader2
          className="h-4 w-4 animate-spin text-[#3B82F6]"
          aria-hidden="true"
        />
        <span>{title}</span>
      </div>
    );
  }

  if (variant === 'skeleton') {
    return (
      <div
        className={`space-y-3 rounded-xl border border-slate-800 bg-[#172033] p-5 ${className}`}
        role="status"
        aria-busy="true"
        aria-label={title}
      >
        {Array.from({ length: rows }).map((_, index) => (
          <div
            key={index}
            className="flex items-center justify-between gap-4 border-b border-slate-800/70 pb-3 last:border-b-0 last:pb-0"
          >
            <div className="flex-1 space-y-2">
              <div className="h-3.5 w-1/3 rounded bg-slate-800" />
              <div className="h-3 w-2/3 rounded bg-slate-800/70" />
            </div>
            <div className="h-6 w-20 rounded-full bg-slate-800" />
          </div>
        ))}
      </div>
    );
  }

  return (
    <div
      className={`flex flex-col items-center justify-center rounded-xl border border-slate-800 bg-[#172033] px-6 py-12 text-center ${className}`}
      role="status"
      aria-live="polite"
    >
      <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-slate-700/80 bg-[#111827]">
        <Loader2
          className="h-5 w-5 animate-spin text-[#3B82F6]"
          aria-hidden="true"
        />
      </div>
      <p className="mt-4 text-sm font-medium text-slate-200">{title}</p>
      {description && (
        <p className="mt-1 max-w-sm text-xs text-slate-400">{description}</p>
      )}
    </div>
  );
}
