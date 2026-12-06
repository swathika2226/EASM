/**
 * Reusable Card container using SentinelScope's #172033 surface and subtle slate border.
 */
export default function Card({
  title,
  subtitle,
  action,
  children,
  className = '',
  bodyClassName = '',
  noPadding = false,
}) {
  const hasHeader = title || subtitle || action;

  return (
    <section
      className={`rounded-xl border border-slate-800 bg-[#172033] ${className}`}
    >
      {hasHeader && (
        <div className="flex flex-col gap-2 border-b border-slate-800 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            {title && (
              <h2 className="text-sm font-semibold tracking-tight text-slate-100">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>
            )}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </div>
      )}
      <div className={`${noPadding ? '' : 'p-5'} ${bodyClassName}`}>
        {children}
      </div>
    </section>
  );
}
