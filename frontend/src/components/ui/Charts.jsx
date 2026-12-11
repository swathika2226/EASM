/**
 * Lightweight, accessible SVG chart components styled to match SentinelScope's
 * dark slate/cyan/blue theme (zero external chart library dependency).
 */

export function DonutGauge({ score = 0, label = 'Score', grade, size = 132 }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const strokeWidth = 11;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    clamped >= 80
      ? '#22C55E'
      : clamped >= 60
        ? '#06B6D4'
        : clamped >= 40
          ? '#F59E0B'
          : '#EF4444';

  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90" role="img" aria-label={`${label}: ${clamped} out of 100`}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#1E293B"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-2xl font-bold tracking-tight text-slate-100">
          {clamped}
        </span>
        <span className="text-[11px] font-medium text-slate-400">
          {grade ? `Grade ${grade}` : label}
        </span>
      </div>
    </div>
  );
}

export function HorizontalBarChart({ items = [], maxValue = 100 }) {
  if (!items.length) return null;
  return (
    <div className="space-y-3">
      {items.map((item) => {
        const val = Math.max(0, Number(item.value) || 0);
        const pct = Math.min(100, Math.round((val / Math.max(1, maxValue)) * 100));
        const barColor =
          item.color ||
          (pct >= 80
            ? 'bg-emerald-500'
            : pct >= 60
              ? 'bg-cyan-500'
              : pct >= 40
                ? 'bg-amber-500'
                : 'bg-red-500');
        return (
          <div key={item.label} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-200">{item.label}</span>
              <span className="text-slate-400">
                {item.displayValue ?? `${val}/${maxValue}`}
              </span>
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full transition-all duration-300 ${barColor}`}
                style={{ width: `${pct}%` }}
              />
            </div>
            {item.sublabel && (
              <div className="text-[11px] text-slate-500">{item.sublabel}</div>
            )}
          </div>
        );
      })}
    </div>
  );
}

export function SparklineTrendChart({ points = [], height = 96 }) {
  if (!points.length) {
    return (
      <div className="flex h-24 items-center justify-center rounded-lg border border-slate-800 bg-[#0B1120] text-xs text-slate-500">
        No historical snapshots recorded yet.
      </div>
    );
  }
  const width = 420;
  const pad = 16;
  const usableW = width - pad * 2;
  const usableH = height - pad * 2;
  const coords = points.map((pt, idx) => {
    const x =
      points.length === 1
        ? width / 2
        : pad + (idx / (points.length - 1)) * usableW;
    const val = Math.max(0, Math.min(100, Number(pt.score) || 0));
    const y = pad + usableH - (val / 100) * usableH;
    return { x, y, ...pt };
  });
  const polyline = coords.map((c) => `${c.x},${c.y}`).join(' ');

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className="h-28 w-full rounded-lg border border-slate-800 bg-[#0B1120]"
      role="img"
      aria-label="Security posture score trend"
    >
      <line x1={pad} y1={pad + usableH / 2} x2={width - pad} y2={pad + usableH / 2} stroke="#1E293B" strokeDasharray="3 3" />
      {coords.length > 1 && (
        <polyline
          fill="none"
          stroke="#06B6D4"
          strokeWidth="2.5"
          strokeLinejoin="round"
          strokeLinecap="round"
          points={polyline}
        />
      )}
      {coords.map((c, idx) => (
        <g key={`${c.x}-${idx}`}>
          <circle cx={c.x} cy={c.y} r="4" fill="#3B82F6" stroke="#0B1120" strokeWidth="1.5" />
          <text
            x={c.x}
            y={Math.max(12, c.y - 7)}
            textAnchor="middle"
            fill="#CBD5E1"
            fontSize="10"
          >
            {c.score}
          </text>
        </g>
      ))}
    </svg>
  );
}
