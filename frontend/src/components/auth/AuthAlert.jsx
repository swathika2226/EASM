import { AlertCircle, CheckCircle2, Info } from 'lucide-react';

const ALERT_STYLES = {
  error: {
    container: 'border-red-500/30 bg-red-500/10 text-red-300',
    icon: AlertCircle,
  },
  success: {
    container: 'border-green-500/30 bg-green-500/10 text-green-300',
    icon: CheckCircle2,
  },
  info: {
    container: 'border-[#3B82F6]/30 bg-[#3B82F6]/10 text-slate-200',
    icon: Info,
  },
};

/**
 * Reusable alert banner for authentication errors, confirmations, and notices.
 */
export default function AuthAlert({ type = 'info', title, message, children }) {
  const cfg = ALERT_STYLES[type] || ALERT_STYLES.info;
  const Icon = cfg.icon;

  return (
    <div
      role={type === 'error' ? 'alert' : 'status'}
      className={`flex items-start gap-2.5 rounded-lg border px-3.5 py-3 text-xs leading-relaxed ${cfg.container}`}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1 space-y-1">
        {title && <div className="font-semibold">{title}</div>}
        {message && <div>{message}</div>}
        {children}
      </div>
    </div>
  );
}
