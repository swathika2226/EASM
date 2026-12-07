import { Link } from 'react-router-dom';
import { Shield } from 'lucide-react';

/**
 * Minimal, centered dark-navy layout for Login, Registration, Forgot Password,
 * and Reset Password pages.
 */
export default function AuthLayout({
  title,
  subtitle,
  children,
  footer,
  maxWidth = 'max-w-md',
}) {
  return (
    <div className="flex min-h-screen flex-col justify-center bg-[#0B1120] px-4 py-10 text-slate-100 sm:px-6">
      <div className={`mx-auto w-full ${maxWidth} space-y-6`}>
        {/* Brand Header */}
        <div className="flex flex-col items-center text-center">
          <Link
            to="/login"
            className="inline-flex items-center gap-3 rounded-xl focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3B82F6]"
          >
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#3B82F6]/30 bg-[#3B82F6]/15 text-[#3B82F6]">
              <Shield className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="text-left">
              <div className="text-base font-semibold leading-tight tracking-tight text-slate-100">
                SentinelScope
              </div>
              <div className="text-[11px] font-medium leading-tight text-slate-400">
                External Attack Surface Intelligence
              </div>
            </div>
          </Link>

          <div className="mt-5 space-y-1.5">
            <h1 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              {title}
            </h1>
            {subtitle && (
              <p className="text-sm text-slate-400">{subtitle}</p>
            )}
          </div>
        </div>

        {/* Main Card */}
        <div className="rounded-xl border border-slate-800 bg-[#172033] p-6 sm:p-7">
          {children}
        </div>

        {/* Footer Links */}
        {footer && (
          <div className="text-center text-xs text-slate-400">{footer}</div>
        )}
      </div>
    </div>
  );
}
