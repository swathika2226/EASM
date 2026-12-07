import { NavLink } from 'react-router-dom';
import { Shield, X } from 'lucide-react';
import { NAV_SECTIONS } from '../../constants/navigation';
import StatusBadge from '../ui/StatusBadge';

/**
 * Main application Sidebar (#111827) with SentinelScope branding, role-scoped
 * navigation sections, and responsive mobile drawer support.
 */
export default function Sidebar({
  isOpen,
  onClose,
  navSections = NAV_SECTIONS,
  homePath = '/',
  roleLabel = 'Workspace',
  roleBadgeVariant = 'accent',
}) {
  return (
    <>
      {/* Mobile backdrop */}
      {isOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      <aside
        aria-label="Primary Navigation"
        className={`fixed inset-y-0 left-0 z-50 flex w-68 flex-col border-r border-slate-800 bg-[#111827] transition-transform duration-200 ease-out lg:static lg:translate-x-0 ${
          isOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Brand Header */}
        <div className="flex h-16 shrink-0 items-center justify-between border-b border-slate-800 px-5">
          <NavLink
            to={homePath}
            onClick={onClose}
            className="flex items-center gap-3 rounded-lg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3B82F6]"
          >
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#3B82F6]/30 bg-[#3B82F6]/15 text-[#3B82F6]">
              <Shield className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold leading-tight tracking-tight text-slate-100">
                SentinelScope
              </div>
              <div className="mt-0.5 truncate text-[11px] font-medium leading-tight text-slate-400">
                External Attack Surface Intelligence
              </div>
            </div>
          </NavLink>

          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
          {navSections.map((section) => (
            <div key={section.id}>
              <div className="mb-1.5 px-3 text-[11px] font-semibold tracking-wider text-slate-500 uppercase">
                {section.label}
              </div>
              <ul className="space-y-0.5">
                {section.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <li key={item.id}>
                      <NavLink
                        to={item.path}
                        end={item.path === homePath}
                        onClick={onClose}
                        className={({ isActive }) =>
                          `group flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors duration-150 ${
                            isActive
                              ? 'border border-slate-700/80 bg-[#172033] text-slate-100'
                              : 'border border-transparent text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                          }`
                        }
                      >
                        {({ isActive }) => (
                          <>
                            <Icon
                              className={`h-4 w-4 shrink-0 transition-colors ${
                                isActive
                                  ? 'text-[#06B6D4]'
                                  : 'text-slate-400 group-hover:text-slate-200'
                              }`}
                              aria-hidden="true"
                            />
                            <span className="truncate">{item.label}</span>
                            {isActive && (
                              <span
                                className="ml-auto h-1.5 w-1.5 rounded-full bg-[#3B82F6]"
                                aria-hidden="true"
                              />
                            )}
                          </>
                        )}
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        {/* Sidebar Footer */}
        <div className="shrink-0 border-t border-slate-800 p-4">
          <div className="rounded-lg border border-slate-800 bg-[#0B1120]/70 px-3 py-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-300">
                Active Role
              </span>
              <StatusBadge variant={roleBadgeVariant} size="sm" dot>
                {roleLabel}
              </StatusBadge>
            </div>
            <p className="mt-1 text-[11px] text-slate-500">
              Authenticated JWT session
            </p>
          </div>
        </div>
      </aside>
    </>
  );
}
