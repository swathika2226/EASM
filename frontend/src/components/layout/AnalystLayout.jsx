import { ANALYST_NAV_SECTIONS, ROLES, ROLE_META } from '../../constants/navigation';
import AppShell from './AppShell';

/**
 * Dedicated application shell layout for Security Analyst users.
 */
export default function AnalystLayout() {
  const meta = ROLE_META[ROLES.ANALYST];
  return (
    <AppShell
      navSections={ANALYST_NAV_SECTIONS}
      homePath={meta.dashboardPath}
      portalName={meta.portalName}
      roleLabel={meta.label}
      roleBadgeVariant={meta.badgeVariant}
    />
  );
}
