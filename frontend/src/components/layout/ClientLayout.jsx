import { CLIENT_NAV_SECTIONS, ROLES, ROLE_META } from '../../constants/navigation';
import AppShell from './AppShell';

/**
 * Dedicated application shell layout for Small Business Client users.
 */
export default function ClientLayout() {
  const meta = ROLE_META[ROLES.CLIENT];
  return (
    <AppShell
      navSections={CLIENT_NAV_SECTIONS}
      homePath={meta.dashboardPath}
      portalName={meta.portalName}
      roleLabel={meta.label}
      roleBadgeVariant={meta.badgeVariant}
    />
  );
}
