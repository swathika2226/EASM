import { ADMIN_NAV_SECTIONS, ROLES, ROLE_META } from '../../constants/navigation';
import AppShell from './AppShell';

/**
 * Dedicated application shell layout for Admin users.
 */
export default function AdminLayout() {
  const meta = ROLE_META[ROLES.ADMIN];
  return (
    <AppShell
      navSections={ADMIN_NAV_SECTIONS}
      homePath={meta.dashboardPath}
      portalName={meta.portalName}
      roleLabel={meta.label}
      roleBadgeVariant={meta.badgeVariant}
    />
  );
}
