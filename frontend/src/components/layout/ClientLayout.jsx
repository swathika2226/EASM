import { CLIENT_NAV_SECTIONS, ROLES, ROLE_META } from '../../constants/navigation';
import { ClientWorkspaceProvider } from '../../context/ClientWorkspaceContext';
import AppShell from './AppShell';

/**
 * Dedicated application shell layout for Small Business Client users,
 * scoped with ClientWorkspaceProvider for profile, domain, and asset state.
 */
export default function ClientLayout() {
  const meta = ROLE_META[ROLES.CLIENT];
  return (
    <ClientWorkspaceProvider>
      <AppShell
        navSections={CLIENT_NAV_SECTIONS}
        homePath={meta.dashboardPath}
        portalName={meta.portalName}
        roleLabel={meta.label}
        roleBadgeVariant={meta.badgeVariant}
      />
    </ClientWorkspaceProvider>
  );
}
