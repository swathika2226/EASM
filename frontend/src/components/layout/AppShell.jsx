import { useState } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import { NAV_SECTIONS } from '../../constants/navigation';
import { useAuth } from '../../context/AuthContext';
import { useOptionalClientWorkspace } from '../../context/ClientWorkspaceContext';
import MainContainer from './MainContainer';
import Sidebar from './Sidebar';
import TopNav from './TopNav';

/**
 * Primary Application Shell combining Sidebar, TopNav, and MainContainer.
 * Parameterized to support separate role-based layouts cleanly.
 */
export default function AppShell({
  navSections = NAV_SECTIONS,
  homePath = '/',
  portalName = 'Workspace',
  roleLabel,
  roleBadgeVariant = 'info',
}) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAuth();
  const clientWorkspace = useOptionalClientWorkspace();
  const activeDemoProfile = clientWorkspace?.businessProfile?.isDemo
    ? clientWorkspace.businessProfile
    : null;

  const navItems = navSections.flatMap((section) => section.items);
  const currentRoute =
    navItems.find((item) =>
      item.path === homePath
        ? pathname === homePath
        : pathname.startsWith(item.path)
    ) || navItems[0];

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <div className="flex min-h-screen bg-[#0B1120] text-slate-100">
      <Sidebar
        isOpen={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
        navSections={navSections}
        homePath={homePath}
        roleLabel={roleLabel || user?.roleLabel || 'Workspace'}
        roleBadgeVariant={roleBadgeVariant}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopNav
          currentRoute={currentRoute}
          onOpenSidebar={() => setSidebarOpen(true)}
          portalName={portalName}
          roleLabel={roleLabel || user?.roleLabel}
          roleBadgeVariant={roleBadgeVariant}
          user={user}
          onLogout={user ? handleLogout : undefined}
        />
        {activeDemoProfile && (
          <div
            role="status"
            className="border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-amber-200 sm:px-6 lg:px-8"
          >
            <strong>DEMO DATA ACTIVE:</strong> {activeDemoProfile.businessName} ({activeDemoProfile.primaryDomain}) uses synthetic demonstration records. Active Nmap, Nuclei, Amass scans and live DNS verification are disabled.
          </div>
        )}
        <MainContainer>
          <Outlet />
        </MainContainer>
      </div>
    </div>
  );
}
