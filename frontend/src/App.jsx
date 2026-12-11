import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ProtectedRoute, PublicOnlyRoute } from './components/auth';
import {
  AdminLayout,
  AnalystLayout,
  ClientLayout,
} from './components/layout';
import LoadingState from './components/ui/LoadingState';
import {
  ADMIN_NAV_SECTIONS,
  ANALYST_NAV_SECTIONS,
  CLIENT_NAV_SECTIONS,
  ROLES,
  ROLE_META,
  getDashboardPathForRole,
} from './constants/navigation';
import { AuthProvider, useAuth } from './context/AuthContext';
import DashboardPage from './pages/DashboardPage';
import ModulePlaceholderPage from './pages/ModulePlaceholderPage';
import AdminAnalystsPage from './pages/admin/AdminAnalystsPage';
import AdminAuditLogsPage from './pages/admin/AdminAuditLogsPage';
import AdminBusinessesPage from './pages/admin/AdminBusinessesPage';
import AdminDashboardPage from './pages/admin/AdminDashboardPage';
import AdminScansPage from './pages/admin/AdminScansPage';
import AdminUsersPage from './pages/admin/AdminUsersPage';
import AnalystAssetReviewPage from './pages/analyst/AnalystAssetReviewPage';
import AnalystBusinessesPage from './pages/analyst/AnalystBusinessesPage';
import AnalystDashboardPage from './pages/analyst/AnalystDashboardPage';
import AnalystFindingValidationPage from './pages/analyst/AnalystFindingValidationPage';
import AnalystRiskReviewPage from './pages/analyst/AnalystRiskReviewPage';
import AiAssistantPage from './pages/client/AiAssistantPage';
import AssetDiscoveryPage from './pages/client/AssetDiscoveryPage';
import AssetInventoryPage from './pages/client/AssetInventoryPage';
import AttackSurfaceMapPage from './pages/client/AttackSurfaceMapPage';
import BusinessImpactPage from './pages/client/BusinessImpactPage';
import BusinessProfilePage from './pages/client/BusinessProfilePage';
import ChangeDetectionPage from './pages/client/ChangeDetectionPage';
import ExposureMonitoringPage from './pages/client/ExposureMonitoringPage';
import NotificationsPage from './pages/client/NotificationsPage';
import PriorityAdvisorPage from './pages/client/PriorityAdvisorPage';
import ScanHistoryPage from './pages/client/ScanHistoryPage';
import SecurityAssessmentPage from './pages/client/SecurityAssessmentPage';
import SecurityMaturityPage from './pages/client/SecurityMaturityPage';
import SecurityPosturePage from './pages/client/SecurityPosturePage';
import ShadowAssetsPage from './pages/client/ShadowAssetsPage';
import VulnerabilityIntelligencePage from './pages/client/VulnerabilityIntelligencePage';
import RemediationTrackingPage from './pages/shared/RemediationTrackingPage';
import ReportsPage from './pages/shared/ReportsPage';
import SettingsPage from './pages/shared/SettingsPage';
import {
  ForgotPasswordPage,
  LoginPage,
  RegisterPage,
  ResetPasswordPage,
  UnauthorizedPage,
} from './pages/auth';

function flattenNavItems(sections) {
  return sections.flatMap((section) => section.items);
}

function RootRedirect() {
  const { isAuthenticated, isInitializing, role } = useAuth();

  if (isInitializing) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B1120] p-6">
        <LoadingState title="Loading SentinelScope…" />
      </div>
    );
  }

  return (
    <Navigate
      to={isAuthenticated ? getDashboardPathForRole(role) : '/login'}
      replace
    />
  );
}

export default function App() {
  const adminRoutes = flattenNavItems(ADMIN_NAV_SECTIONS).filter(
    (item) =>
      ![
        ROLE_META[ROLES.ADMIN].dashboardPath,
        '/admin/users',
        '/admin/businesses',
        '/admin/analysts',
        '/admin/scans',
        '/admin/activity',
        '/admin/audit-logs',
        '/admin/settings',
      ].includes(item.path)
  );
  const clientRoutes = flattenNavItems(CLIENT_NAV_SECTIONS).filter(
    (item) =>
      ![
        ROLE_META[ROLES.CLIENT].dashboardPath,
        '/client/business-profile',
        '/client/asset-inventory',
        '/client/asset-discovery',
        '/client/security-assessment',
        '/client/shadow-assets',
        '/client/attack-surface-map',
        '/client/vulnerability-intelligence',
        '/client/business-impact',
        '/client/priority-advisor',
        '/client/ai-assistant',
        '/client/security-posture',
        '/client/security-maturity',
        '/client/exposure-monitoring',
        '/client/change-detection',
        '/client/remediation-tracking',
        '/client/notifications',
        '/client/scan-history',
        '/client/reports',
        '/client/settings',
      ].includes(item.path)
  );
  const analystRoutes = flattenNavItems(ANALYST_NAV_SECTIONS).filter(
    (item) =>
      ![
        ROLE_META[ROLES.ANALYST].dashboardPath,
        '/analyst/businesses',
        '/analyst/asset-review',
        '/analyst/finding-validation',
        '/analyst/risk-review',
        '/analyst/remediation',
        '/analyst/reports',
        '/analyst/settings',
      ].includes(item.path)
  );

  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<RootRedirect />} />

          {/* Public Authentication Routes */}
          <Route element={<PublicOnlyRoute />}>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/forgot-password" element={<ForgotPasswordPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
          </Route>

          {/* Unauthorized Route (authenticated users only) */}
          <Route element={<ProtectedRoute />}>
            <Route path="/unauthorized" element={<UnauthorizedPage />} />
          </Route>

          {/* Admin Role Protected Routes */}
          <Route element={<ProtectedRoute allowedRoles={[ROLES.ADMIN]} />}>
            <Route element={<AdminLayout />}>
              <Route
                path={ROLE_META[ROLES.ADMIN].dashboardPath}
                element={<AdminDashboardPage />}
              />
              <Route path="/admin/users" element={<AdminUsersPage />} />
              <Route path="/admin/businesses" element={<AdminBusinessesPage />} />
              <Route path="/admin/analysts" element={<AdminAnalystsPage />} />
              <Route path="/admin/scans" element={<AdminScansPage />} />
              <Route path="/admin/activity" element={<AdminAuditLogsPage />} />
              <Route path="/admin/audit-logs" element={<AdminAuditLogsPage />} />
              <Route path="/admin/settings" element={<SettingsPage />} />
              {adminRoutes.map((route) => (
                <Route
                  key={route.id}
                  path={route.path}
                  element={
                    <ModulePlaceholderPage
                      route={route}
                      dashboardPath={ROLE_META[ROLES.ADMIN].dashboardPath}
                      roleLabel={ROLE_META[ROLES.ADMIN].label}
                    />
                  }
                />
              ))}
            </Route>
          </Route>

          {/* Client Role Protected Routes */}
          <Route element={<ProtectedRoute allowedRoles={[ROLES.CLIENT]} />}>
            <Route element={<ClientLayout />}>
              <Route
                path={ROLE_META[ROLES.CLIENT].dashboardPath}
                element={<DashboardPage />}
              />
              <Route
                path="/client/business-profile"
                element={<BusinessProfilePage />}
              />
              <Route
                path="/client/asset-inventory"
                element={<AssetInventoryPage />}
              />
              <Route
                path="/client/asset-discovery"
                element={<AssetDiscoveryPage />}
              />
              <Route
                path="/client/security-assessment"
                element={<SecurityAssessmentPage />}
              />
              <Route
                path="/client/shadow-assets"
                element={<ShadowAssetsPage />}
              />
              <Route
                path="/client/attack-surface-map"
                element={<AttackSurfaceMapPage />}
              />
              <Route
                path="/client/vulnerability-intelligence"
                element={<VulnerabilityIntelligencePage />}
              />
              <Route
                path="/client/business-impact"
                element={<BusinessImpactPage />}
              />
              <Route
                path="/client/priority-advisor"
                element={<PriorityAdvisorPage />}
              />
              <Route
                path="/client/ai-assistant"
                element={<AiAssistantPage />}
              />
              <Route
                path="/client/security-posture"
                element={<SecurityPosturePage />}
              />
              <Route
                path="/client/security-maturity"
                element={<SecurityMaturityPage />}
              />
              <Route
                path="/client/exposure-monitoring"
                element={<ExposureMonitoringPage />}
              />
              <Route
                path="/client/change-detection"
                element={<ChangeDetectionPage />}
              />
              <Route
                path="/client/remediation-tracking"
                element={<RemediationTrackingPage />}
              />
              <Route
                path="/client/notifications"
                element={<NotificationsPage />}
              />
              <Route
                path="/client/scan-history"
                element={<ScanHistoryPage />}
              />
              <Route path="/client/reports" element={<ReportsPage />} />
              <Route path="/client/settings" element={<SettingsPage />} />
              {clientRoutes.map((route) => (
                <Route
                  key={route.id}
                  path={route.path}
                  element={
                    <ModulePlaceholderPage
                      route={route}
                      dashboardPath={ROLE_META[ROLES.CLIENT].dashboardPath}
                      roleLabel={ROLE_META[ROLES.CLIENT].label}
                    />
                  }
                />
              ))}
            </Route>
          </Route>

          {/* Security Analyst Role Protected Routes */}
          <Route element={<ProtectedRoute allowedRoles={[ROLES.ANALYST]} />}>
            <Route element={<AnalystLayout />}>
              <Route
                path={ROLE_META[ROLES.ANALYST].dashboardPath}
                element={<AnalystDashboardPage />}
              />
              <Route
                path="/analyst/businesses"
                element={<AnalystBusinessesPage />}
              />
              <Route
                path="/analyst/asset-review"
                element={<AnalystAssetReviewPage />}
              />
              <Route
                path="/analyst/finding-validation"
                element={<AnalystFindingValidationPage />}
              />
              <Route
                path="/analyst/risk-review"
                element={<AnalystRiskReviewPage />}
              />
              <Route
                path="/analyst/remediation"
                element={<RemediationTrackingPage />}
              />
              <Route path="/analyst/reports" element={<ReportsPage />} />
              <Route path="/analyst/settings" element={<SettingsPage />} />
              {analystRoutes.map((route) => (
                <Route
                  key={route.id}
                  path={route.path}
                  element={
                    <ModulePlaceholderPage
                      route={route}
                      dashboardPath={ROLE_META[ROLES.ANALYST].dashboardPath}
                      roleLabel={ROLE_META[ROLES.ANALYST].label}
                    />
                  }
                />
              ))}
            </Route>
          </Route>

          {/* Catch-all Redirect */}
          <Route path="*" element={<RootRedirect />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
