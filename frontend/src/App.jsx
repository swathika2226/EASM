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
import AdminDashboardPage from './pages/admin/AdminDashboardPage';
import AnalystDashboardPage from './pages/analyst/AnalystDashboardPage';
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
    (item) => item.path !== ROLE_META[ROLES.ADMIN].dashboardPath
  );
  const clientRoutes = flattenNavItems(CLIENT_NAV_SECTIONS).filter(
    (item) => item.path !== ROLE_META[ROLES.CLIENT].dashboardPath
  );
  const analystRoutes = flattenNavItems(ANALYST_NAV_SECTIONS).filter(
    (item) => item.path !== ROLE_META[ROLES.ANALYST].dashboardPath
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
