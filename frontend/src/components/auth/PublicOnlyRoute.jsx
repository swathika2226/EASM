import { Navigate, Outlet } from 'react-router-dom';
import { getDashboardPathForRole } from '../../constants/navigation';
import { useAuth } from '../../context/AuthContext';
import LoadingState from '../ui/LoadingState';

/**
 * Redirects authenticated users away from auth pages to their role dashboard.
 */
export default function PublicOnlyRoute() {
  const { isAuthenticated, isInitializing, role } = useAuth();

  if (isInitializing) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B1120] p-6">
        <LoadingState title="Loading workspace…" />
      </div>
    );
  }

  if (isAuthenticated) {
    return <Navigate to={getDashboardPathForRole(role)} replace />;
  }

  return <Outlet />;
}
