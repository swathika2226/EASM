import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import { authService } from '../services/authService';

const AuthContext = createContext(null);

/**
 * Provides temporary demo authentication state across SentinelScope.
 * Designed to swap cleanly to FastAPI JWT verification in a later phase.
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [isInitializing, setIsInitializing] = useState(true);

  useEffect(() => {
    let active = true;
    authService.getCurrentSession().then((session) => {
      if (active) {
        setUser(session);
        setIsInitializing(false);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const loginDemo = useCallback(async (payload) => {
    const session = await authService.loginDemo(payload);
    setUser(session);
    return session;
  }, []);

  const logout = useCallback(async () => {
    await authService.logout();
    setUser(null);
  }, []);

  const value = useMemo(
    () => ({
      user,
      role: user?.role || null,
      isAuthenticated: Boolean(user),
      isInitializing,
      loginDemo,
      logout,
    }),
    [user, isInitializing, loginDemo, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
