import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import { setOnSessionExpired } from '../services/apiClient';
import { authService } from '../services/authService';

const AuthContext = createContext(null);

/**
 * Provides authenticated user state backed by FastAPI JWT + HttpOnly cookies.
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [isInitializing, setIsInitializing] = useState(true);

  useEffect(() => {
    setOnSessionExpired(() => {
      setUser(null);
    });
    return () => setOnSessionExpired(null);
  }, []);

  useEffect(() => {
    let active = true;
    authService
      .getCurrentSession()
      .then((session) => {
        if (active) {
          setUser(session);
          setIsInitializing(false);
        }
      })
      .catch(() => {
        if (active) {
          setUser(null);
          setIsInitializing(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async (credentials) => {
    const session = await authService.login(credentials);
    setUser(session);
    return session;
  }, []);

  const register = useCallback(async (registrationInput) => {
    const result = await authService.registerClient(registrationInput);
    if (result?.user) {
      setUser(result.user);
    }
    return result;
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
      login,
      register,
      logout,
    }),
    [user, isInitializing, login, register, logout]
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
