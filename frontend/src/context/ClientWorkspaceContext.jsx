import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import { ROLES } from '../constants/navigation';
import { useAuth } from './AuthContext';
import { clientWorkspaceService } from '../services/clientWorkspaceService';

const ClientWorkspaceContext = createContext(null);

const REQUIRED_PROFILE_FIELDS = [
  'businessName',
  'primaryDomain',
  'industry',
  'businessSize',
  'country',
  'description',
  'itTeamAvailability',
];

export function computeProfileCompletion(profile) {
  if (!profile) {
    return {
      completedCount: 0,
      totalCount: 8,
      percentage: 0,
      isComplete: false,
    };
  }

  let count = 0;
  for (const field of REQUIRED_PROFILE_FIELDS) {
    if (profile[field] && String(profile[field]).trim().length > 0) {
      count += 1;
    }
  }
  if (
    Array.isArray(profile.importantServices) &&
    profile.importantServices.length > 0
  ) {
    count += 1;
  }

  const totalCount = 8;
  return {
    completedCount: count,
    totalCount,
    percentage: Math.round((count / totalCount) * 100),
    isComplete: count === totalCount,
  };
}

/**
 * Provides Client-scoped Business Profile, Domain Management, and Asset Inventory
 * backed by SentinelScope FastAPI endpoints.
 */
function getStoredBusinessId(userId) {
  if (!userId || typeof window === 'undefined') return null;
  try {
    return window.localStorage.getItem(`sentinelscope_active_biz_${userId}`);
  } catch {
    return null;
  }
}

function setStoredBusinessId(userId, businessId) {
  if (!userId || typeof window === 'undefined') return;
  try {
    const key = `sentinelscope_active_biz_${userId}`;
    if (businessId) {
      window.localStorage.setItem(key, businessId);
    } else {
      window.localStorage.removeItem(key);
    }
  } catch {
    // ignore storage errors
  }
}

export function ClientWorkspaceProvider({ children }) {
  const { user, role } = useAuth();
  const [workspace, setWorkspace] = useState({
    businesses: [],
    businessId: null,
    businessProfile: null,
    domains: [],
    assets: [],
  });
  const [isLoading, setIsLoading] = useState(true);
  const [isDemoActionLoading, setIsDemoActionLoading] = useState(false);
  const [workspaceError, setWorkspaceError] = useState('');

  const isClient = role === ROLES.CLIENT && Boolean(user);

  const refreshWorkspace = useCallback(
    async (explicitBusinessId = null) => {
      if (!isClient) {
        setIsLoading(false);
        return;
      }
      setIsLoading(true);
      setWorkspaceError('');
      try {
        const preferredId =
          explicitBusinessId ||
          workspace.businessId ||
          getStoredBusinessId(user?.id);
        const loaded = await clientWorkspaceService.loadWorkspace(preferredId);
        setWorkspace(loaded);
        setStoredBusinessId(user?.id, loaded.businessId);
      } catch (err) {
        setWorkspaceError(
          err.message || 'Unable to load workspace data from backend API.'
        );
      } finally {
        setIsLoading(false);
      }
    },
    [isClient, user?.id, workspace.businessId]
  );

  useEffect(() => {
    refreshWorkspace(getStoredBusinessId(user?.id));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isClient, user?.id]);

  const selectBusiness = useCallback(
    async (nextBusinessId) => {
      if (!isClient || !nextBusinessId) return null;
      setStoredBusinessId(user?.id, nextBusinessId);
      setIsLoading(true);
      setWorkspaceError('');
      try {
        const loaded = await clientWorkspaceService.loadWorkspace(nextBusinessId);
        setWorkspace(loaded);
        setStoredBusinessId(user?.id, loaded.businessId);
        return loaded;
      } catch (err) {
        setWorkspaceError(
          err.message || 'Unable to switch selected business workspace.'
        );
        return null;
      } finally {
        setIsLoading(false);
      }
    },
    [isClient, user?.id]
  );

  const seedDemoEnvironment = useCallback(async () => {
    if (!isClient) return null;
    setIsDemoActionLoading(true);
    setWorkspaceError('');
    try {
      const loaded = await clientWorkspaceService.seedDemoEnvironment();
      setWorkspace(loaded);
      setStoredBusinessId(user?.id, loaded.businessId);
      return loaded;
    } catch (err) {
      setWorkspaceError(
        err.message || 'Unable to initialize 5-business demo environment.'
      );
      return null;
    } finally {
      setIsDemoActionLoading(false);
    }
  }, [isClient, user?.id]);

  const clearDemoEnvironment = useCallback(async () => {
    if (!isClient) return null;
    setIsDemoActionLoading(true);
    setWorkspaceError('');
    try {
      const loaded = await clientWorkspaceService.clearDemoEnvironment();
      setWorkspace(loaded);
      setStoredBusinessId(user?.id, loaded.businessId);
      return loaded;
    } catch (err) {
      setWorkspaceError(
        err.message || 'Unable to clear demo businesses.'
      );
      return null;
    } finally {
      setIsDemoActionLoading(false);
    }
  }, [isClient, user?.id]);

  const saveBusinessProfile = useCallback(
    async (profileInput) => {
      const updated = await clientWorkspaceService.saveBusinessProfile(
        workspace.businessId,
        profileInput
      );
      setWorkspace(updated);
      setStoredBusinessId(user?.id, updated.businessId);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId, user?.id]
  );

  const addDomain = useCallback(
    async (domainInput) => {
      const updated = await clientWorkspaceService.addDomain(
        workspace.businessId,
        domainInput
      );
      setWorkspace(updated);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId]
  );

  const setPrimaryDomain = useCallback(
    async (domainId) => {
      const updated = await clientWorkspaceService.setPrimaryDomain(
        domainId,
        workspace.businessId
      );
      setWorkspace(updated);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId]
  );

  const requestDomainVerification = useCallback(
    async (domainId) => {
      const { workspace: updated, verification } =
        await clientWorkspaceService.verifyDomainDns(
          domainId,
          workspace.businessId
        );
      setWorkspace(updated);
      setWorkspaceError('');
      return verification;
    },
    [workspace.businessId]
  );

  const removeDomain = useCallback(
    async (domainId) => {
      const updated = await clientWorkspaceService.removeDomain(
        domainId,
        workspace.businessId
      );
      setWorkspace(updated);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId]
  );

  const createAsset = useCallback(
    async (assetInput) => {
      const updated = await clientWorkspaceService.createAsset(
        workspace.businessId,
        assetInput
      );
      setWorkspace(updated);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId]
  );

  const updateAsset = useCallback(
    async (assetId, assetInput) => {
      const updated = await clientWorkspaceService.updateAsset(
        assetId,
        assetInput,
        workspace.businessId
      );
      setWorkspace(updated);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId]
  );

  const deleteAsset = useCallback(
    async (assetId) => {
      const updated = await clientWorkspaceService.deleteAsset(
        assetId,
        workspace.businessId
      );
      setWorkspace(updated);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId]
  );

  const importAssets = useCallback(
    async (validRows) => {
      const updated = await clientWorkspaceService.importAssets(
        workspace.businessId,
        validRows
      );
      setWorkspace(updated);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId]
  );

  const profileCompletion = useMemo(
    () => computeProfileCompletion(workspace.businessProfile),
    [workspace.businessProfile]
  );

  const value = useMemo(
    () => ({
      businesses: workspace.businesses || [],
      businessId: workspace.businessId,
      businessProfile: workspace.businessProfile,
      domains: workspace.domains,
      assets: workspace.assets,
      isDemoMode: Boolean(workspace.businessProfile?.isDemo),
      profileCompletion,
      isLoading,
      isDemoActionLoading,
      workspaceError,
      refreshWorkspace,
      selectBusiness,
      seedDemoEnvironment,
      clearDemoEnvironment,
      saveBusinessProfile,
      addDomain,
      setPrimaryDomain,
      requestDomainVerification,
      removeDomain,
      createAsset,
      updateAsset,
      deleteAsset,
      importAssets,
    }),
    [
      workspace,
      profileCompletion,
      isLoading,
      isDemoActionLoading,
      workspaceError,
      refreshWorkspace,
      selectBusiness,
      seedDemoEnvironment,
      clearDemoEnvironment,
      saveBusinessProfile,
      addDomain,
      setPrimaryDomain,
      requestDomainVerification,
      removeDomain,
      createAsset,
      updateAsset,
      deleteAsset,
      importAssets,
    ]
  );

  return (
    <ClientWorkspaceContext.Provider value={value}>
      {children}
    </ClientWorkspaceContext.Provider>
  );
}

export function useOptionalClientWorkspace() {
  return useContext(ClientWorkspaceContext);
}

export function useClientWorkspace() {
  const ctx = useContext(ClientWorkspaceContext);
  if (!ctx) {
    throw new Error(
      'useClientWorkspace must be used within a ClientWorkspaceProvider'
    );
  }
  return ctx;
}
