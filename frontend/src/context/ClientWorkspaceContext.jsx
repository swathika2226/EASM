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
export function ClientWorkspaceProvider({ children }) {
  const { user, role } = useAuth();
  const [workspace, setWorkspace] = useState({
    businessId: null,
    businessProfile: null,
    domains: [],
    assets: [],
  });
  const [isLoading, setIsLoading] = useState(true);
  const [workspaceError, setWorkspaceError] = useState('');

  const isClient = role === ROLES.CLIENT && Boolean(user);

  const refreshWorkspace = useCallback(async () => {
    if (!isClient) {
      setIsLoading(false);
      return;
    }
    setIsLoading(true);
    setWorkspaceError('');
    try {
      const loaded = await clientWorkspaceService.loadWorkspace();
      setWorkspace(loaded);
    } catch (err) {
      setWorkspaceError(
        err.message || 'Unable to load workspace data from backend API.'
      );
    } finally {
      setIsLoading(false);
    }
  }, [isClient]);

  useEffect(() => {
    refreshWorkspace();
  }, [refreshWorkspace]);

  const saveBusinessProfile = useCallback(
    async (profileInput) => {
      const updated = await clientWorkspaceService.saveBusinessProfile(
        workspace.businessId,
        profileInput
      );
      setWorkspace(updated);
      setWorkspaceError('');
      return updated;
    },
    [workspace.businessId]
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

  const setPrimaryDomain = useCallback(async (domainId) => {
    const updated = await clientWorkspaceService.setPrimaryDomain(domainId);
    setWorkspace(updated);
    setWorkspaceError('');
    return updated;
  }, []);

  const requestDomainVerification = useCallback(async (domainId) => {
    const { workspace: updated, verification } =
      await clientWorkspaceService.verifyDomainDns(domainId);
    setWorkspace(updated);
    setWorkspaceError('');
    return verification;
  }, []);

  const removeDomain = useCallback(async (domainId) => {
    const updated = await clientWorkspaceService.removeDomain(domainId);
    setWorkspace(updated);
    setWorkspaceError('');
    return updated;
  }, []);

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

  const updateAsset = useCallback(async (assetId, assetInput) => {
    const updated = await clientWorkspaceService.updateAsset(
      assetId,
      assetInput
    );
    setWorkspace(updated);
    setWorkspaceError('');
    return updated;
  }, []);

  const deleteAsset = useCallback(async (assetId) => {
    const updated = await clientWorkspaceService.deleteAsset(assetId);
    setWorkspace(updated);
    setWorkspaceError('');
    return updated;
  }, []);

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
      businessId: workspace.businessId,
      businessProfile: workspace.businessProfile,
      domains: workspace.domains,
      assets: workspace.assets,
      profileCompletion,
      isLoading,
      workspaceError,
      refreshWorkspace,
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
      workspaceError,
      refreshWorkspace,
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

export function useClientWorkspace() {
  const ctx = useContext(ClientWorkspaceContext);
  if (!ctx) {
    throw new Error(
      'useClientWorkspace must be used within a ClientWorkspaceProvider'
    );
  }
  return ctx;
}
