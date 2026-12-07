import { apiClient } from './apiClient';

/**
 * API client for passive discovery, controlled Nmap/Nuclei scans,
 * security findings management, and NIST NVD CVE lookups.
 */
export const assessmentService = {
  getToolsStatus: () => apiClient.get('/scans/tools-status'),

  startDiscoveryScan: ({ businessId, domainId }) =>
    apiClient.post('/scans/discovery', {
      business_id: businessId,
      domain_id: domainId,
    }),

  startServiceAssessment: ({ businessId, assetId, assetSource }) =>
    apiClient.post('/scans/service-assessment', {
      business_id: businessId,
      asset_id: assetId,
      asset_source: assetSource,
    }),

  startVulnerabilityAssessment: ({ businessId, assetId, assetSource }) =>
    apiClient.post('/scans/vulnerability-assessment', {
      business_id: businessId,
      asset_id: assetId,
      asset_source: assetSource,
    }),

  listScans: () => apiClient.get('/scans'),

  listBusinessScans: (businessId) =>
    apiClient.get(`/scans/business/${businessId}`),

  getScan: (scanId) => apiClient.get(`/scans/${scanId}`),

  cancelScan: (scanId) => apiClient.post(`/scans/${scanId}/cancel`),

  listDiscoveredAssets: (
    businessId,
    { reviewStatus, authorizationStatus, search } = {}
  ) => {
    const params = new URLSearchParams();
    if (reviewStatus) params.set('review_status', reviewStatus);
    if (authorizationStatus) {
      params.set('authorization_status', authorizationStatus);
    }
    if (search) params.set('search', search);
    const qs = params.toString();
    return apiClient.get(
      `/discovered-assets/business/${businessId}${qs ? `?${qs}` : ''}`
    );
  },

  reviewDiscoveredAsset: (discoveredAssetId, { action, notes = '' }) =>
    apiClient.patch(`/discovered-assets/${discoveredAssetId}/review`, {
      action,
      notes,
    }),

  listFindings: ({
    businessId,
    assetId,
    severity,
    validationStatus,
    search,
    page = 1,
    pageSize = 50,
  } = {}) => {
    const params = new URLSearchParams();
    if (businessId) params.set('business_id', businessId);
    if (assetId) params.set('asset_id', assetId);
    if (severity) params.set('severity', severity);
    if (validationStatus) params.set('validation_status', validationStatus);
    if (search) params.set('search', search);
    params.set('page', String(page));
    params.set('page_size', String(pageSize));
    return apiClient.get(`/findings?${params.toString()}`);
  },

  getFinding: (findingId) => apiClient.get(`/findings/${findingId}`),

  validateFinding: (
    findingId,
    { validationStatus, falsePositiveReason = '', validationNotes = '' }
  ) =>
    apiClient.patch(`/findings/${findingId}/validate`, {
      validation_status: validationStatus,
      false_positive_reason: falsePositiveReason,
      validation_notes: validationNotes,
    }),

  getCveDetails: (cveId) => apiClient.get(`/cves/${encodeURIComponent(cveId)}`),
};
