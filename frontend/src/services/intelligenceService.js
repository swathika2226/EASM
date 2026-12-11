import { apiClient, API_BASE_URL } from './apiClient';

/**
 * Part 6 Intelligence, Risk Analysis, Remediation, Monitoring, Admin & Reporting API client.
 */
export const intelligenceService = {
  // Shadow Assets
  listShadowAssets: ({ businessId, status, riskLevel, classification, search, includeInventory = false } = {}) => {
    const params = new URLSearchParams();
    if (businessId) params.set('business_id', businessId);
    if (status) params.set('status', status);
    if (riskLevel) params.set('risk_level', riskLevel);
    if (classification) params.set('classification', classification);
    if (search) params.set('search', search);
    if (includeInventory) params.set('include_inventory', 'true');
    const qs = params.toString();
    return apiClient.get(`/shadow-assets${qs ? `?${qs}` : ''}`);
  },

  analyzeShadowAssets: (businessId, payload = { include_ct_lookup: true, include_ssl_check: true, include_http_headers: true }) =>
    apiClient.post(`/shadow-assets/business/${businessId}/analyze`, {
      business_id: businessId,
      ...payload,
    }),

  approveShadowAsset: (assetId, payload) =>
    apiClient.post(`/shadow-assets/${assetId}/approve`, payload),

  rejectShadowAsset: (assetId, payload) =>
    apiClient.post(`/shadow-assets/${assetId}/reject`, payload),

  reviewShadowAsset: (assetId, payload) =>
    apiClient.post(`/shadow-assets/${assetId}/review`, payload),

  // Business Impact Simulator
  getBusinessImpact: (businessId) =>
    apiClient.get(`/business-impact/${businessId}`),

  getFindingImpact: (findingId) =>
    apiClient.get(`/business-impact/findings/${findingId}`),

  simulateBusinessImpact: (payload) =>
    apiClient.post('/business-impact/simulate', payload),

  getBusinessImpactHistory: (businessId) =>
    apiClient.get(`/business-impact/history/${businessId}`),

  // Priority Advisor & Remediation Tracking
  getPriorityRoadmap: (businessId) =>
    apiClient.get(`/priority-advisor/${businessId}`),

  createRemediationTask: (payload) =>
    apiClient.post('/remediation-tasks', payload),

  listRemediationTasks: ({ businessId, status, priorityBucket } = {}) => {
    const params = new URLSearchParams();
    if (businessId) params.set('business_id', businessId);
    if (status) params.set('status', status);
    if (priorityBucket) params.set('priority_bucket', priorityBucket);
    const qs = params.toString();
    return apiClient.get(`/remediation-tasks${qs ? `?${qs}` : ''}`);
  },

  updateRemediationTask: (taskId, payload) =>
    apiClient.patch(`/remediation-tasks/${taskId}`, payload),

  requestRemediationVerification: (taskId, payload) =>
    apiClient.post(`/remediation-tasks/${taskId}/request-verification`, payload),

  runRemediationVerifyCheck: (taskId) =>
    apiClient.post(`/remediation-tasks/${taskId}/verify-check`, {}),

  listTaskVerifications: (taskId) =>
    apiClient.get(`/remediation-tasks/${taskId}/verifications`),

  // AI Security Assistant
  chatWithAssistant: (payload) =>
    apiClient.post('/ai-assistant/chat', payload),

  listAiConversations: (businessId) => {
    const qs = businessId ? `?business_id=${encodeURIComponent(businessId)}` : '';
    return apiClient.get(`/ai-assistant/conversations${qs}`);
  },

  getAiConversation: (conversationId) =>
    apiClient.get(`/ai-assistant/conversations/${conversationId}`),

  deleteAiConversation: (conversationId) =>
    apiClient.delete(`/ai-assistant/conversations/${conversationId}`),

  // Exposure Monitoring & Schedules
  getExposureOverview: (businessId) =>
    apiClient.get(`/exposure-monitoring/${businessId}`),

  getExposureTimeline: (businessId) =>
    apiClient.get(`/exposure-monitoring/${businessId}/timeline`),

  listMonitoringSchedules: (businessId) => {
    const qs = businessId ? `?business_id=${encodeURIComponent(businessId)}` : '';
    return apiClient.get(`/exposure-monitoring/schedules${qs}`);
  },

  createMonitoringSchedule: (payload) =>
    apiClient.post('/exposure-monitoring/schedules', payload),

  updateMonitoringSchedule: (scheduleId, payload) =>
    apiClient.patch(`/exposure-monitoring/schedules/${scheduleId}`, payload),

  getAttackSurfaceDiff: (businessId) =>
    apiClient.get(`/exposure-monitoring/${businessId}/diff`),

  captureAttackSurfaceSnapshot: (businessId) =>
    apiClient.post(`/exposure-monitoring/${businessId}/snapshot`, {}),

  // Security Posture, Executive Summary, Attack Surface Map, Notifications & Maturity
  getSecurityPosture: (businessId, recordSnapshot = true) =>
    apiClient.get(`/security-posture/${businessId}?record_snapshot=${recordSnapshot}`),

  getExecutiveSummary: (businessId) =>
    apiClient.get(`/executive-summary/${businessId}`),

  getAttackSurfaceMap: (businessId) =>
    apiClient.get(`/attack-surface-map/${businessId}`),

  listNotifications: (businessId, status) => {
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    return apiClient.get(`/notifications/${businessId}${qs}`);
  },

  updateNotificationStatus: (notificationId, status) =>
    apiClient.patch(`/notifications/${notificationId}`, { status }),

  markAllNotificationsRead: (businessId) =>
    apiClient.post(`/notifications/${businessId}/mark-all-read`, {}),

  submitMaturityAssessment: (payload) =>
    apiClient.post('/security-maturity', payload),

  getLatestMaturity: (businessId) =>
    apiClient.get(`/security-maturity/${businessId}`),

  listMaturityHistory: (businessId) =>
    apiClient.get(`/security-maturity/${businessId}/history`),

  // ReportLab PDF Reports
  generateReport: (payload) =>
    apiClient.post('/reports/generate', payload),

  listReports: (businessId) => {
    const qs = businessId ? `?business_id=${encodeURIComponent(businessId)}` : '';
    return apiClient.get(`/reports${qs}`);
  },

  async downloadReportPdf(reportId, fallbackName = 'sentinelscope-report.pdf') {
    const response = await fetch(`${API_BASE_URL}/reports/${reportId}/download`, {
      method: 'GET',
      credentials: 'include',
    });
    if (!response.ok) {
      let msg = 'Unable to download report PDF.';
      try {
        const errJson = await response.json();
        msg = errJson?.detail || msg;
      } catch {
        // ignore JSON parse errors
      }
      throw new Error(msg);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fallbackName;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    return true;
  },

  // Admin Operations
  getAdminOverview: () => apiClient.get('/admin/overview'),
  listAdminUsers: ({ role, search } = {}) => {
    const params = new URLSearchParams();
    if (role) params.set('role', role);
    if (search) params.set('search', search);
    const qs = params.toString();
    return apiClient.get(`/admin/users${qs ? `?${qs}` : ''}`);
  },
  createAdminUser: (payload) => apiClient.post('/admin/users', payload),
  updateUserRole: (userId, role) =>
    apiClient.patch(`/admin/users/${userId}/role`, { role }),
  updateUserStatus: (userId, isActive) =>
    apiClient.patch(`/admin/users/${userId}/status`, { is_active: isActive }),
  listAdminBusinesses: () => apiClient.get('/admin/businesses'),
  listAdminAnalysts: () => apiClient.get('/admin/analysts'),
  assignBusinessAnalysts: (businessId, analystIds) =>
    apiClient.post(`/admin/businesses/${businessId}/assign-analyst`, {
      analyst_ids: analystIds,
    }),
  listAuditLogs: ({ action, resourceType, actorRole, page = 1, pageSize = 25 } = {}) => {
    const params = new URLSearchParams();
    if (action) params.set('action', action);
    if (resourceType) params.set('resource_type', resourceType);
    if (actorRole) params.set('actor_role', actorRole);
    params.set('page', String(page));
    params.set('page_size', String(pageSize));
    return apiClient.get(`/admin/audit-logs?${params.toString()}`);
  },
  getSystemHealth: () => apiClient.get('/admin/system-health'),
};
