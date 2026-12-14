import { apiClient } from './apiClient';

export const ASSET_TYPES = [
  'Domain',
  'Subdomain',
  'IP address',
  'Website',
  'API endpoint',
  'Server',
];

export const IMPORTANCE_LEVELS = ['Critical', 'High', 'Medium', 'Low'];

export const OWNERSHIP_STATUSES = [
  'Owned & Authorized',
  'Authorized Third-Party',
  'Pending Domain Verification',
];

export const INDUSTRY_OPTIONS = [
  'Retail & E-Commerce',
  'Healthcare & Clinics',
  'Financial & Accounting Services',
  'Technology & SaaS',
  'Professional & Legal Services',
  'Manufacturing & Logistics',
  'Hospitality & Food Services',
  'Education & Non-Profit',
  'Other',
];

export const BUSINESS_SIZE_OPTIONS = [
  '1–10 employees (Micro)',
  '11–50 employees (Small)',
  '51–200 employees (Medium)',
  '201–500 employees',
];

export const IT_AVAILABILITY_OPTIONS = [
  'No dedicated IT staff',
  'Outsourced / Part-time IT support',
  'Small internal IT team (1–3)',
  'Dedicated IT & Security team',
];

export const COMMON_BUSINESS_SERVICES = [
  'Public Website / Storefront',
  'Customer Portal',
  'Online Payments / Checkout',
  'Business Email & Collaboration',
  'Public APIs',
  'Remote Access / VPN',
  'Cloud Storage & Backups',
  'ERP / Accounting Systems',
];

export const DOMAIN_VERIFICATION_STATUS = {
  UNVERIFIED: 'unverified',
  PENDING_DNS: 'pending_dns',
  VERIFIED: 'verified',
};

export function normalizeDomainHostname(value) {
  return (value || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/\.+$/, '');
}

function mapBusinessFromApi(apiBusiness) {
  if (!apiBusiness) return null;
  return {
    id: apiBusiness.id,
    ownerId: apiBusiness.owner_id,
    isDemo: Boolean(apiBusiness.is_demo),
    demoKey: apiBusiness.demo_key || null,
    businessName: apiBusiness.business_name,
    primaryDomain: apiBusiness.primary_domain,
    industry: apiBusiness.industry,
    businessSize: apiBusiness.business_size,
    country: apiBusiness.country,
    description: apiBusiness.description,
    itTeamAvailability: apiBusiness.IT_team_availability,
    importantServices: apiBusiness.important_services || [],
    downtimeSensitivity: apiBusiness.downtime_sensitivity || 'Medium',
    customerDataSensitivity: apiBusiness.customer_data_sensitivity || 'Moderate',
    complianceObligations: apiBusiness.compliance_obligations || [],
    dailyOperatingHours: apiBusiness.daily_operating_hours || 'Business Hours (8x5)',
    estimatedDailyRevenue: apiBusiness.estimated_daily_revenue ?? null,
    employeeCount: apiBusiness.employee_count ?? null,
    customerCount: apiBusiness.customer_count ?? null,
    downtimeToleranceHours: apiBusiness.downtime_tolerance_hours ?? null,
    createdAt: apiBusiness.created_at,
    updatedAt: apiBusiness.updated_at,
  };
}

function mapBusinessToApi(profileInput) {
  return {
    business_name: profileInput.businessName.trim(),
    primary_domain: normalizeDomainHostname(profileInput.primaryDomain),
    industry: profileInput.industry,
    business_size: profileInput.businessSize,
    country: profileInput.country.trim(),
    description: (profileInput.description || '').trim(),
    IT_team_availability: profileInput.itTeamAvailability,
    important_services: Array.isArray(profileInput.importantServices)
      ? profileInput.importantServices
      : [],
    downtime_sensitivity: profileInput.downtimeSensitivity || 'Medium',
    customer_data_sensitivity:
      profileInput.customerDataSensitivity || 'Moderate',
    compliance_obligations: Array.isArray(profileInput.complianceObligations)
      ? profileInput.complianceObligations
      : [],
    daily_operating_hours:
      profileInput.dailyOperatingHours || 'Business Hours (8x5)',
  };
}

function mapDomainFromApi(apiDomain) {
  return {
    id: apiDomain.id,
    businessId: apiDomain.business_id,
    hostname: apiDomain.domain_name,
    isPrimary: apiDomain.domain_type === 'primary',
    domainType: apiDomain.domain_type,
    verificationStatus: apiDomain.verification_status,
    verificationMethod: apiDomain.verification_method,
    txtRecordName: apiDomain.txt_record_name,
    txtRecordValue: apiDomain.txt_record_value,
    createdAt: apiDomain.created_at,
    verifiedAt: apiDomain.verified_at || null,
    lastCheckAttemptAt: apiDomain.last_check_attempt_at || null,
  };
}

function mapAssetFromApi(apiAsset) {
  return {
    id: apiAsset.id,
    businessId: apiAsset.business_id,
    value: apiAsset.asset_name,
    type: apiAsset.asset_type,
    businessPurpose: apiAsset.purpose,
    importance: apiAsset.importance,
    ownershipStatus: apiAsset.authorization_status,
    description: apiAsset.description || '',
    source: apiAsset.source || 'client_provided',
    createdAt: apiAsset.created_at,
    updatedAt: apiAsset.updated_at || apiAsset.created_at,
  };
}

function mapAssetToApi(businessId, assetInput) {
  return {
    business_id: businessId,
    asset_name: assetInput.value.trim(),
    asset_type: assetInput.type,
    purpose: assetInput.businessPurpose.trim(),
    importance: assetInput.importance,
    authorization_status: assetInput.ownershipStatus,
    description: (assetInput.description || '').trim(),
  };
}

/**
 * Backend-connected client workspace service for Business Profile,
 * Domain Management (with live DNS TXT verification), and Asset Inventory.
 */
export const clientWorkspaceService = {
  async loadWorkspace(preferredBusinessId = null) {
    const rawBusinesses = await apiClient.get('/businesses');
    const businesses = Array.isArray(rawBusinesses)
      ? rawBusinesses.map(mapBusinessFromApi).filter(Boolean)
      : [];
    const businessProfile =
      (preferredBusinessId &&
        businesses.find((b) => b.id === preferredBusinessId)) ||
      businesses[0] ||
      null;

    if (!businessProfile) {
      return {
        businesses: [],
        businessId: null,
        businessProfile: null,
        domains: [],
        assets: [],
      };
    }

    const [domainDocs, assetPage] = await Promise.all([
      apiClient.get(`/domains/business/${businessProfile.id}`),
      apiClient.get(`/assets/business/${businessProfile.id}?page_size=100`),
    ]);

    const assetItems = Array.isArray(assetPage?.items)
      ? assetPage.items
      : Array.isArray(assetPage)
        ? assetPage
        : [];

    return {
      businesses,
      businessId: businessProfile.id,
      businessProfile,
      domains: (domainDocs || []).map(mapDomainFromApi),
      assets: assetItems.map(mapAssetFromApi),
    };
  },

  async saveBusinessProfile(existingBusinessId, profileInput) {
    const payload = mapBusinessToApi(profileInput);
    let savedId = existingBusinessId;
    if (existingBusinessId) {
      await apiClient.put(`/businesses/${existingBusinessId}`, payload);
    } else {
      const created = await apiClient.post('/businesses', payload);
      savedId = created?.id || null;
    }
    return this.loadWorkspace(savedId);
  },

  async seedDemoEnvironment() {
    const res = await apiClient.post('/demo/seed', {});
    const firstDemoId = res?.businesses?.[0]?.id || null;
    return this.loadWorkspace(firstDemoId);
  },

  async clearDemoEnvironment(preferredBusinessId = null) {
    await apiClient.delete('/demo/seed');
    return this.loadWorkspace(preferredBusinessId);
  },

  async addDomain(businessId, { hostname, isPrimary = false }) {
    if (!businessId) {
      throw new Error(
        'Save your Business Profile first before adding additional domains.'
      );
    }
    await apiClient.post('/domains', {
      business_id: businessId,
      domain_name: normalizeDomainHostname(hostname),
      domain_type: isPrimary ? 'primary' : 'additional',
      verification_method: 'dns_txt',
    });
    return this.loadWorkspace(businessId);
  },

  async setPrimaryDomain(domainId, businessId = null) {
    await apiClient.put(`/domains/${domainId}`, { domain_type: 'primary' });
    return this.loadWorkspace(businessId);
  },

  async verifyDomainDns(domainId, businessId = null) {
    const result = await apiClient.post(`/domains/${domainId}/verify`);
    const workspace = await this.loadWorkspace(businessId);
    return {
      workspace,
      verification: {
        verified: Boolean(result?.verified),
        message: result?.message || '',
      },
    };
  },

  async removeDomain(domainId, businessId = null) {
    await apiClient.delete(`/domains/${domainId}`);
    return this.loadWorkspace(businessId);
  },

  async createAsset(businessId, assetInput) {
    if (!businessId) {
      throw new Error(
        'Create and save your Business Profile before adding assets.'
      );
    }
    await apiClient.post('/assets', mapAssetToApi(businessId, assetInput));
    return this.loadWorkspace(businessId);
  },

  async updateAsset(assetId, assetInput, businessId = null) {
    await apiClient.put(`/assets/${assetId}`, {
      asset_name: assetInput.value.trim(),
      asset_type: assetInput.type,
      purpose: assetInput.businessPurpose.trim(),
      importance: assetInput.importance,
      authorization_status: assetInput.ownershipStatus,
      description: (assetInput.description || '').trim(),
    });
    return this.loadWorkspace(businessId);
  },

  async deleteAsset(assetId, businessId = null) {
    await apiClient.delete(`/assets/${assetId}`);
    return this.loadWorkspace(businessId);
  },

  async importAssets(businessId, validRows) {
    if (!businessId) {
      throw new Error(
        'Create and save your Business Profile before importing assets.'
      );
    }
    for (const row of validRows) {
      await apiClient.post('/assets', mapAssetToApi(businessId, row));
    }
    return this.loadWorkspace(businessId);
  },
};
