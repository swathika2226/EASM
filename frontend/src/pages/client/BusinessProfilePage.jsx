import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Building2,
  CheckCircle2,
  Edit3,
  Globe,
  Plus,
  Save,
  X,
} from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import DomainManagementSection from '../../components/client/DomainManagementSection';
import {
  Button,
  Card,
  InputField,
  LoadingState,
  SelectField,
  StatusBadge,
  TextareaField,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import {
  BUSINESS_SIZE_OPTIONS,
  COMMON_BUSINESS_SERVICES,
  INDUSTRY_OPTIONS,
  IT_AVAILABILITY_OPTIONS,
} from '../../services/clientWorkspaceService';
import {
  validateDomainHostname,
  validateRequired,
} from '../../utils/validation';

function buildInitialForm(profile) {
  return {
    businessName: profile?.businessName || '',
    primaryDomain: profile?.primaryDomain || '',
    industry: profile?.industry || '',
    businessSize: profile?.businessSize || '',
    country: profile?.country || '',
    description: profile?.description || '',
    itTeamAvailability: profile?.itTeamAvailability || '',
    importantServices: Array.isArray(profile?.importantServices)
      ? profile.importantServices
      : [],
    downtimeSensitivity: profile?.downtimeSensitivity || 'Medium',
    customerDataSensitivity: profile?.customerDataSensitivity || 'Moderate',
    complianceObligations: Array.isArray(profile?.complianceObligations)
      ? profile.complianceObligations
      : [],
    dailyOperatingHours:
      profile?.dailyOperatingHours || 'Business Hours (8x5)',
  };
}

export default function BusinessProfilePage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab =
    searchParams.get('tab') === 'domains' ? 'domains' : 'profile';

  const {
    businessProfile,
    domains,
    profileCompletion,
    isLoading,
    workspaceError,
    saveBusinessProfile,
  } = useClientWorkspace();

  const [isEditing, setIsEditing] = useState(false);
  const [formData, setFormData] = useState(() =>
    buildInitialForm(businessProfile)
  );
  const [customService, setCustomService] = useState('');
  const [errors, setErrors] = useState({});
  const [feedback, setFeedback] = useState(null);
  const [isSaving, setIsSaving] = useState(false);

  useEffect(() => {
    setFormData(buildInitialForm(businessProfile));
    if (!businessProfile) {
      setIsEditing(true);
    }
  }, [businessProfile]);

  const setActiveTab = (tab) => {
    setSearchParams(tab === 'domains' ? { tab: 'domains' } : {});
  };

  const handleFieldChange = (field) => (e) => {
    const value = e.target.value;
    setFormData((prev) => ({ ...prev, [field]: value }));
    if (errors[field]) {
      setErrors((prev) => ({ ...prev, [field]: '' }));
    }
  };

  const toggleService = (service) => {
    setFormData((prev) => {
      const exists = prev.importantServices.includes(service);
      const nextServices = exists
        ? prev.importantServices.filter((item) => item !== service)
        : [...prev.importantServices, service];
      return { ...prev, importantServices: nextServices };
    });
    if (errors.importantServices) {
      setErrors((prev) => ({ ...prev, importantServices: '' }));
    }
  };

  const handleAddCustomService = () => {
    const trimmed = customService.trim();
    if (!trimmed) return;
    if (!formData.importantServices.includes(trimmed)) {
      setFormData((prev) => ({
        ...prev,
        importantServices: [...prev.importantServices, trimmed],
      }));
    }
    setCustomService('');
    if (errors.importantServices) {
      setErrors((prev) => ({ ...prev, importantServices: '' }));
    }
  };

  const validateForm = () => {
    const nextErrors = {
      businessName: validateRequired(formData.businessName, 'Business name'),
      primaryDomain: validateDomainHostname(
        formData.primaryDomain,
        'Primary domain'
      ),
      industry: validateRequired(
        formData.industry,
        'Business industry / category'
      ),
      businessSize: validateRequired(formData.businessSize, 'Business size'),
      country: validateRequired(formData.country, 'Country'),
      description: validateRequired(
        formData.description,
        'Company description'
      ),
      itTeamAvailability: validateRequired(
        formData.itTeamAvailability,
        'IT team availability'
      ),
      importantServices:
        formData.importantServices.length === 0
          ? 'Select or add at least one important business service.'
          : '',
    };
    setErrors(nextErrors);
    return Object.values(nextErrors).every((msg) => !msg);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setFeedback(null);

    if (!validateForm()) {
      setFeedback({
        type: 'error',
        message: 'Please fix the highlighted profile fields before saving.',
      });
      return;
    }

    setIsSaving(true);
    try {
      await saveBusinessProfile(formData);
      setIsEditing(false);
      setFeedback({
        type: 'success',
        message:
          'Business profile saved. Your primary domain has been synced to Domain Management (unverified).',
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to save business profile.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  if (isLoading) {
    return (
      <LoadingState
        title="Loading Business Profile…"
        description="Fetching workspace profile and authorized domains."
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* Header & Section Tabs */}
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-lg font-semibold tracking-tight text-slate-100">
                Business Profile &amp; Domain Scope
              </h2>
              <StatusBadge
                variant={profileCompletion.isComplete ? 'low' : 'medium'}
                size="sm"
                dot
              >
                {profileCompletion.isComplete
                  ? 'Profile Complete'
                  : `${profileCompletion.completedCount}/${profileCompletion.totalCount} Fields Completed`}
              </StatusBadge>
            </div>
            <p className="text-sm text-slate-400">
              Define your organization context, critical services, and
              authorized domain boundaries for future external mapping.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-[#111827] p-1">
            <button
              type="button"
              onClick={() => setActiveTab('profile')}
              className={`inline-flex cursor-pointer items-center gap-2 rounded-md px-3.5 py-2 text-xs font-medium transition-colors ${
                activeTab === 'profile'
                  ? 'bg-[#172033] text-slate-100 border border-slate-700/80'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Building2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Business Profile</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('domains')}
              className={`inline-flex cursor-pointer items-center gap-2 rounded-md px-3.5 py-2 text-xs font-medium transition-colors ${
                activeTab === 'domains'
                  ? 'bg-[#172033] text-slate-100 border border-slate-700/80'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Globe className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Domain Management ({domains.length})</span>
            </button>
          </div>
        </div>
      </Card>

      {workspaceError && (
        <AuthAlert
          type="info"
          title="Backend Sync Notice"
          message={workspaceError}
        />
      )}

      {activeTab === 'domains' ? (
        <DomainManagementSection />
      ) : (
        <div className="space-y-6">
          {feedback && (
            <AuthAlert type={feedback.type} message={feedback.message} />
          )}

          {!isEditing && businessProfile ? (
            <Card
              title="Saved Business Profile"
              subtitle="Client-provided organization details"
              action={
                <Button
                  variant="outline"
                  size="sm"
                  leftIcon={Edit3}
                  onClick={() => {
                    setFeedback(null);
                    setIsEditing(true);
                  }}
                >
                  Edit Profile
                </Button>
              }
            >
              <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
                <ProfileSummaryItem
                  label="Business Name"
                  value={businessProfile.businessName}
                />
                <ProfileSummaryItem
                  label="Primary Domain"
                  value={businessProfile.primaryDomain}
                />
                <ProfileSummaryItem
                  label="Industry / Category"
                  value={businessProfile.industry}
                />
                <ProfileSummaryItem
                  label="Business Size"
                  value={businessProfile.businessSize}
                />
                <ProfileSummaryItem
                  label="Country"
                  value={businessProfile.country}
                />
                <ProfileSummaryItem
                  label="IT Team Availability"
                  value={businessProfile.itTeamAvailability}
                />
                <ProfileSummaryItem
                  label="Downtime Sensitivity"
                  value={businessProfile.downtimeSensitivity || 'Medium'}
                />
                <ProfileSummaryItem
                  label="Customer Data Sensitivity"
                  value={businessProfile.customerDataSensitivity || 'Moderate'}
                />
                <ProfileSummaryItem
                  label="Daily Operating Hours"
                  value={
                    businessProfile.dailyOperatingHours ||
                    'Business Hours (8x5)'
                  }
                />
                <ProfileSummaryItem
                  label="Compliance Obligations"
                  value={
                    businessProfile.complianceObligations?.length > 0
                      ? businessProfile.complianceObligations.join(', ')
                      : 'None specified'
                  }
                />
                <div className="md:col-span-2">
                  <ProfileSummaryItem
                    label="Company Description"
                    value={businessProfile.description}
                  />
                </div>
                <div className="md:col-span-2">
                  <div className="text-xs font-medium uppercase tracking-wide text-slate-400">
                    Important Business Services
                  </div>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {businessProfile.importantServices.map((service) => (
                      <StatusBadge
                        key={service}
                        variant="accent"
                        size="md"
                        icon={CheckCircle2}
                      >
                        {service}
                      </StatusBadge>
                    ))}
                  </div>
                </div>
              </div>
            </Card>
          ) : (
            <Card
              title={
                businessProfile
                  ? 'Edit Business Profile'
                  : 'Create Business Profile'
              }
              subtitle="Provide your small business details to establish external risk context"
            >
              <form onSubmit={handleSubmit} noValidate className="space-y-5">
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  <InputField
                    id="business-name"
                    label="Business Name"
                    value={formData.businessName}
                    onChange={handleFieldChange('businessName')}
                    placeholder="e.g., Northstar Retail LLC"
                    error={errors.businessName}
                    required
                  />

                  <InputField
                    id="primary-domain"
                    label="Primary Domain"
                    value={formData.primaryDomain}
                    onChange={handleFieldChange('primaryDomain')}
                    placeholder="e.g., northstarretail.com"
                    error={errors.primaryDomain}
                    helperText="Added to Domain Management for future DNS TXT verification."
                    required
                  />

                  <SelectField
                    id="business-industry"
                    label="Business Industry / Category"
                    value={formData.industry}
                    onChange={handleFieldChange('industry')}
                    options={INDUSTRY_OPTIONS}
                    placeholder="Select industry"
                    error={errors.industry}
                    required
                  />

                  <SelectField
                    id="business-size"
                    label="Business Size"
                    value={formData.businessSize}
                    onChange={handleFieldChange('businessSize')}
                    options={BUSINESS_SIZE_OPTIONS}
                    placeholder="Select organization size"
                    error={errors.businessSize}
                    required
                  />

                  <InputField
                    id="business-country"
                    label="Country"
                    value={formData.country}
                    onChange={handleFieldChange('country')}
                    placeholder="e.g., United States"
                    error={errors.country}
                    required
                  />

                  <SelectField
                    id="it-availability"
                    label="IT Team Availability"
                    value={formData.itTeamAvailability}
                    onChange={handleFieldChange('itTeamAvailability')}
                    options={IT_AVAILABILITY_OPTIONS}
                    placeholder="Select IT support model"
                    error={errors.itTeamAvailability}
                    required
                  />

                  <SelectField
                    id="downtime-sensitivity"
                    label="Downtime Sensitivity"
                    value={formData.downtimeSensitivity}
                    onChange={handleFieldChange('downtimeSensitivity')}
                    options={['Low', 'Medium', 'High', 'Critical']}
                  />

                  <SelectField
                    id="customer-data-sensitivity"
                    label="Customer Data Sensitivity"
                    value={formData.customerDataSensitivity}
                    onChange={handleFieldChange('customerDataSensitivity')}
                    options={['Low', 'Moderate', 'High']}
                  />
                </div>

                <TextareaField
                  id="company-description"
                  label="Company Description"
                  value={formData.description}
                  onChange={handleFieldChange('description')}
                  placeholder="Briefly describe your business operations, customer-facing systems, and digital footprint..."
                  rows={3}
                  error={errors.description}
                  required
                />

                {/* Important Business Services */}
                <div className="space-y-2.5">
                  <label className="block text-xs font-medium text-slate-300">
                    Important Business Services{' '}
                    <span className="text-red-400">*</span>
                  </label>
                  <div className="flex flex-wrap gap-2">
                    {COMMON_BUSINESS_SERVICES.map((service) => {
                      const selected =
                        formData.importantServices.includes(service);
                      return (
                        <button
                          key={service}
                          type="button"
                          onClick={() => toggleService(service)}
                          className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                            selected
                              ? 'border-[#3B82F6] bg-[#3B82F6]/15 text-blue-300'
                              : 'border-slate-700/80 bg-[#111827] text-slate-400 hover:border-slate-600 hover:text-slate-200'
                          }`}
                        >
                          <span>{service}</span>
                        </button>
                      );
                    })}
                  </div>

                  {/* Custom services added */}
                  {formData.importantServices.filter(
                    (s) => !COMMON_BUSINESS_SERVICES.includes(s)
                  ).length > 0 && (
                    <div className="flex flex-wrap gap-2 pt-1">
                      {formData.importantServices
                        .filter((s) => !COMMON_BUSINESS_SERVICES.includes(s))
                        .map((service) => (
                          <span
                            key={service}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-[#06B6D4]/40 bg-[#06B6D4]/10 px-3 py-1 text-xs font-medium text-cyan-300"
                          >
                            <span>{service}</span>
                            <button
                              type="button"
                              onClick={() => toggleService(service)}
                              className="cursor-pointer hover:text-white"
                              aria-label={`Remove ${service}`}
                            >
                              <X className="h-3 w-3" />
                            </button>
                          </span>
                        ))}
                    </div>
                  )}

                  <div className="flex flex-col gap-2 pt-1 sm:flex-row sm:items-center">
                    <input
                      type="text"
                      value={customService}
                      onChange={(e) => setCustomService(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          handleAddCustomService();
                        }
                      }}
                      placeholder="Add another critical service (e.g., Telehealth Portal)"
                      className="flex-1 rounded-lg border border-slate-700/90 bg-[#111827] px-3.5 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-[#3B82F6] focus:outline-none"
                    />
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      leftIcon={Plus}
                      onClick={handleAddCustomService}
                    >
                      Add Service
                    </Button>
                  </div>

                  {errors.importantServices && (
                    <p className="text-xs text-red-400" role="alert">
                      {errors.importantServices}
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-800 pt-4">
                  {businessProfile && (
                    <Button
                      variant="outline"
                      onClick={() => {
                        setFormData(buildInitialForm(businessProfile));
                        setErrors({});
                        setFeedback(null);
                        setIsEditing(false);
                      }}
                    >
                      Cancel
                    </Button>
                  )}
                  <Button
                    type="submit"
                    variant="primary"
                    leftIcon={Save}
                    isLoading={isSaving}
                  >
                    Save Business Profile
                  </Button>
                </div>
              </form>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}

function ProfileSummaryItem({ label, value }) {
  return (
    <div className="rounded-lg border border-slate-800/80 bg-[#111827]/60 px-4 py-3">
      <div className="text-[11px] font-medium uppercase tracking-wide text-slate-400">
        {label}
      </div>
      <div className="mt-1 text-sm text-slate-100">
        {value || <span className="text-slate-500">Not provided</span>}
      </div>
    </div>
  );
}
