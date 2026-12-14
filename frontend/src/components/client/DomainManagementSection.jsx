import { useState } from 'react';
import {
  Check,
  Copy,
  Globe,
  Info,
  Plus,
  RefreshCw,
  ShieldCheck,
  Star,
  Trash2,
} from 'lucide-react';
import { AuthAlert } from '../auth';
import {
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  InputField,
  Modal,
  StatusBadge,
} from '../ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { DOMAIN_VERIFICATION_STATUS } from '../../services/clientWorkspaceService';
import { validateDomainHostname } from '../../utils/validation';

const DOMAIN_STATUS_BADGE = {
  [DOMAIN_VERIFICATION_STATUS.UNVERIFIED]: {
    label: 'Unverified',
    variant: 'medium',
  },
  [DOMAIN_VERIFICATION_STATUS.PENDING_DNS]: {
    label: 'Pending DNS Verification',
    variant: 'info',
  },
  [DOMAIN_VERIFICATION_STATUS.VERIFIED]: {
    label: 'Verified',
    variant: 'low',
  },
};

export default function DomainManagementSection() {
  const {
    businessProfile,
    domains,
    addDomain,
    setPrimaryDomain,
    requestDomainVerification,
    removeDomain,
  } = useClientWorkspace();
  const isDemo = Boolean(businessProfile?.isDemo);

  const [hostnameInput, setHostnameInput] = useState('');
  const [makePrimary, setMakePrimary] = useState(false);
  const [domainError, setDomainError] = useState('');
  const [feedback, setFeedback] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const [dnsModalDomainId, setDnsModalDomainId] = useState(null);
  const [copiedField, setCopiedField] = useState('');
  const [domainToDelete, setDomainToDelete] = useState(null);

  const selectedDnsDomain =
    domains.find((d) => d.id === dnsModalDomainId) || null;

  const handleAddDomain = async (e) => {
    e.preventDefault();
    setFeedback(null);

    const validationError = validateDomainHostname(hostnameInput, 'Domain');
    if (validationError) {
      setDomainError(validationError);
      return;
    }

    setDomainError('');
    setIsSubmitting(true);
    try {
      const shouldBePrimary = domains.length === 0 || makePrimary;
      await addDomain({
        hostname: hostnameInput,
        isPrimary: shouldBePrimary,
      });
      setHostnameInput('');
      setMakePrimary(false);
      setFeedback({
        type: 'success',
        message:
          'Domain added in Unverified state. Complete DNS TXT setup before backend verification.',
      });
    } catch (err) {
      setDomainError(err.message || 'Unable to add domain.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRequestVerification = async (domainId) => {
    setFeedback(null);
    try {
      const result = await requestDomainVerification(domainId);
      setFeedback({
        type: result?.verified ? 'success' : 'info',
        message:
          result?.message ||
          'DNS TXT verification checked against live DNS records.',
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to verify DNS TXT record.',
      });
    }
  };

  const handleSetPrimary = async (domainId) => {
    setFeedback(null);
    try {
      await setPrimaryDomain(domainId);
      setFeedback({
        type: 'success',
        message: 'Primary domain updated.',
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to update primary domain.',
      });
    }
  };

  const handleConfirmDelete = async () => {
    if (!domainToDelete) return;
    setFeedback(null);
    try {
      await removeDomain(domainToDelete.id);
      setFeedback({
        type: 'success',
        message: `Removed domain "${domainToDelete.hostname}".`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to remove domain.',
      });
    } finally {
      setDomainToDelete(null);
    }
  };

  const handleCopy = async (label, value) => {
    try {
      await navigator.clipboard?.writeText(value);
      setCopiedField(label);
      setTimeout(() => setCopiedField(''), 1800);
    } catch {
      // Clipboard may be unavailable in non-HTTPS/test contexts
    }
  };

  return (
    <div className="space-y-6">
      <AuthAlert
        type="info"
        title="DNS TXT Ownership Verification"
        message="Domains start unverified. Add the generated TXT record to your DNS configuration and run Verify DNS TXT to confirm ownership."
      />

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      {/* Add Domain Form */}
      <Card
        title="Add Authorized Domain"
        subtitle="Register your primary business domain and any additional domains within scope"
      >
        <form
          onSubmit={handleAddDomain}
          noValidate
          className="flex flex-col gap-4 sm:flex-row sm:items-end"
        >
          <div className="flex-1">
            <InputField
              id="add-domain-hostname"
              label="Domain Hostname"
              value={hostnameInput}
              onChange={(e) => {
                setHostnameInput(e.target.value);
                if (domainError) setDomainError('');
              }}
              placeholder="e.g., northstarretail.com"
              error={domainError}
              required
            />
          </div>

          {domains.length > 0 && (
            <label className="flex h-[42px] cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-[#111827] px-3.5 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={makePrimary}
                onChange={(e) => setMakePrimary(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-[#111827] text-[#3B82F6] focus:ring-[#3B82F6]"
              />
              <span>Set as primary domain</span>
            </label>
          )}

          <Button
            type="submit"
            variant="primary"
            size="lg"
            leftIcon={Plus}
            isLoading={isSubmitting}
          >
            Add Domain
          </Button>
        </form>
      </Card>

      {/* Registered Domains List */}
      <Card
        title="Authorized Domains"
        subtitle={`${domains.length} domain${domains.length === 1 ? '' : 's'} registered in this client workspace`}
      >
        {domains.length === 0 ? (
          <EmptyState
            variant="inline"
            icon={Globe}
            title="No domains configured yet"
            description="Add your primary domain above or save your Business Profile to generate DNS TXT ownership verification instructions."
          />
        ) : (
          <div className="space-y-3">
            {domains.map((domain) => {
              const statusMeta =
                DOMAIN_STATUS_BADGE[domain.verificationStatus] ||
                DOMAIN_STATUS_BADGE[DOMAIN_VERIFICATION_STATUS.UNVERIFIED];

              return (
                <div
                  key={domain.id}
                  className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-[#111827]/70 p-4 lg:flex-row lg:items-center lg:justify-between"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <Globe
                        className="h-4 w-4 shrink-0 text-[#06B6D4]"
                        aria-hidden="true"
                      />
                      <span className="truncate text-sm font-semibold text-slate-100">
                        {domain.hostname}
                      </span>
                      {domain.isPrimary && (
                        <StatusBadge variant="accent" size="sm" icon={Star}>
                          Primary Domain
                        </StatusBadge>
                      )}
                      <StatusBadge variant={statusMeta.variant} size="sm" dot>
                        {statusMeta.label}
                      </StatusBadge>
                    </div>

                    <p className="text-xs text-slate-400">
                      TXT Host:{' '}
                      <code className="rounded bg-[#172033] px-1.5 py-0.5 text-[11px] text-slate-200">
                        {domain.txtRecordName}
                      </code>
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      leftIcon={ShieldCheck}
                      onClick={() => setDnsModalDomainId(domain.id)}
                    >
                      DNS TXT Instructions
                    </Button>

                    {!domain.isPrimary && (
                      <>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => handleSetPrimary(domain.id)}
                        >
                          Make Primary
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          leftIcon={Trash2}
                          onClick={() => setDomainToDelete(domain)}
                          className="text-red-400 hover:bg-red-500/10 hover:text-red-300"
                        >
                          Remove
                        </Button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* DNS TXT Verification Instructions Modal */}
      <Modal
        isOpen={Boolean(selectedDnsDomain)}
        onClose={() => setDnsModalDomainId(null)}
        title="DNS TXT Domain Verification"
        subtitle={
          selectedDnsDomain
            ? `Ownership instructions for ${selectedDnsDomain.hostname}`
            : ''
        }
        size="lg"
        footer={
          selectedDnsDomain && (
            <>
              <Button
                variant="outline"
                onClick={() => setDnsModalDomainId(null)}
              >
                Close
              </Button>
              <Button
                variant="primary"
                leftIcon={RefreshCw}
                disabled={isDemo}
                onClick={() => handleRequestVerification(selectedDnsDomain.id)}
              >
                {isDemo ? 'DNS Verification Disabled (Demo)' : 'Verify DNS TXT'}
              </Button>
            </>
          )
        }
      >
        {selectedDnsDomain && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#111827] px-4 py-3">
              <div className="text-xs text-slate-400">
                Current Status for{' '}
                <span className="font-semibold text-slate-100">
                  {selectedDnsDomain.hostname}
                </span>
              </div>
              <StatusBadge
                variant={
                  DOMAIN_STATUS_BADGE[selectedDnsDomain.verificationStatus]
                    ?.variant || 'medium'
                }
                dot
              >
                {DOMAIN_STATUS_BADGE[selectedDnsDomain.verificationStatus]
                  ?.label || 'Unverified'}
              </StatusBadge>
            </div>

            <div className="space-y-2 text-xs leading-relaxed text-slate-300">
              <h3 className="text-sm font-semibold text-slate-100">
                Verification Steps
              </h3>
              <ol className="list-decimal space-y-1.5 pl-4 text-slate-400">
                <li>
                  Sign in to your domain registrar or DNS provider (e.g.,
                  Cloudflare, Namecheap, GoDaddy, Route 53).
                </li>
                <li>
                  Create a new <strong className="text-slate-200">TXT</strong>{' '}
                  record using the host and verification token below.
                </li>
                <li>
                  Wait for DNS propagation, then click{' '}
                  <strong className="text-slate-200">Verify DNS TXT</strong>{' '}
                  to check your live DNS TXT record.
                </li>
              </ol>
            </div>

            <div className="space-y-3 rounded-xl border border-slate-800 bg-[#111827] p-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <div className="text-[11px] font-medium uppercase text-slate-500">
                    Record Type
                  </div>
                  <div className="mt-1 font-mono text-xs font-semibold text-[#06B6D4]">
                    TXT
                  </div>
                </div>
                <div className="sm:col-span-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium uppercase text-slate-500">
                      Host / Name
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        handleCopy('host', selectedDnsDomain.txtRecordName)
                      }
                      className="inline-flex cursor-pointer items-center gap-1 text-[11px] font-medium text-[#3B82F6] hover:text-blue-400"
                    >
                      {copiedField === 'host' ? (
                        <>
                          <Check className="h-3 w-3" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" /> Copy
                        </>
                      )}
                    </button>
                  </div>
                  <div className="mt-1 break-all rounded bg-[#172033] px-2.5 py-1.5 font-mono text-xs text-slate-200">
                    {selectedDnsDomain.txtRecordName}
                  </div>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium uppercase text-slate-500">
                    TXT Value
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      handleCopy('value', selectedDnsDomain.txtRecordValue)
                    }
                    className="inline-flex cursor-pointer items-center gap-1 text-[11px] font-medium text-[#3B82F6] hover:text-blue-400"
                  >
                    {copiedField === 'value' ? (
                      <>
                        <Check className="h-3 w-3" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" /> Copy
                      </>
                    )}
                  </button>
                </div>
                <div className="mt-1 break-all rounded bg-[#172033] px-2.5 py-1.5 font-mono text-xs text-slate-200">
                  {selectedDnsDomain.txtRecordValue}
                </div>
              </div>
            </div>

            <div className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-[#0B1120]/80 px-3.5 py-3 text-xs text-slate-400">
              <Info
                className="mt-0.5 h-4 w-4 shrink-0 text-[#06B6D4]"
                aria-hidden="true"
              />
              <span>
                Domains remain <strong>Unverified</strong> or{' '}
                <strong>Pending DNS Verification</strong> until the backend
                confirms the matching TXT token in live DNS records.
              </span>
            </div>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        isOpen={Boolean(domainToDelete)}
        onClose={() => setDomainToDelete(null)}
        onConfirm={handleConfirmDelete}
        title="Remove Authorized Domain"
        description={
          domainToDelete
            ? `Are you sure you want to remove "${domainToDelete.hostname}" from your authorized domains?`
            : ''
        }
        confirmLabel="Remove Domain"
      />
    </div>
  );
}
