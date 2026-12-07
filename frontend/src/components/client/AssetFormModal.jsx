import { useEffect, useState } from 'react';
import { Save } from 'lucide-react';
import { AuthAlert } from '../auth';
import {
  Button,
  InputField,
  Modal,
  SelectField,
  TextareaField,
} from '../ui';
import {
  ASSET_TYPES,
  IMPORTANCE_LEVELS,
  OWNERSHIP_STATUSES,
} from '../../services/clientWorkspaceService';
import { validateAssetValue, validateRequired } from '../../utils/validation';

function getInitialAssetForm(asset) {
  return {
    value: asset?.value || '',
    type: asset?.type || ASSET_TYPES[0],
    businessPurpose: asset?.businessPurpose || '',
    importance: asset?.importance || 'High',
    ownershipStatus: asset?.ownershipStatus || OWNERSHIP_STATUSES[0],
    description: asset?.description || '',
  };
}

export default function AssetFormModal({
  isOpen,
  onClose,
  onSubmit,
  initialAsset = null,
}) {
  const isEditing = Boolean(initialAsset);
  const [formData, setFormData] = useState(() =>
    getInitialAssetForm(initialAsset)
  );
  const [errors, setErrors] = useState({});
  const [submitError, setSubmitError] = useState('');
  const [isSaving, setIsSaving] = useState(false);

  useEffect(() => {
    if (isOpen) {
      setFormData(getInitialAssetForm(initialAsset));
      setErrors({});
      setSubmitError('');
    }
  }, [isOpen, initialAsset]);

  const handleChange = (field) => (e) => {
    const value = e.target.value;
    setFormData((prev) => ({ ...prev, [field]: value }));
    if (errors[field]) {
      setErrors((prev) => ({ ...prev, [field]: '' }));
    }
  };

  const validate = () => {
    const nextErrors = {
      value: validateAssetValue(formData.value, formData.type),
      type: validateRequired(formData.type, 'Asset type'),
      businessPurpose: validateRequired(
        formData.businessPurpose,
        'Business purpose'
      ),
      importance: validateRequired(formData.importance, 'Importance'),
      ownershipStatus: validateRequired(
        formData.ownershipStatus,
        'Ownership / authorization status'
      ),
    };
    setErrors(nextErrors);
    return Object.values(nextErrors).every((msg) => !msg);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitError('');
    if (!validate()) return;

    setIsSaving(true);
    try {
      await onSubmit(formData);
      onClose();
    } catch (err) {
      setSubmitError(err.message || 'Unable to save asset.');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={isEditing ? 'Edit Authorized Asset' : 'Add Authorized Asset'}
      subtitle="Register an internet-facing asset provided by your organization."
      size="lg"
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={isSaving}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="asset-form"
            variant="primary"
            leftIcon={Save}
            isLoading={isSaving}
          >
            {isEditing ? 'Save Changes' : 'Add Asset'}
          </Button>
        </>
      }
    >
      <form
        id="asset-form"
        onSubmit={handleSubmit}
        noValidate
        className="space-y-4"
      >
        {submitError && <AuthAlert type="error" message={submitError} />}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <SelectField
            id="asset-type"
            label="Asset Type"
            value={formData.type}
            onChange={handleChange('type')}
            options={ASSET_TYPES}
            placeholder=""
            error={errors.type}
            required
          />

          <InputField
            id="asset-value"
            label="Asset Name / Value"
            value={formData.value}
            onChange={handleChange('value')}
            placeholder="e.g., portal.company.com or 203.0.113.10"
            error={errors.value}
            required
          />

          <SelectField
            id="asset-importance"
            label="Importance"
            value={formData.importance}
            onChange={handleChange('importance')}
            options={IMPORTANCE_LEVELS}
            placeholder=""
            error={errors.importance}
            required
          />

          <SelectField
            id="asset-ownership"
            label="Ownership / Authorization Status"
            value={formData.ownershipStatus}
            onChange={handleChange('ownershipStatus')}
            options={OWNERSHIP_STATUSES}
            placeholder=""
            error={errors.ownershipStatus}
            required
          />
        </div>

        <InputField
          id="asset-purpose"
          label="Business Purpose"
          value={formData.businessPurpose}
          onChange={handleChange('businessPurpose')}
          placeholder="e.g., Customer login portal, Public payment API"
          error={errors.businessPurpose}
          required
        />

        <TextareaField
          id="asset-description"
          label="Description"
          value={formData.description}
          onChange={handleChange('description')}
          placeholder="Optional context about hosting provider, owner, or operational role..."
          rows={3}
        />
      </form>
    </Modal>
  );
}
