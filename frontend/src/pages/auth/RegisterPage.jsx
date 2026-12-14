import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Building2, Lock, Mail, User } from 'lucide-react';
import { AuthAlert, AuthLayout, FormField } from '../../components/auth';
import { Button } from '../../components/ui';
import { getDashboardPathForRole } from '../../constants/navigation';
import { useAuth } from '../../context/AuthContext';
import {
  validateEmail,
  validateRequired,
  validateStrongPassword,
} from '../../utils/validation';

export default function RegisterPage() {
  const navigate = useNavigate();
  const { register } = useAuth();

  const [formData, setFormData] = useState({
    fullName: '',
    organizationName: '',
    email: '',
    password: '',
    confirmPassword: '',
  });
  const [errors, setErrors] = useState({});
  const [formError, setFormError] = useState('');
  const [successMessage, setSuccessMessage] = useState('');
  const [registeredEmail, setRegisteredEmail] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleChange = (field) => (e) => {
    const value = e.target.value;
    setFormData((prev) => ({ ...prev, [field]: value }));
    if (errors[field]) {
      setErrors((prev) => ({ ...prev, [field]: '' }));
    }
  };

  const validateForm = () => {
    const nextErrors = {
      fullName: validateRequired(formData.fullName, 'Full name'),
      organizationName: validateRequired(
        formData.organizationName,
        'Business name'
      ),
      email: validateEmail(formData.email),
      password: validateStrongPassword(formData.password),
      confirmPassword:
        !formData.confirmPassword
          ? 'Please confirm your password.'
          : formData.confirmPassword !== formData.password
            ? 'Passwords do not match.'
            : '',
    };
    setErrors(nextErrors);
    return Object.values(nextErrors).every((msg) => !msg);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setFormError('');
    setSuccessMessage('');

    if (!validateForm()) return;

    setIsSubmitting(true);
    try {
      const result = await register({
        fullName: formData.fullName,
        organizationName: formData.organizationName,
        email: formData.email,
        password: formData.password,
      });
      setRegisteredEmail(result.user?.email || formData.email.trim().toLowerCase());
      setSuccessMessage(result.message);
      setFormData((prev) => ({
        ...prev,
        password: '',
        confirmPassword: '',
      }));
      navigate(getDashboardPathForRole(result?.user?.role || 'client'), {
        replace: true,
      });
    } catch (err) {
      setFormError(err.message || 'Unable to complete client registration.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Client Registration"
      subtitle="Register a small business workspace on SentinelScope."
      footer={
        <span>
          Already have an account?{' '}
          <Link
            to="/login"
            className="font-medium text-[#3B82F6] hover:text-[#60A5FA]"
          >
            Sign in instead
          </Link>
        </span>
      }
    >
      <div className="space-y-5">
        {formError && <AuthAlert type="error" message={formError} />}

        {successMessage ? (
          <div className="space-y-4">
            <AuthAlert
              type="success"
              title="Account Registered"
              message={successMessage}
            />
            <Button
              variant="primary"
              size="lg"
              rightIcon={ArrowRight}
              className="w-full"
              onClick={() =>
                navigate('/login', {
                  state: {
                    prefillEmail: registeredEmail,
                    notice:
                      'Client account created. Sign in with your email and password to continue.',
                  },
                })
              }
            >
              Proceed to Sign In
            </Button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            <FormField
              id="register-name"
              label="Full Name"
              type="text"
              icon={User}
              value={formData.fullName}
              onChange={handleChange('fullName')}
              placeholder="Alex Rivera"
              autoComplete="name"
              error={errors.fullName}
              required
            />

            <FormField
              id="register-org"
              label="Business / Organization Name"
              type="text"
              icon={Building2}
              value={formData.organizationName}
              onChange={handleChange('organizationName')}
              placeholder="Northstar Retail LLC"
              autoComplete="organization"
              error={errors.organizationName}
              required
            />

            <FormField
              id="register-email"
              label="Work Email"
              type="email"
              icon={Mail}
              value={formData.email}
              onChange={handleChange('email')}
              placeholder="alex@northstarretail.com"
              autoComplete="email"
              error={errors.email}
              required
            />

            <FormField
              id="register-password"
              label="Password"
              type="password"
              icon={Lock}
              value={formData.password}
              onChange={handleChange('password')}
              placeholder="At least 8 characters with letters & numbers"
              autoComplete="new-password"
              error={errors.password}
              required
            />

            <FormField
              id="register-confirm-password"
              label="Confirm Password"
              type="password"
              icon={Lock}
              value={formData.confirmPassword}
              onChange={handleChange('confirmPassword')}
              placeholder="Re-enter your password"
              autoComplete="new-password"
              error={errors.confirmPassword}
              required
            />

            <Button
              type="submit"
              variant="primary"
              size="lg"
              isLoading={isSubmitting}
              rightIcon={ArrowRight}
              className="w-full"
            >
              Create Client Account
            </Button>
          </form>
        )}
      </div>
    </AuthLayout>
  );
}
