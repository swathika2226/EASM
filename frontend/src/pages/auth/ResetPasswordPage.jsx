import { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowLeft, ArrowRight, Lock } from 'lucide-react';
import { AuthAlert, AuthLayout, FormField } from '../../components/auth';
import { Button } from '../../components/ui';
import { authService } from '../../services/authService';
import { validateStrongPassword } from '../../utils/validation';

export default function ResetPasswordPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const targetEmail = searchParams.get('email') || '';

  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [errors, setErrors] = useState({});
  const [formError, setFormError] = useState('');
  const [successMessage, setSuccessMessage] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const validateForm = () => {
    const nextErrors = {
      password: validateStrongPassword(password),
      confirmPassword: !confirmPassword
        ? 'Please confirm your new password.'
        : confirmPassword !== password
          ? 'Passwords do not match.'
          : '',
    };
    setErrors(nextErrors);
    return !nextErrors.password && !nextErrors.confirmPassword;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setFormError('');
    setSuccessMessage('');

    if (!validateForm()) return;

    setIsSubmitting(true);
    try {
      const response = await authService.resetDemoPassword();
      setSuccessMessage(response.message);
      setPassword('');
      setConfirmPassword('');
    } catch (err) {
      setFormError(err.message || 'Unable to reset password.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Reset Password"
      subtitle={
        targetEmail
          ? `Set a new password for ${targetEmail}`
          : 'Create a new password for your SentinelScope account.'
      }
      footer={
        <Link
          to="/login"
          className="inline-flex items-center gap-1.5 font-medium text-slate-300 hover:text-white"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Back to Sign In
        </Link>
      }
    >
      <div className="space-y-5">
        {formError && <AuthAlert type="error" message={formError} />}

        {successMessage ? (
          <div className="space-y-4">
            <AuthAlert
              type="success"
              title="Password Reset Preview Complete"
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
                    prefillEmail: targetEmail,
                    notice: 'Demo password reset verified. Sign in to continue.',
                  },
                })
              }
            >
              Continue to Sign In
            </Button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            <FormField
              id="reset-password"
              label="New Password"
              type="password"
              icon={Lock}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (errors.password) {
                  setErrors((prev) => ({ ...prev, password: '' }));
                }
              }}
              placeholder="At least 8 characters with letters & numbers"
              autoComplete="new-password"
              error={errors.password}
              required
            />

            <FormField
              id="reset-confirm-password"
              label="Confirm New Password"
              type="password"
              icon={Lock}
              value={confirmPassword}
              onChange={(e) => {
                setConfirmPassword(e.target.value);
                if (errors.confirmPassword) {
                  setErrors((prev) => ({ ...prev, confirmPassword: '' }));
                }
              }}
              placeholder="Re-enter your new password"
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
              Update Password (Demo)
            </Button>
          </form>
        )}
      </div>
    </AuthLayout>
  );
}
