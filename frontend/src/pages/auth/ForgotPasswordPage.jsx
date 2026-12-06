import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, ArrowRight, Mail } from 'lucide-react';
import { AuthAlert, AuthLayout, FormField } from '../../components/auth';
import { Button } from '../../components/ui';
import { authService } from '../../services/authService';
import { validateEmail } from '../../utils/validation';

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [successData, setSuccessData] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const emailError = validateEmail(email);
    if (emailError) {
      setError(emailError);
      return;
    }

    setError('');
    setIsSubmitting(true);
    try {
      const response = await authService.requestPasswordReset({ email });
      setSuccessData(response);
    } catch (err) {
      setError(err.message || 'Unable to process password reset request.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Forgot Password"
      subtitle="Enter your work email to preview the password recovery workflow."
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
        {error && <AuthAlert type="error" message={error} />}

        {successData ? (
          <div className="space-y-4">
            <AuthAlert
              type="success"
              title="Reset Instructions Preview"
              message={successData.message}
            />
            <Link
              to={`/reset-password?email=${encodeURIComponent(successData.email)}&token=demo-preview`}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-[#3B82F6] bg-[#3B82F6] px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#2563EB]"
            >
              <span>Open Reset Password Page</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
          </div>
        ) : (
          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            <FormField
              id="forgot-email"
              label="Account Email"
              type="email"
              icon={Mail}
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                if (error) setError('');
              }}
              placeholder="you@company.com"
              autoComplete="email"
              error={error}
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
              Request Reset Link (Demo)
            </Button>
          </form>
        )}
      </div>
    </AuthLayout>
  );
}
