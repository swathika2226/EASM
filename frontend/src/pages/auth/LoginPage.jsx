import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { ArrowRight, Lock, Mail } from 'lucide-react';
import { AuthAlert, AuthLayout, FormField } from '../../components/auth';
import { Button } from '../../components/ui';
import { getDashboardPathForRole } from '../../constants/navigation';
import { useAuth } from '../../context/AuthContext';
import { validateEmail, validatePassword } from '../../utils/validation';

export default function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login } = useAuth();

  const initialEmail = location.state?.prefillEmail || '';
  const initialNotice = location.state?.notice || '';

  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState('');
  const [errors, setErrors] = useState({});
  const [formError, setFormError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const validateForm = () => {
    const nextErrors = {
      email: validateEmail(email),
      password: validatePassword(password, { minLength: 8 }),
    };
    setErrors(nextErrors);
    return !nextErrors.email && !nextErrors.password;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setFormError('');
    if (!validateForm()) return;

    setIsSubmitting(true);
    try {
      const user = await login({ email, password });
      setPassword('');
      navigate(getDashboardPathForRole(user?.role), { replace: true });
    } catch (err) {
      setFormError(err.message || 'Invalid email or password.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Sign in to SentinelScope"
      subtitle="Access your role-based attack surface intelligence workspace."
      footer={
        <span>
          New small business client?{' '}
          <Link
            to="/register"
            className="font-medium text-[#3B82F6] hover:text-[#60A5FA]"
          >
            Create a client account
          </Link>
        </span>
      }
    >
      <div className="space-y-5">
        {initialNotice && (
          <AuthAlert type="success" message={initialNotice} />
        )}

        {formError && <AuthAlert type="error" message={formError} />}

        <form onSubmit={handleSubmit} noValidate className="space-y-4">
          <FormField
            id="login-email"
            label="Work Email"
            type="email"
            icon={Mail}
            value={email}
            onChange={(e) => {
              setEmail(e.target.value);
              if (errors.email) setErrors((prev) => ({ ...prev, email: '' }));
            }}
            placeholder="you@company.com"
            autoComplete="email"
            error={errors.email}
            required
          />

          <FormField
            id="login-password"
            label="Password"
            type="password"
            icon={Lock}
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
              if (errors.password) {
                setErrors((prev) => ({ ...prev, password: '' }));
              }
            }}
            placeholder="Minimum 8 characters"
            autoComplete="current-password"
            error={errors.password}
            required
          />

          <div className="flex items-center justify-end">
            <Link
              to="/forgot-password"
              className="text-xs font-medium text-[#06B6D4] hover:text-cyan-300"
            >
              Forgot password?
            </Link>
          </div>

          <Button
            type="submit"
            variant="primary"
            size="lg"
            isLoading={isSubmitting}
            rightIcon={ArrowRight}
            className="w-full"
          >
            Sign In
          </Button>
        </form>
      </div>
    </AuthLayout>
  );
}
