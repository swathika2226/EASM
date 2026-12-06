import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Lock,
  Mail,
  Shield,
  UserCheck,
  Building2,
} from 'lucide-react';
import { AuthAlert, AuthLayout, FormField } from '../../components/auth';
import { Button, StatusBadge } from '../../components/ui';
import {
  ROLES,
  ROLE_META,
  getDashboardPathForRole,
} from '../../constants/navigation';
import { useAuth } from '../../context/AuthContext';
import { validateEmail, validatePassword } from '../../utils/validation';

const DEMO_ROLE_BUTTONS = [
  {
    role: ROLES.ADMIN,
    label: 'Demo Admin',
    icon: Shield,
    hint: 'Platform & user governance',
  },
  {
    role: ROLES.CLIENT,
    label: 'Demo Client',
    icon: Building2,
    hint: 'Business attack surface',
  },
  {
    role: ROLES.ANALYST,
    label: 'Demo Security Analyst',
    icon: UserCheck,
    hint: 'Validation & review queue',
  },
];

export default function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { loginDemo } = useAuth();

  const initialEmail = location.state?.prefillEmail || '';
  const initialNotice = location.state?.notice || '';

  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState('');
  const [selectedRole, setSelectedRole] = useState(ROLES.CLIENT);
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

  const handleRoleSignIn = async (roleToUse, customEmail) => {
    setFormError('');
    setIsSubmitting(true);
    try {
      const session = await loginDemo({
        email: customEmail,
        role: roleToUse,
      });
      navigate(getDashboardPathForRole(session.role), { replace: true });
    } catch (err) {
      setFormError(err.message || 'Unable to start demo session.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setFormError('');
    if (!validateForm()) return;
    await handleRoleSignIn(selectedRole, email);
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
            helperText="Validated locally for demo access; never stored in plain text."
            required
          />

          <div className="space-y-1.5">
            <label
              htmlFor="login-role"
              className="block text-xs font-medium text-slate-300"
            >
              Demo Role
            </label>
            <select
              id="login-role"
              value={selectedRole}
              onChange={(e) => setSelectedRole(e.target.value)}
              className="block w-full rounded-lg border border-slate-700/90 bg-[#111827] px-3.5 py-2.5 text-sm text-slate-100 focus:border-[#3B82F6] focus:outline-none focus:ring-2 focus:ring-[#3B82F6]/30"
            >
              {Object.values(ROLE_META).map((roleItem) => (
                <option key={roleItem.id} value={roleItem.id}>
                  {roleItem.label} — {roleItem.portalName}
                </option>
              ))}
            </select>
          </div>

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
            Sign In (Demo)
          </Button>
        </form>

        {/* One-Click Role Switcher for Testing */}
        <div className="border-t border-slate-800 pt-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Quick Demo Access
            </span>
            <StatusBadge variant="neutral" size="sm">
              No Password Saved
            </StatusBadge>
          </div>

          <div className="grid grid-cols-1 gap-2">
            {DEMO_ROLE_BUTTONS.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.role}
                  type="button"
                  disabled={isSubmitting}
                  onClick={() => handleRoleSignIn(item.role)}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#111827]/80 px-3.5 py-2.5 text-left transition-colors hover:border-slate-700 hover:bg-slate-800/60 disabled:opacity-50 cursor-pointer"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-slate-700/80 bg-[#172033] text-[#06B6D4]">
                      <Icon className="h-4 w-4" aria-hidden="true" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-100">
                        {item.label}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate">
                        {item.hint}
                      </div>
                    </div>
                  </div>
                  <ArrowRight
                    className="h-4 w-4 shrink-0 text-slate-500"
                    aria-hidden="true"
                  />
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </AuthLayout>
  );
}
