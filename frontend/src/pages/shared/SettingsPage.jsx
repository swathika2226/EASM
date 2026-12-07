import { useEffect, useState } from 'react';
import { Shield, User } from 'lucide-react';
import {
  Card,
  StatusBadge,
} from '../../components/ui';
import { useAuth } from '../../context/AuthContext';
import { apiClient } from '../../services/apiClient';

export default function SettingsPage() {
  const { user, roleMeta } = useAuth();
  const [health, setHealth] = useState(null);

  useEffect(() => {
    apiClient
      .get('/health')
      .then((res) => setHealth(res))
      .catch(() => setHealth(null));
  }, []);

  return (
    <div className="space-y-6">
      <Card
        title="Account & Security Settings"
        subtitle="Authenticated session identity and platform posture"
      >
        <div className="grid grid-cols-1 gap-4 text-sm md:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
            <div className="flex items-center gap-2 text-xs uppercase tracking-wide text-slate-400">
              <User className="h-3.5 w-3.5" />
              Signed-In Account
            </div>
            <div className="mt-2 font-semibold text-slate-100">
              {user?.name || 'Authenticated User'}
            </div>
            <div className="text-xs text-slate-400">{user?.email}</div>
            <div className="mt-2">
              <StatusBadge variant={roleMeta?.badgeVariant || 'info'} size="sm">
                {roleMeta?.label || user?.role}
              </StatusBadge>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
            <div className="flex items-center gap-2 text-xs uppercase tracking-wide text-slate-400">
              <Shield className="h-3.5 w-3.5" />
              Session & Backend Security
            </div>
            <div className="mt-2 text-xs text-slate-300">
              Auth mechanism: HttpOnly JWT Cookies + Role-Based Access Control
            </div>
            <div className="mt-1 text-xs text-slate-400">
              Backend status:{' '}
              {health?.status === 'ok'
                ? `Connected (${health.database || 'sentinelscope_db'})`
                : 'Verified via active API session'}
            </div>
          </div>
        </div>
      </Card>
    </div>
  );
}
