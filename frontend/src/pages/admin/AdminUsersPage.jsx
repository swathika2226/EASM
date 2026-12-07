import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, UserPlus, Users } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  InputField,
  LoadingState,
  Modal,
  SelectField,
  StatusBadge,
  Table,
} from '../../components/ui';
import { intelligenceService } from '../../services/intelligenceService';

export default function AdminUsersPage() {
  const [users, setUsers] = useState([]);
  const [roleFilter, setRoleFilter] = useState('');
  const [search, setSearch] = useState('');
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [newUser, setNewUser] = useState({
    name: '',
    email: '',
    password: '',
    role: 'analyst',
    organization_name: '',
  });
  const [feedback, setFeedback] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);

  const loadUsers = useCallback(async () => {
    setIsLoading(true);
    try {
      const list = await intelligenceService.listAdminUsers({
        role: roleFilter || undefined,
        search: search || undefined,
      });
      setUsers(Array.isArray(list) ? list : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load platform users.',
      });
    } finally {
      setIsLoading(false);
    }
  }, [roleFilter, search]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const handleCreateUser = async (e) => {
    e.preventDefault();
    setIsSaving(true);
    setFeedback(null);
    try {
      await intelligenceService.createAdminUser(newUser);
      setFeedback({
        type: 'success',
        message: `Created ${newUser.role} account for ${newUser.email}.`,
      });
      setIsCreateOpen(false);
      setNewUser({
        name: '',
        email: '',
        password: '',
        role: 'analyst',
        organization_name: '',
      });
      await loadUsers();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to create user.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  const handleRoleChange = async (userId, nextRole) => {
    setFeedback(null);
    try {
      await intelligenceService.updateUserRole(userId, nextRole);
      setFeedback({ type: 'success', message: 'User role updated.' });
      await loadUsers();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to update role.',
      });
    }
  };

  const handleToggleStatus = async (userRow) => {
    setFeedback(null);
    try {
      await intelligenceService.updateUserStatus(
        userRow.id,
        !userRow.is_active
      );
      setFeedback({
        type: 'info',
        message: `${userRow.email} is now ${!userRow.is_active ? 'active' : 'deactivated'}.`,
      });
      await loadUsers();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to update user status.',
      });
    }
  };

  if (isLoading && users.length === 0) {
    return (
      <LoadingState
        title="Loading User Directory…"
        description="Fetching accounts and role assignments from MongoDB."
      />
    );
  }

  const columns = [
    { key: 'name', header: 'Name' },
    { key: 'email', header: 'Email' },
    {
      key: 'role',
      header: 'Role',
      render: (role, row) => (
        <select
          value={role}
          aria-label={`Role for ${row.email}`}
          onChange={(e) => handleRoleChange(row.id, e.target.value)}
          className="rounded border border-slate-700 bg-[#111827] px-2 py-1 text-xs text-slate-200"
        >
          <option value="client">client</option>
          <option value="analyst">analyst</option>
          <option value="admin">admin</option>
        </select>
      ),
    },
    {
      key: 'is_active',
      header: 'Status',
      render: (active) => (
        <StatusBadge variant={active ? 'low' : 'neutral'} size="sm" dot>
          {active ? 'Active' : 'Inactive'}
        </StatusBadge>
      ),
    },
    {
      key: 'id',
      header: 'Access Control',
      align: 'right',
      render: (_, row) => (
        <Button
          variant="outline"
          size="sm"
          onClick={() => handleToggleStatus(row)}
        >
          {row.is_active ? 'Deactivate' : 'Activate'}
        </Button>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Platform User Management
            </h2>
            <p className="text-sm text-slate-400">
              Provision user accounts, manage role permissions, and activate or
              suspend portal access.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              size="sm"
              leftIcon={UserPlus}
              onClick={() => setIsCreateOpen(true)}
            >
              Create User
            </Button>
            <Button
              variant="outline"
              size="sm"
              leftIcon={RefreshCw}
              onClick={loadUsers}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {feedback && (
        <AuthAlert type={feedback.type} message={feedback.message} />
      )}

      <Card>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <InputField
            id="user-search"
            label="Search Users"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Name or email..."
          />
          <SelectField
            id="user-role-filter"
            label="Filter by Role"
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value)}
            options={['client', 'analyst', 'admin']}
            placeholder="All Roles"
          />
        </div>
      </Card>

      <Table
        columns={columns}
        data={users}
        emptyState={{
          icon: Users,
          title: 'No matching users',
          description: 'Adjust your search or role filter.',
        }}
      />

      <Modal
        isOpen={isCreateOpen}
        onClose={() => setIsCreateOpen(false)}
        title="Provision New Account"
        subtitle="Admin user provisioning"
      >
        <form onSubmit={handleCreateUser} className="space-y-4">
          <InputField
            id="new-user-name"
            label="Full Name"
            value={newUser.name}
            onChange={(e) => setNewUser((p) => ({ ...p, name: e.target.value }))}
            required
          />
          <InputField
            id="new-user-email"
            label="Email Address"
            type="email"
            value={newUser.email}
            onChange={(e) =>
              setNewUser((p) => ({ ...p, email: e.target.value }))
            }
            required
          />
          <InputField
            id="new-user-password"
            label="Initial Password"
            type="password"
            value={newUser.password}
            onChange={(e) =>
              setNewUser((p) => ({ ...p, password: e.target.value }))
            }
            required
          />
          <SelectField
            id="new-user-role"
            label="Assigned Role"
            value={newUser.role}
            onChange={(e) => setNewUser((p) => ({ ...p, role: e.target.value }))}
            options={['client', 'analyst', 'admin']}
          />
          <div className="flex justify-end gap-2">
            <Button
              variant="outline"
              type="button"
              onClick={() => setIsCreateOpen(false)}
            >
              Cancel
            </Button>
            <Button variant="primary" type="submit" isLoading={isSaving}>
              Create Account
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
