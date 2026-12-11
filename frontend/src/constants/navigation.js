import {
  Activity,
  Award,
  Bell,
  Bot,
  Bug,
  Building2,
  ClipboardCheck,
  Database,
  FileSearch,
  FileText,
  FolderKanban,
  Gauge,
  GitCompare,
  Globe,
  History,
  Layers,
  LayoutDashboard,
  ListChecks,
  Network,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
  UserCheck,
  Users,
} from 'lucide-react';

export const ROLES = {
  ADMIN: 'admin',
  CLIENT: 'client',
  ANALYST: 'analyst',
};

export const ROLE_META = {
  [ROLES.ADMIN]: {
    id: ROLES.ADMIN,
    label: 'Admin',
    portalName: 'Administration Portal',
    dashboardPath: '/admin/dashboard',
    badgeVariant: 'info',
    description:
      'Platform governance, user and business onboarding, analyst assignment, and scan oversight.',
  },
  [ROLES.CLIENT]: {
    id: ROLES.CLIENT,
    label: 'Client',
    portalName: 'Client Workspace',
    dashboardPath: '/client/dashboard',
    badgeVariant: 'accent',
    description:
      'External attack surface mapping, shadow asset visibility, business impact, and reporting.',
  },
  [ROLES.ANALYST]: {
    id: ROLES.ANALYST,
    label: 'Security Analyst',
    portalName: 'Analyst Workbench',
    dashboardPath: '/analyst/dashboard',
    badgeVariant: 'low',
    description:
      'Assigned business reviews, asset verification, finding validation, and remediation tracking.',
  },
};

export function getDashboardPathForRole(role) {
  return ROLE_META[role]?.dashboardPath || '/login';
}

export const ADMIN_NAV_SECTIONS = [
  {
    id: 'admin-overview',
    label: 'Overview',
    items: [
      {
        id: 'admin-dashboard',
        label: 'Admin Dashboard',
        path: '/admin/dashboard',
        icon: LayoutDashboard,
        description:
          'Platform-wide operational readiness, account governance, and system oversight.',
      },
    ],
  },
  {
    id: 'admin-management',
    label: 'Directory & Access',
    items: [
      {
        id: 'user-management',
        label: 'User Management',
        path: '/admin/users',
        icon: Users,
        description:
          'Manage platform user accounts, role assignments, and access states.',
      },
      {
        id: 'business-management',
        label: 'Business Management',
        path: '/admin/businesses',
        icon: Building2,
        description:
          'Onboard client organizations, verify domain scopes, and manage workspaces.',
      },
      {
        id: 'analyst-management',
        label: 'Analyst Management',
        path: '/admin/analysts',
        icon: UserCheck,
        description:
          'Assign security analysts to client businesses and review workload capacity.',
      },
    ],
  },
  {
    id: 'admin-operations',
    label: 'Operations & Audit',
    items: [
      {
        id: 'scan-monitoring',
        label: 'Scan Monitoring',
        path: '/admin/scans',
        icon: Radar,
        description:
          'Oversee scheduled and active external discovery queues across workspaces.',
      },
      {
        id: 'system-activity',
        label: 'System Activity',
        path: '/admin/activity',
        icon: Activity,
        description:
          'Audit authentication events, configuration updates, and platform logs.',
      },
      {
        id: 'audit-logs',
        label: 'Audit Logs',
        path: '/admin/audit-logs',
        icon: ClipboardCheck,
        description:
          'Search non-sensitive user, scan, verification, and security audit records.',
      },
      {
        id: 'admin-settings',
        label: 'Settings',
        path: '/admin/settings',
        icon: Settings,
        description:
          'Configure global security policies, session defaults, and platform settings.',
      },
    ],
  },
];

export const CLIENT_NAV_SECTIONS = [
  {
    id: 'client-overview',
    label: 'Overview',
    items: [
      {
        id: 'client-dashboard',
        label: 'Client Dashboard',
        path: '/client/dashboard',
        icon: LayoutDashboard,
        description:
          'Central workspace overview for external attack surface posture and readiness.',
      },
      {
        id: 'security-posture',
        label: 'Security Posture Score',
        path: '/client/security-posture',
        icon: Gauge,
        description:
          'Weighted 0–100 security posture score, trend history, and scoring methodology.',
      },
    ],
  },
  {
    id: 'client-discovery',
    label: 'Surface & Risk',
    items: [
      {
        id: 'business-profile',
        label: 'Business Profile',
        path: '/client/business-profile',
        icon: Building2,
        description:
          'Define organization domains, industry context, and critical business assets.',
      },
      {
        id: 'asset-inventory',
        label: 'Asset Inventory',
        path: '/client/asset-inventory',
        icon: Database,
        description:
          'Register, import, and manage client-provided authorized external assets.',
      },
      {
        id: 'asset-discovery',
        label: 'Asset Discovery',
        path: '/client/asset-discovery',
        icon: Globe,
        description:
          'Map internet-facing domains, subdomains, IP ranges, and public services.',
      },
      {
        id: 'shadow-assets',
        label: 'Shadow Assets',
        path: '/client/shadow-assets',
        icon: Layers,
        description:
          'Identify unmanaged, forgotten, or unverified external-facing infrastructure.',
      },
      {
        id: 'attack-surface-map',
        label: 'Attack Surface Map',
        path: '/client/attack-surface-map',
        icon: Network,
        description:
          'Interactive visual relationship map connecting domains, assets, ports, and findings.',
      },
      {
        id: 'security-assessment',
        label: 'Security Assessment',
        path: '/client/security-assessment',
        icon: ShieldAlert,
        description:
          'Evaluate exposed services, misconfigurations, and external risk findings.',
      },
      {
        id: 'vulnerability-intelligence',
        label: 'Vulnerability Intelligence',
        path: '/client/vulnerability-intelligence',
        icon: Bug,
        description:
          'Inspect CVE references, CVSS scores, affected software, and exploitation context.',
      },
    ],
  },
  {
    id: 'client-intelligence',
    label: 'Intelligence & Impact',
    items: [
      {
        id: 'business-impact',
        label: 'Business Impact',
        path: '/client/business-impact',
        icon: TrendingUp,
        description:
          'Translate technical exposures into operational and business risk context.',
      },
      {
        id: 'priority-advisor',
        label: 'Priority Advisor',
        path: '/client/priority-advisor',
        icon: ListChecks,
        description:
          'Structured remediation sequencing and 7/30/90-day roadmap for small business teams.',
      },
      {
        id: 'ai-assistant',
        label: 'AI Assistant',
        path: '/client/ai-assistant',
        icon: Bot,
        description:
          'Evidence-based security guidance and plain-language risk explanations.',
      },
      {
        id: 'security-maturity',
        label: 'Security Maturity',
        path: '/client/security-maturity',
        icon: Award,
        description:
          'Questionnaire-based 8-domain security maturity assessment and guidance.',
      },
    ],
  },
  {
    id: 'client-operations',
    label: 'Operations',
    items: [
      {
        id: 'exposure-monitoring',
        label: 'Exposure Monitoring',
        path: '/client/exposure-monitoring',
        icon: Activity,
        description:
          'Continuous tracking of external changes and newly exposed endpoints.',
      },
      {
        id: 'change-detection',
        label: 'Change Detection',
        path: '/client/change-detection',
        icon: GitCompare,
        description:
          'Compare latest and previous attack surface snapshots for drift and score changes.',
      },
      {
        id: 'client-remediation-tracking',
        label: 'Remediation Tracking',
        path: '/client/remediation-tracking',
        icon: ClipboardCheck,
        description:
          'Track fix progress, assign owners, and verify closure with non-invasive checks.',
      },
      {
        id: 'notifications',
        label: 'Notifications',
        path: '/client/notifications',
        icon: Bell,
        description:
          'Real-time alerts for shadow assets, critical findings, and expiring SSL certificates.',
      },
      {
        id: 'scan-history',
        label: 'Scan History',
        path: '/client/scan-history',
        icon: History,
        description:
          'Chronological log of discovery, service, and vulnerability assessments.',
      },
      {
        id: 'client-reports',
        label: 'Reports',
        path: '/client/reports',
        icon: FileText,
        description:
          'Executive summaries and technical attack surface reports for stakeholders.',
      },
      {
        id: 'client-settings',
        label: 'Settings',
        path: '/client/settings',
        icon: Settings,
        description:
          'Workspace preferences, notification defaults, and platform configuration.',
      },
    ],
  },
];

export const ANALYST_NAV_SECTIONS = [
  {
    id: 'analyst-overview',
    label: 'Overview',
    items: [
      {
        id: 'analyst-dashboard',
        label: 'Analyst Dashboard',
        path: '/analyst/dashboard',
        icon: LayoutDashboard,
        description:
          'Analyst review queue, assigned business coverage, and validation readiness.',
      },
    ],
  },
  {
    id: 'analyst-work',
    label: 'Review & Validation',
    items: [
      {
        id: 'assigned-businesses',
        label: 'Assigned Businesses',
        path: '/analyst/businesses',
        icon: FolderKanban,
        description:
          'Inspect client organizations assigned to your security analyst queue.',
      },
      {
        id: 'asset-review',
        label: 'Asset Review',
        path: '/analyst/asset-review',
        icon: FileSearch,
        description:
          'Verify discovered domains, services, and potential shadow infrastructure.',
      },
      {
        id: 'finding-validation',
        label: 'Finding Validation',
        path: '/analyst/finding-validation',
        icon: ShieldCheck,
        description:
          'Confirm exposure evidence, rule out false positives, and annotate findings.',
      },
      {
        id: 'risk-assessment-review',
        label: 'Risk Assessment Review',
        path: '/analyst/risk-review',
        icon: ShieldAlert,
        description:
          'Validate severity ratings and business impact context before client delivery.',
      },
      {
        id: 'remediation-tracking',
        label: 'Remediation Tracking',
        path: '/analyst/remediation',
        icon: ClipboardCheck,
        description:
          'Track mitigation progress and verify closure of prioritized exposures.',
      },
    ],
  },
  {
    id: 'analyst-reporting',
    label: 'Reporting & Preferences',
    items: [
      {
        id: 'analyst-reports',
        label: 'Reports',
        path: '/analyst/reports',
        icon: FileText,
        description:
          'Prepare and review technical and executive assessment reports.',
      },
      {
        id: 'analyst-settings',
        label: 'Settings',
        path: '/analyst/settings',
        icon: Settings,
        description:
          'Analyst workspace preferences and review notification settings.',
      },
    ],
  },
];

export const ROLE_NAV_SECTIONS = {
  [ROLES.ADMIN]: ADMIN_NAV_SECTIONS,
  [ROLES.CLIENT]: CLIENT_NAV_SECTIONS,
  [ROLES.ANALYST]: ANALYST_NAV_SECTIONS,
};

// Backwards-compatible exports for Phase 1 references
export const NAV_SECTIONS = CLIENT_NAV_SECTIONS;
export const NAV_ITEMS = CLIENT_NAV_SECTIONS.flatMap((section) => section.items);
