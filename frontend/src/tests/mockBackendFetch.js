import { vi } from 'vitest';

function createJsonResponse(status, data) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (header) =>
        header.toLowerCase() === 'content-type' ? 'application/json' : null,
    },
    json: async () => data,
  };
}

/**
 * Reusable in-memory FastAPI contract mock for Vitest verifying real HTTP calls,
 * role-based redirects, business/domain/asset CRUD, DNS verification, and logout.
 */
export function installBackendFetchMock({
  initialUser = null,
  initialBusiness = null,
  initialDomains = [],
  verifyResult = false,
} = {}) {
  let currentUser = initialUser;
  let business = initialBusiness;
  let domains = initialDomains;
  let assets = [];
  let discoveredAssets = [];
  let scans = [];
  let findings = [];
  let remediationTasks = [];
  let impactSimulations = [];
  let aiConversations = [];
  let monitoringSchedules = [];
  let reports = [];
  let seq = 1;

  const usersByEmail = new Map([
    [
      'admin@sentinelscope.com',
      {
        id: 'usr_admin',
        name: 'Root Admin',
        email: 'admin@sentinelscope.com',
        role: 'admin',
        is_active: true,
        created_at: new Date().toISOString(),
      },
    ],
    [
      'client@northstar.io',
      {
        id: 'usr_client',
        name: 'Alex Rivera',
        email: 'client@northstar.io',
        role: 'client',
        is_active: true,
        created_at: new Date().toISOString(),
      },
    ],
    [
      'analyst@sentinelscope.com',
      {
        id: 'usr_analyst',
        name: 'Sam Analyst',
        email: 'analyst@sentinelscope.com',
        role: 'analyst',
        is_active: true,
        created_at: new Date().toISOString(),
      },
    ],
  ]);

  const mockFetch = vi.fn(async (url, options = {}) => {
    const method = (options.method || 'GET').toUpperCase();
    const fullPath = url.replace(/^https?:\/\/[^/]+\/api/, '');
    const [path] = fullPath.split('?');
    const body = options.body ? JSON.parse(options.body) : null;

    if (method === 'GET' && path === '/auth/me') {
      if (!currentUser) {
        return createJsonResponse(401, { detail: 'Authentication required.' });
      }
      return createJsonResponse(200, currentUser);
    }

    if (method === 'POST' && path === '/auth/login') {
      const email = (body?.email || '').trim().toLowerCase();
      const matched = usersByEmail.get(email);
      if (!matched || body?.password === 'WrongPass123') {
        return createJsonResponse(401, { detail: 'Invalid email or password.' });
      }
      currentUser = matched;
      return createJsonResponse(200, {
        user: currentUser,
        token_type: 'bearer',
        message: 'Signed in successfully.',
      });
    }

    if (method === 'POST' && path === '/auth/register') {
      const email = (body?.email || '').trim().toLowerCase();
      if (usersByEmail.has(email)) {
        return createJsonResponse(409, {
          detail: 'An account with this email already exists.',
        });
      }
      const createdUser = {
        id: `usr_${seq++}`,
        name: body.name,
        email,
        role: 'client',
        is_active: true,
        organization_name: body.organization_name || null,
        created_at: new Date().toISOString(),
      };
      usersByEmail.set(email, createdUser);
      currentUser = createdUser;
      return createJsonResponse(201, {
        user: createdUser,
        token_type: 'bearer',
        message: 'Client account registered and signed in successfully.',
      });
    }

    if (method === 'POST' && path === '/auth/refresh') {
      if (!currentUser) {
        return createJsonResponse(401, { detail: 'Refresh token is missing.' });
      }
      return createJsonResponse(200, {
        user: currentUser,
        token_type: 'bearer',
        message: 'Session refreshed.',
      });
    }

    if (method === 'POST' && path === '/auth/logout') {
      currentUser = null;
      return createJsonResponse(200, { message: 'Signed out successfully.' });
    }

    if (!currentUser) {
      return createJsonResponse(401, { detail: 'Authentication required.' });
    }

    if (method === 'GET' && path === '/admin/overview') {
      return createJsonResponse(200, {
        total_users: usersByEmail.size,
        total_clients: 1,
        total_analysts: 1,
        total_admins: 1,
        total_businesses: business ? 1 : 0,
        total_domains: domains.length,
        total_registered_assets: assets.length,
        total_scans: 0,
      });
    }

    if (method === 'GET' && path === '/admin/audit-logs') {
      return createJsonResponse(200, {
        items: [],
        total: 0,
        page: 1,
        page_size: 10,
        total_pages: 1,
      });
    }

    if (method === 'GET' && path === '/businesses') {
      if (currentUser.role === 'analyst') {
        return createJsonResponse(200, []);
      }
      return createJsonResponse(200, business ? [business] : []);
    }

    if (method === 'POST' && path === '/businesses') {
      const now = new Date().toISOString();
      business = {
        id: 'biz_1',
        owner_id: currentUser.id,
        ...body,
        assigned_analyst_ids: [],
        created_at: now,
        updated_at: now,
      };
      domains = [
        {
          id: `dom_${seq++}`,
          business_id: business.id,
          domain_name: business.primary_domain,
          domain_type: 'primary',
          verification_status: 'unverified',
          verification_method: 'dns_txt',
          txt_record_name: `_sentinelscope-verify.${business.primary_domain}`,
          txt_record_value: 'sentinelscope-site-verification=abc12345',
          created_at: now,
          verified_at: null,
          last_check_attempt_at: null,
        },
      ];
      return createJsonResponse(201, business);
    }

    if (method === 'PUT' && path.startsWith('/businesses/')) {
      business = {
        ...business,
        ...body,
        updated_at: new Date().toISOString(),
      };
      return createJsonResponse(200, business);
    }

    if (method === 'GET' && path.startsWith('/domains/business/')) {
      return createJsonResponse(200, domains);
    }

    if (method === 'POST' && path === '/domains') {
      const now = new Date().toISOString();
      const created = {
        id: `dom_${seq++}`,
        business_id: body.business_id,
        domain_name: body.domain_name,
        domain_type: body.domain_type || 'additional',
        verification_status: 'unverified',
        verification_method: 'dns_txt',
        txt_record_name: `_sentinelscope-verify.${body.domain_name}`,
        txt_record_value: `sentinelscope-site-verification=tok${seq}`,
        created_at: now,
        verified_at: null,
        last_check_attempt_at: null,
      };
      if (created.domain_type === 'primary') {
        domains = domains.map((d) => ({ ...d, domain_type: 'additional' }));
      }
      domains = [...domains, created];
      return createJsonResponse(201, created);
    }

    if (method === 'POST' && path.endsWith('/verify')) {
      const domainId = path.split('/')[2];
      const now = new Date().toISOString();
      domains = domains.map((d) =>
        d.id === domainId
          ? {
              ...d,
              verification_status: verifyResult ? 'verified' : 'pending_dns',
              verified_at: verifyResult ? now : null,
              last_check_attempt_at: now,
            }
          : d
      );
      const updated = domains.find((d) => d.id === domainId);
      return createJsonResponse(200, {
        verified: verifyResult,
        message: verifyResult
          ? `DNS TXT ownership verified for "${updated.domain_name}".`
          : `Verification TXT record "${updated.txt_record_value}" was not found at "${updated.txt_record_name}". Domain remains unverified.`,
        domain: updated,
      });
    }

    if (method === 'DELETE' && path.startsWith('/domains/')) {
      const domainId = path.split('/')[2];
      domains = domains.filter((d) => d.id !== domainId);
      return createJsonResponse(200, { message: 'Domain removed successfully.' });
    }

    if (method === 'GET' && path === '/scans/tools-status') {
      return createJsonResponse(200, {
        amass: true,
        nmap: true,
        nuclei: true,
      });
    }

    if (method === 'POST' && path === '/scans/discovery') {
      const scan = {
        id: `scn_${seq++}`,
        business_id: body.business_id,
        scan_type: 'passive_discovery',
        target: domains.find((d) => d.id === body.domain_id)?.domain_name || 'northstarretail.com',
        initiated_by: currentUser.id,
        start_time: new Date().toISOString(),
        completion_time: new Date().toISOString(),
        status: 'completed',
        progress: 100,
        error_details: null,
        summary: { total_discovered: 1, new_discovered: 1, matched_inventory: 0 },
      };
      scans = [scan, ...scans];
      discoveredAssets = [
        {
          id: `disc_${seq++}`,
          business_id: body.business_id,
          parent_domain: scan.target,
          discovered_hostname: `api.${scan.target}`,
          discovery_source: 'owasp_amass_passive',
          discovery_date: new Date().toISOString(),
          review_status: 'pending_review',
          authorization_status: 'pending_authorization',
          associated_scan_id: scan.id,
          in_asset_inventory: false,
          inventory_asset_id: null,
          exposed_services: [],
          review_notes: '',
        },
      ];
      return createJsonResponse(202, scan);
    }

    if (method === 'POST' && path === '/scans/service-assessment') {
      const scan = {
        id: `scn_${seq++}`,
        business_id: body.business_id,
        scan_type: 'service_assessment',
        target: 'api.northstarretail.com',
        initiated_by: currentUser.id,
        start_time: new Date().toISOString(),
        completion_time: new Date().toISOString(),
        status: 'completed',
        progress: 100,
        error_details: null,
        summary: { open_ports_count: 1, cve_candidates_logged: 1 },
      };
      scans = [scan, ...scans];
      findings = [
        {
          id: `fnd_${seq++}`,
          business_id: body.business_id,
          asset_id: body.asset_id,
          scan_id: scan.id,
          finding_title: 'CVE-2021-23017 (nginx 1.18.0)',
          description: '1-byte memory overwrite in nginx resolver.',
          severity: 'High',
          cve_id: 'CVE-2021-23017',
          affected_service: '443/tcp nginx 1.18.0',
          evidence: 'Nmap banner nginx 1.18.0 on 443/tcp',
          detection_source: 'nmap_nvd',
          first_detected_date: new Date().toISOString(),
          last_detected_date: new Date().toISOString(),
          validation_status: 'pending_validation',
          false_positive_reason: '',
          remediation_recommendation: 'Upgrade nginx to a patched release.',
        },
      ];
      return createJsonResponse(202, scan);
    }

    if (method === 'GET' && path === '/scans') {
      return createJsonResponse(200, scans);
    }

    if (method === 'GET' && path.startsWith('/scans/business/')) {
      return createJsonResponse(200, scans);
    }

    if (method === 'GET' && path.startsWith('/discovered-assets/business/')) {
      return createJsonResponse(200, discoveredAssets);
    }

    if (method === 'PATCH' && path.includes('/discovered-assets/') && path.endsWith('/review')) {
      const discId = path.split('/')[2];
      discoveredAssets = discoveredAssets.map((d) =>
        d.id === discId
          ? {
              ...d,
              review_status: body.action === 'approve' ? 'approved' : 'rejected',
              authorization_status:
                body.action === 'approve' ? 'authorized' : 'unauthorized',
            }
          : d
      );
      return createJsonResponse(
        200,
        discoveredAssets.find((d) => d.id === discId)
      );
    }

    if (method === 'GET' && path === '/findings') {
      return createJsonResponse(200, {
        items: findings,
        total: findings.length,
        page: 1,
        page_size: 50,
        total_pages: 1,
        severity_counts: {
          Critical: 0,
          High: findings.filter((f) => f.severity === 'High').length,
          Medium: 0,
          Low: 0,
          Informational: 0,
        },
      });
    }

    if (method === 'GET' && path.startsWith('/cves/')) {
      const cveId = path.split('/')[2];
      return createJsonResponse(200, {
        cve_id: cveId,
        description: 'Official NVD CVE description.',
        severity: 'High',
        cvss_score: 7.7,
        affected_versions: [],
        reference_links: [`https://nvd.nist.gov/vuln/detail/${cveId}`],
      });
    }

    if (method === 'GET' && path.startsWith('/assets/business/')) {
      return createJsonResponse(200, {
        items: assets,
        total: assets.length,
        page: 1,
        page_size: 100,
        total_pages: 1,
      });
    }

    if (method === 'POST' && path === '/assets') {
      const now = new Date().toISOString();
      const created = {
        id: `ast_${seq++}`,
        ...body,
        source: 'client_provided',
        created_at: now,
        updated_at: now,
      };
      assets = [created, ...assets];
      return createJsonResponse(201, created);
    }

    if (method === 'PUT' && path.startsWith('/assets/')) {
      const assetId = path.split('/')[2];
      assets = assets.map((a) =>
        a.id === assetId
          ? { ...a, ...body, updated_at: new Date().toISOString() }
          : a
      );
      return createJsonResponse(
        200,
        assets.find((a) => a.id === assetId)
      );
    }

    if (method === 'DELETE' && path.startsWith('/assets/')) {
      const assetId = path.split('/')[2];
      assets = assets.filter((a) => a.id !== assetId);
      return createJsonResponse(200, { message: 'Asset deleted successfully.' });
    }

    // Part 6 routes for Phase 6 UI tests & Analyst/Admin dashboard calls
    if (method === 'GET' && path === '/shadow-assets') {
      const shadowItems = discoveredAssets.filter((d) => !d.in_asset_inventory).map((d) => ({
        ...d,
        business_name: business?.business_name || '',
        is_shadow_asset: true,
        shadow_classification: 'unmanaged_shadow_asset',
        risk_indicator: d.discovered_hostname?.includes('admin') ? 'Critical' : 'Medium',
        risk_reason: 'Not registered in approved asset_inventory.',
        exposed_services_count: (d.exposed_services || []).length,
        linked_findings_count: 0,
      }));
      return createJsonResponse(200, {
        items: shadowItems,
        summary: {
          total_discovered: discoveredAssets.length,
          total_shadow_assets: shadowItems.length,
          in_inventory_count: discoveredAssets.filter((d) => d.in_asset_inventory).length,
          pending_review_count: shadowItems.filter((d) => d.review_status === 'pending_review').length,
          confirmed_shadow_count: 0,
          approved_count: 0,
          rejected_or_decommissioned_count: 0,
          high_risk_shadow_count: shadowItems.filter((d) => ['Critical', 'High'].includes(d.risk_indicator)).length,
        },
      });
    }

    if (method === 'POST' && path.startsWith('/shadow-assets/') && path.endsWith('/approve')) {
      const id = path.split('/')[2];
      discoveredAssets = discoveredAssets.map((d) =>
        d.id === id
          ? { ...d, review_status: 'approved', authorization_status: 'authorized', in_asset_inventory: true }
          : d
      );
      return createJsonResponse(200, discoveredAssets.find((d) => d.id === id));
    }

    if (method === 'POST' && path.startsWith('/shadow-assets/') && path.endsWith('/reject')) {
      const id = path.split('/')[2];
      discoveredAssets = discoveredAssets.map((d) =>
        d.id === id
          ? { ...d, review_status: body?.classification || 'rejected', authorization_status: 'unauthorized' }
          : d
      );
      return createJsonResponse(200, discoveredAssets.find((d) => d.id === id));
    }

    if (method === 'GET' && path.startsWith('/business-impact/history/')) {
      return createJsonResponse(200, impactSimulations);
    }

    if (method === 'GET' && path.startsWith('/business-impact/')) {
      return createJsonResponse(200, {
        business_id: business?.id || 'biz_1',
        business_name: business?.business_name || 'Northstar Retail LLC',
        industry: business?.industry || 'Retail & E-Commerce',
        downtime_sensitivity: 'High',
        customer_data_sensitivity: 'High',
        compliance_obligations: ['PCI-DSS'],
        important_services: business?.important_services || ['Online Payments / Checkout'],
        active_findings_count: findings.length,
        shadow_assets_count: discoveredAssets.filter((d) => !d.in_asset_inventory).length,
        overall_impact_score: findings.length > 0 ? 78 : 0,
        overall_impact_level: findings.length > 0 ? 'Critical' : 'Low',
        dimensions: {
          operational_impact: findings.length > 0 ? 'Critical' : 'Low',
          service_disruption_risk: findings.length > 0 ? 'Critical' : 'Low',
          data_exposure_risk: findings.length > 0 ? 'High' : 'Low',
          reputational_risk: findings.length > 0 ? 'High' : 'Low',
          compliance_governance_risk: findings.length > 0 ? 'High' : 'Low',
        },
        key_risk_drivers: ['Observed database exposure indicators'],
        plain_language_summary: 'Qualitative impact summary computed from database state.',
        top_finding_impacts: findings.map((f) => ({
          finding_id: f.id,
          finding_title: f.finding_title,
          severity: f.severity,
          asset_id: f.asset_id,
          asset_name: 'shop.northstarretail.com',
          asset_importance: 'Critical',
          validation_status: f.validation_status,
          impact_score: 78,
          impact_level: 'Critical',
          affected_business_services: ['Online Payments / Checkout'],
          plain_language_impact: 'Affects storefront checkout availability.',
          contributing_factors: ['Critical severity'],
        })),
        data_availability_note: 'Calculated from live DB records.',
        calculated_at: new Date().toISOString(),
      });
    }

    if (method === 'POST' && path === '/business-impact/simulate') {
      const sim = {
        id: `sim_${seq++}`,
        business_id: body.business_id,
        scenario_name: body.scenario_name,
        created_by: currentUser.id,
        created_at: new Date().toISOString(),
        baseline_score: 78,
        baseline_level: 'Critical',
        simulated_score: 28,
        simulated_level: 'Medium',
        risk_reduction_points: 50,
        remediated_findings_count: (body.remediated_finding_ids || []).length,
        remaining_active_findings_count: 0,
        baseline_dimensions: {},
        simulated_dimensions: {},
        services_protected: ['Online Payments / Checkout'],
        simulation_notes: 'Simulated qualitative risk reduction from 78 to 28.',
      };
      impactSimulations = [sim, ...impactSimulations];
      return createJsonResponse(201, sim);
    }

    if (method === 'GET' && path.startsWith('/priority-advisor/')) {
      return createJsonResponse(200, {
        business_id: business?.id || 'biz_1',
        business_name: business?.business_name || 'Northstar Retail LLC',
        total_actionable_findings: findings.length,
        bucket_counts: {
          'Immediate Action': findings.length,
          'Short-Term Priority': 0,
          'Scheduled Maintenance': 0,
          'Monitor / Informational': 0,
        },
        items: findings.map((f, idx) => ({
          rank: idx + 1,
          finding_id: f.id,
          finding_title: f.finding_title,
          severity: f.severity,
          cve_id: f.cve_id || null,
          validation_status: f.validation_status,
          asset_id: f.asset_id,
          asset_name: 'shop.northstarretail.com',
          asset_importance: 'Critical',
          priority_score: 88,
          priority_bucket: 'Immediate Action',
          estimated_effort: 'Quick Win',
          why_fix_first: 'High severity on critical storefront asset.',
          actionable_steps: ['Apply vendor patch and verify header config.'],
          has_remediation_task: remediationTasks.some((t) => t.finding_id === f.id),
          remediation_task_id: remediationTasks.find((t) => t.finding_id === f.id)?.id || null,
          remediation_task_status: remediationTasks.find((t) => t.finding_id === f.id)?.status || null,
        })),
        data_availability_note: 'Prioritized from database findings.',
        generated_at: new Date().toISOString(),
      });
    }

    if (method === 'GET' && path === '/remediation-tasks') {
      return createJsonResponse(200, remediationTasks);
    }

    if (method === 'POST' && path === '/remediation-tasks') {
      const f = findings.find((x) => x.id === body.finding_id) || findings[0];
      const now = new Date().toISOString();
      const task = {
        id: `rem_${seq++}`,
        business_id: body.business_id,
        business_name: business?.business_name || 'Northstar Retail LLC',
        finding_id: body.finding_id,
        finding_title: f?.finding_title || 'Security Finding',
        severity: f?.severity || 'High',
        asset_id: f?.asset_id || 'ast_1',
        asset_name: 'shop.northstarretail.com',
        priority_bucket: 'Immediate Action',
        priority_score: 88,
        estimated_effort: 'Quick Win',
        status: 'open',
        assigned_to_name: body.assigned_to_name || 'IT Owner',
        notes: body.notes || '',
        verification_notes: '',
        verification_scan_note: '',
        created_by: currentUser.id,
        created_at: now,
        updated_at: now,
      };
      remediationTasks = [task, ...remediationTasks];
      return createJsonResponse(201, task);
    }

    if (method === 'POST' && path.startsWith('/remediation-tasks/') && path.endsWith('/request-verification')) {
      const tid = path.split('/')[2];
      remediationTasks = remediationTasks.map((t) =>
        t.id === tid
          ? {
              ...t,
              status: 'fixed_pending_verification',
              verification_scan_note: 'Queued for Security Analyst review.',
              updated_at: new Date().toISOString(),
            }
          : t
      );
      return createJsonResponse(200, remediationTasks.find((t) => t.id === tid));
    }

    if (method === 'PATCH' && path.startsWith('/remediation-tasks/')) {
      const tid = path.split('/')[2];
      remediationTasks = remediationTasks.map((t) =>
        t.id === tid ? { ...t, ...body, updated_at: new Date().toISOString() } : t
      );
      return createJsonResponse(200, remediationTasks.find((t) => t.id === tid));
    }

    if (method === 'GET' && path === '/ai-assistant/conversations') {
      return createJsonResponse(200, aiConversations);
    }

    if (method === 'POST' && path === '/ai-assistant/chat') {
      const convId = body.conversation_id || `conv_${seq++}`;
      const now = new Date().toISOString();
      const reply = 'Grounded AI response citing verified Northstar database evidence.';
      if (!aiConversations.some((c) => c.id === convId)) {
        aiConversations = [
          {
            id: convId,
            business_id: body.business_id,
            title: body.message.slice(0, 40),
            provider: 'groq',
            model: 'llama-3.3-70b-versatile',
            message_count: 2,
            created_at: now,
            updated_at: now,
            messages: [
              { role: 'user', content: body.message, timestamp: now },
              { role: 'assistant', content: reply, timestamp: now },
            ],
          },
          ...aiConversations,
        ];
      }
      return createJsonResponse(200, {
        conversation_id: convId,
        business_id: body.business_id,
        provider: 'groq',
        model: 'llama-3.3-70b-versatile',
        reply,
        cited_finding_ids: [],
        cited_asset_names: ['shop.northstarretail.com'],
        evidence_summary: { domains: domains.length, approved_assets: assets.length, shadow_assets: 0, findings: findings.length, remediation_tasks: remediationTasks.length },
        created_at: now,
      });
    }

    if (method === 'GET' && path === '/exposure-monitoring/schedules') {
      return createJsonResponse(200, monitoringSchedules);
    }

    if (method === 'POST' && path === '/exposure-monitoring/schedules') {
      const now = new Date().toISOString();
      const sched = {
        id: `sch_${seq++}`,
        business_id: body.business_id,
        scan_type: body.scan_type,
        target_id: body.domain_id,
        target_label: domains.find((d) => d.id === body.domain_id)?.domain_name || 'northstarretail.com',
        frequency: body.frequency,
        status: 'active',
        is_paused: false,
        next_run_at: now,
        notes: body.notes || '',
        created_by: currentUser.id,
        created_at: now,
        updated_at: now,
      };
      monitoringSchedules = [sched, ...monitoringSchedules];
      return createJsonResponse(201, sched);
    }

    if (method === 'PATCH' && path.startsWith('/exposure-monitoring/schedules/')) {
      const sid = path.split('/')[3];
      monitoringSchedules = monitoringSchedules.map((s) =>
        s.id === sid
          ? {
              ...s,
              ...body,
              status: body.is_paused ? 'paused' : 'active',
            }
          : s
      );
      return createJsonResponse(200, monitoringSchedules.find((s) => s.id === sid));
    }

    if (method === 'GET' && path.match(/^\/exposure-monitoring\/[^/]+\/diff$/)) {
      return createJsonResponse(200, {
        business_id: business?.id || 'biz_1',
        business_name: business?.business_name || 'Northstar Retail LLC',
        has_previous_snapshot: true,
        latest_snapshot_at: new Date().toISOString(),
        previous_snapshot_at: new Date().toISOString(),
        newly_discovered_assets: ['dev.northstarretail.com'],
        removed_assets: [],
        newly_exposed_ports: [],
        new_security_findings: [],
        resolved_security_findings: [],
        dns_changes: [],
        ssl_changes: [],
        risk_score_change: 4,
        current_posture_score: 76,
        previous_posture_score: 72,
        change_timeline: [],
      });
    }

    if (method === 'GET' && path.startsWith('/exposure-monitoring/')) {
      return createJsonResponse(200, {
        business_id: business?.id || 'biz_1',
        business_name: business?.business_name || 'Northstar Retail LLC',
        verified_domains_count: domains.filter((d) => d.verification_status === 'verified').length,
        total_discovered_subdomains: discoveredAssets.length,
        shadow_assets_count: discoveredAssets.filter((d) => !d.in_asset_inventory).length,
        total_scans_completed: scans.length,
        open_findings_count: findings.length,
        critical_high_findings_count: findings.length,
        remediated_findings_count: 0,
        active_schedules_count: monitoringSchedules.filter((s) => !s.is_paused).length,
        new_subdomains_last_7_days: discoveredAssets.length,
        new_findings_last_7_days: findings.length,
        exposed_ports_observed: [],
        recent_changes: [],
        data_availability_note: 'Change detection reflects actual database records.',
      });
    }

    if (method === 'GET' && path === '/reports') {
      return createJsonResponse(200, reports);
    }

    if (method === 'POST' && path === '/reports/generate') {
      const rep = {
        id: `rep_${seq++}`,
        business_id: body.business_id,
        business_name: business?.business_name || 'Northstar Retail LLC',
        report_type: body.report_type,
        title: `Executive Security Summary Report — ${business?.business_name || 'Northstar'}`,
        file_name: `sentinelscope_${body.report_type}.pdf`,
        file_size_bytes: 4096,
        status: 'ready',
        generated_by: currentUser.id,
        generated_by_name: currentUser.name,
        generated_at: new Date().toISOString(),
        summary_metrics: {},
      };
      reports = [rep, ...reports];
      return createJsonResponse(201, rep);
    }

    if (method === 'GET' && path === '/admin/users') {
      return createJsonResponse(200, Array.from(usersByEmail.values()));
    }

    if (method === 'GET' && path === '/admin/businesses') {
      return createJsonResponse(200, business ? [business] : []);
    }

    if (method === 'GET' && path === '/admin/analysts') {
      return createJsonResponse(200, [
        {
          id: 'usr_analyst',
          name: 'Sam Analyst',
          email: 'analyst@sentinelscope.com',
          is_active: true,
          assigned_business_count: 0,
          assigned_businesses: [],
          pending_validation_findings: 0,
          open_remediation_tasks: 0,
        },
      ]);
    }

    if (method === 'GET' && path.startsWith('/security-posture/')) {
      return createJsonResponse(200, {
        business_id: business?.id || 'biz_1',
        business_name: business?.business_name || 'Northstar Retail LLC',
        current_score: 76,
        previous_score: 70,
        score_delta: 6,
        posture_grade: 'C',
        trend: 'improved',
        categories: [
          { category: 'Vulnerability Findings', score: 72, weight_percent: 25, status: 'Moderate', summary: '1 open finding' },
          { category: 'External Asset Exposure', score: 85, weight_percent: 15, status: 'Strong', summary: '2 open ports' },
          { category: 'SSL/TLS Configuration', score: 80, weight_percent: 15, status: 'Moderate', summary: '1 TLS host inspected' },
          { category: 'Shadow Assets', score: 74, weight_percent: 15, status: 'Moderate', summary: '1 shadow asset' },
          { category: 'HTTP Security Headers', score: 70, weight_percent: 10, status: 'Moderate', summary: '1 endpoint checked' },
          { category: 'Email Security (SPF/DMARC)', score: 70, weight_percent: 10, status: 'Moderate', summary: 'SPF present' },
          { category: 'Remediation Status', score: 85, weight_percent: 10, status: 'Strong', summary: 'Active tracking' },
        ],
        main_factors: ['Vulnerability Findings (72/100): 1 open finding'],
        recommended_actions: ['Enable HSTS and verify shadow assets.'],
        methodology_note: 'Weighted composite of 7 technical dimensions.',
        non_certification_disclaimer: 'Internal risk indicator, not a formal security certification.',
        history: [{ id: 'p1', score: 70 }, { id: 'p2', score: 76 }],
        calculated_at: new Date().toISOString(),
      });
    }

    if (method === 'GET' && path.startsWith('/executive-summary/')) {
      return createJsonResponse(200, {
        business_id: business?.id || 'biz_1',
        business_name: business?.business_name || 'Northstar Retail LLC',
        overall_security_status: 'Moderate Exposure — Focused Hardening Needed',
        posture_score: 76,
        posture_delta: 6,
        total_assets_discovered: discoveredAssets.length,
        approved_inventory_count: assets.length,
        shadow_assets_identified: discoveredAssets.filter((d) => !d.in_asset_inventory).length,
        total_security_findings: findings.length,
        severity_breakdown: { Critical: 0, High: 1, Medium: 0, Low: 0, Informational: 0 },
        highest_risk_issues: [],
        business_impact_summary: 'Moderate qualitative exposure across customer portal.',
        top_five_actions: ['Prioritize Critical/High findings.', 'Review shadow assets.'],
        comparison_with_previous: 'Posture score improved by +6 points.',
        generated_at: new Date().toISOString(),
      });
    }

    if (method === 'GET' && path.startsWith('/attack-surface-map/')) {
      return createJsonResponse(200, {
        business_id: business?.id || 'biz_1',
        business_name: business?.business_name || 'Northstar Retail LLC',
        nodes: [
          { id: 'biz:1', type: 'business', label: business?.business_name || 'Northstar Retail LLC', status: 'root', meta: {} },
          { id: 'dom:1', type: 'domain', label: 'northstarretail.com', status: 'verified', meta: {} },
        ],
        edges: [{ source: 'biz:1', target: 'dom:1', relation: 'owns_domain' }],
        summary: { domains: 1, verified_assets: assets.length, shadow_assets: 0, open_findings: findings.length },
      });
    }

    if (method === 'GET' && path.match(/^\/exposure-monitoring\/[^/]+\/diff$/)) {
      return createJsonResponse(200, {
        business_id: business?.id || 'biz_1',
        business_name: business?.business_name || 'Northstar Retail LLC',
        has_previous_snapshot: true,
        latest_snapshot_at: new Date().toISOString(),
        previous_snapshot_at: new Date().toISOString(),
        newly_discovered_assets: ['dev.northstarretail.com'],
        removed_assets: [],
        newly_exposed_ports: [],
        new_security_findings: [],
        resolved_security_findings: [],
        dns_changes: [],
        ssl_changes: [],
        risk_score_change: 4,
        current_posture_score: 76,
        previous_posture_score: 72,
        change_timeline: [],
      });
    }

    if (method === 'GET' && path.startsWith('/notifications/')) {
      return createJsonResponse(200, [
        {
          id: 'notif_1',
          business_id: business?.id || 'biz_1',
          alert_type: 'shadow_asset_discovered',
          title: 'Unmanaged Shadow Asset: staging.northstarretail.com',
          message: 'Discovered outside approved inventory.',
          severity: 'Medium',
          status: 'unread',
          created_at: new Date().toISOString(),
        },
      ]);
    }

    if (method === 'POST' && path === '/security-maturity') {
      return createJsonResponse(201, {
        id: 'mat_1',
        business_id: body.business_id,
        business_name: business?.business_name || 'Northstar Retail LLC',
        overall_score: 63,
        maturity_level: 'Intermediate',
        domain_scores: [
          { domain_key: 'domain_management', label: 'Domain Management', raw_score: 3, max_score: 4, percent_score: 75, notes: '' },
        ],
        recommendations: ['Continue regular vulnerability tracking.'],
        technical_vs_questionnaire_note: 'Self-reported questionnaire maturity reflects governance & operational practices.',
        assessed_by: currentUser?.id || 'usr_client',
        assessed_at: new Date().toISOString(),
      });
    }

    if (method === 'GET' && path.startsWith('/security-maturity/')) {
      return createJsonResponse(200, null);
    }

    return createJsonResponse(404, {
      detail: `Unhandled mock route: ${method} ${path}`,
    });
  });

  vi.stubGlobal('fetch', mockFetch);
  return { mockFetch };
}
