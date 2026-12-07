import { normalizeDomainHostname } from '../services/clientWorkspaceService';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:[0-9]|[12][0-9]|3[0-2]))?$/;
const IPV6_BASIC_REGEX = /^[0-9a-fA-F:]+(?:\/(?:1[0-2]\d|\d{1,2}))?$/;

export function validateEmail(email) {
  const trimmed = (email || '').trim();
  if (!trimmed) return 'Email address is required.';
  if (!EMAIL_REGEX.test(trimmed)) return 'Enter a valid email address.';
  return '';
}

export function validatePassword(
  password,
  { minLength = 8, label = 'Password' } = {}
) {
  if (!password) return `${label} is required.`;
  if (password.length < minLength) {
    return `${label} must be at least ${minLength} characters.`;
  }
  return '';
}

export function validateStrongPassword(password) {
  const baseError = validatePassword(password, { minLength: 8 });
  if (baseError) return baseError;
  if (!/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
    return 'Password must include at least one letter and one number.';
  }
  return '';
}

export function validateRequired(value, fieldName) {
  if (!value || !String(value).trim()) {
    return `${fieldName} is required.`;
  }
  return '';
}

export function validateDomainHostname(value, label = 'Domain') {
  const cleaned = normalizeDomainHostname(value);
  if (!cleaned) return `${label} is required.`;
  if (!DOMAIN_REGEX.test(cleaned)) {
    return `Enter a valid ${label.toLowerCase()} (e.g., example.com).`;
  }
  return '';
}

export function validateAssetValue(value, type) {
  const trimmed = (value || '').trim();
  if (!trimmed) return 'Asset name / value is required.';

  if (type === 'Domain' || type === 'Subdomain') {
    const cleaned = normalizeDomainHostname(trimmed);
    if (!DOMAIN_REGEX.test(cleaned)) {
      return `Enter a valid ${type.toLowerCase()} (e.g., ${
        type === 'Domain' ? 'company.com' : 'portal.company.com'
      }).`;
    }
    return '';
  }

  if (type === 'IP address') {
    const isIpv4 = IPV4_REGEX.test(trimmed);
    const isIpv6 = trimmed.includes(':') && IPV6_BASIC_REGEX.test(trimmed);
    if (!isIpv4 && !isIpv6) {
      return 'Enter a valid IPv4/IPv6 address or CIDR (e.g., 203.0.113.10).';
    }
    return '';
  }

  if (type === 'Website' || type === 'API endpoint') {
    try {
      const candidate = /^https?:\/\//i.test(trimmed)
        ? trimmed
        : `https://${trimmed}`;
      const parsed = new URL(candidate);
      if (!parsed.hostname || !parsed.hostname.includes('.')) {
        return `Enter a valid ${type.toLowerCase()} URL (e.g., https://api.company.com/v1).`;
      }
      return '';
    } catch {
      return `Enter a valid ${type.toLowerCase()} URL.`;
    }
  }

  if (type === 'Server') {
    if (trimmed.length < 2) {
      return 'Enter a valid server hostname or identifier.';
    }
    return '';
  }

  return '';
}
