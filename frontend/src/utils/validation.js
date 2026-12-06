const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function validateEmail(email) {
  const trimmed = (email || '').trim();
  if (!trimmed) return 'Email address is required.';
  if (!EMAIL_REGEX.test(trimmed)) return 'Enter a valid email address.';
  return '';
}

export function validatePassword(password, { minLength = 8, label = 'Password' } = {}) {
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
  if (!value || !value.trim()) {
    return `${fieldName} is required.`;
  }
  return '';
}
