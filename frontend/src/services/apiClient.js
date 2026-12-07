export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api'
).replace(/\/+$/, '');

let sessionExpiredHandler = null;
let refreshPromise = null;

export class ApiError extends Error {
  constructor(
    message,
    { status = 0, errorCode = 'api_error', errors = null } = {}
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.errorCode = errorCode;
    this.errors = errors;
  }
}

export function setOnSessionExpired(handler) {
  sessionExpiredHandler = handler;
}

async function parseJsonSafe(response) {
  const contentType = response.headers.get('content-type') || '';
  if (!contentType.includes('application/json')) return null;
  return response.json().catch(() => null);
}

async function rawFetch(path, { method = 'GET', body, headers = {} } = {}) {
  const requestHeaders = {
    Accept: 'application/json',
    ...headers,
  };

  if (body !== undefined) {
    requestHeaders['Content-Type'] = 'application/json';
  }

  try {
    return await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers: requestHeaders,
      credentials: 'include',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(
      `Unable to reach SentinelScope API at ${API_BASE_URL}. Ensure the FastAPI server is running.`,
      { status: 0, errorCode: 'network_error' }
    );
  }
}

async function tryRefreshSession() {
  if (!refreshPromise) {
    refreshPromise = (async () => {
      const res = await rawFetch('/auth/refresh', { method: 'POST' });
      return res.ok;
    })().finally(() => {
      refreshPromise = null;
    });
  }
  return refreshPromise;
}

const AUTH_NO_RETRY_PATHS = new Set([
  '/auth/login',
  '/auth/register',
  '/auth/refresh',
  '/auth/logout',
]);

async function request(path, options = {}, hasRetried = false) {
  const response = await rawFetch(path, options);

  if (
    response.status === 401 &&
    !hasRetried &&
    !AUTH_NO_RETRY_PATHS.has(path)
  ) {
    const refreshed = await tryRefreshSession().catch(() => false);
    if (refreshed) {
      return request(path, options, true);
    }
    if (path !== '/auth/me' && sessionExpiredHandler) {
      sessionExpiredHandler();
    }
  }

  const data = await parseJsonSafe(response);

  if (!response.ok) {
    const firstValidationMsg = Array.isArray(data?.errors)
      ? data.errors[0]?.msg
      : '';
    const message =
      firstValidationMsg ||
      data?.detail ||
      `Request failed with HTTP ${response.status}.`;
    throw new ApiError(message, {
      status: response.status,
      errorCode: data?.error_code || 'http_error',
      errors: data?.errors || null,
    });
  }

  return data;
}

export const apiClient = {
  baseUrl: API_BASE_URL,
  get: (path) => request(path, { method: 'GET' }),
  post: (path, body) => request(path, { method: 'POST', body }),
  put: (path, body) => request(path, { method: 'PUT', body }),
  patch: (path, body) => request(path, { method: 'PATCH', body }),
  delete: (path) => request(path, { method: 'DELETE' }),
};
