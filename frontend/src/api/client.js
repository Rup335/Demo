/**
 * Hardened API Client for VOLTNEXA AI.
 *
 * Security controls:
 * - Zero API keys or secrets stored in frontend bundle or localStorage.
 * - Uses HttpOnly cookie sessions (`credentials: 'include'`) plus automatic
 *   double-submit `X-CSRF-Token` header on state-changing requests.
 * - Also keeps short-lived bearer token strictly in memory (never localStorage)
 *   for smooth cross-origin dev proxying.
 */

let inMemoryToken = null;
let inMemoryCsrf = null;

export function setSessionTokens(accessToken, csrfToken) {
  inMemoryToken = accessToken || null;
  inMemoryCsrf = csrfToken || null;
}

export function clearSessionTokens() {
  inMemoryToken = null;
  inMemoryCsrf = null;
}

function readCsrfCookie() {
  if (typeof document === 'undefined') return null;
  const match = document.cookie.match(/(?:^|;\s*)voltnexa_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

export async function apiRequest(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };

  if (inMemoryToken) {
    headers['Authorization'] = `Bearer ${inMemoryToken}`;
  }

  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const csrf = inMemoryCsrf || readCsrfCookie();
    if (csrf) {
      headers['X-CSRF-Token'] = csrf;
    }
  }

  const response = await fetch(`/api/v1${path}`, {
    ...options,
    method,
    headers,
    credentials: 'include',
  });

  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await response.json() : null;

  if (!response.ok) {
    const message =
      (data && (typeof data.detail === 'string' ? data.detail : data.detail?.message)) ||
      (data && data.errors && data.errors[0]?.message) ||
      `Request failed (${response.status})`;
    const error = new Error(message);
    error.status = response.status;
    error.payload = data;
    throw error;
  }

  return data;
}
