import axios from 'axios';
import { DEMO } from '../demo';
import { queryClient } from './queryClient';
import { forgetFilters } from '../lib/rememberFilters';

// The session token lives in an HttpOnly cookie the browser sends on its own; page scripts never see it.
// X-Requested-With is the CSRF header the API requires on cookie-authenticated writes.
// No default Content-Type: axios sends JSON for plain objects and multipart (with its boundary) for FormData.
export const api = axios.create({
    baseURL: '/api/v1',
    headers: {
        'X-Requested-With': 'XMLHttpRequest',
    },
});

// "Signed in" hint for routing only; it holds no credential. The real check is the cookie, server side.
const FLAG = 'signed_in';
try { localStorage.removeItem('token'); } catch { /* sessions from before the cookie switch: sign in again */ }

// Starting or ending a session drops every cached query, so one user's (or tenant's) data never
// shows up under the next sign-in.
export const session = {
    active: () => { if (DEMO) return true; try { return localStorage.getItem(FLAG) === '1'; } catch { return false; } },
    mark: () => { queryClient.clear(); try { localStorage.setItem(FLAG, '1'); } catch { /* private mode */ } },
    clear: () => { queryClient.clear(); forgetFilters(); try { localStorage.removeItem(FLAG); } catch { /* private mode */ } },
};

// Event-based auth expiry so React Router can handle navigation
const AUTH_EXPIRED_EVENT = 'auth:expired';

export function onAuthExpired(callback: () => void) {
    window.addEventListener(AUTH_EXPIRED_EVENT, callback);
    return () => window.removeEventListener(AUTH_EXPIRED_EVENT, callback);
}

// One-shot message for the login page (e.g. why the session ended), survives the redirect only.
const LOGIN_NOTICE = 'login_notice';
export const loginNotice = {
    peek: (): string | null => { try { return sessionStorage.getItem(LOGIN_NOTICE); } catch { return null; } },
    clear: () => { try { sessionStorage.removeItem(LOGIN_NOTICE); } catch { /* private mode */ } },
};

export function ssoLoginUrl(slug: string) {
    return `/api/v1/auth/sso/${encodeURIComponent(slug)}/login`;
}

// Browser sessions are short (1 h access cookie); the HttpOnly refresh cookie renews them without a prompt.
// Concurrent 401s share one in-flight refresh, and each request is retried at most once.
let refreshing: Promise<void> | null = null;

function refreshSession(): Promise<void> {
    if (!refreshing) {
        refreshing = api.post('/auth/refresh').then(() => undefined).finally(() => { refreshing = null; });
    }
    return refreshing;
}

// Calls that never trigger a refresh: the refresh itself, and the sign-in/out flow.
function isAuthFlowUrl(url: string | undefined) {
    return !!url && /\/auth\/(refresh|login|logout)/.test(url);
}

function expireSession() {
    session.clear();
    window.dispatchEvent(new Event(AUTH_EXPIRED_EVENT));
}

// Session-wide auth outcomes. A request carrying an explicit token (e.g. the MFA setup challenge at login)
// is not the browser session, so it never ends or redirects it.
api.interceptors.response.use(
    (response) => response,
    async (error) => {
        const status = error.response?.status;
        const config = error.config;
        if (!config?.headers?.Authorization) {
            const d = error.response?.data?.detail;
            if (status === 401) {
                if (config && !config._retried && !isAuthFlowUrl(config.url)) {
                    config._retried = true;
                    try {
                        await refreshSession();
                    } catch (refreshError) {
                        // A 401 from /auth/refresh already expired the session via this interceptor; a 403 means
                        // the refresh cookie is refused too. A network error, 5xx or 429 is transient: fail this
                        // request only and keep the session for the next try.
                        if ((refreshError as { response?: { status?: number } })?.response?.status === 403) expireSession();
                        return Promise.reject(error);
                    }
                    return api.request(config);
                }
                expireSession();
            } else if (status === 403 && d?.code === 'sso_required' && d.slug) {
                // The active organization signs in with SSO: go through its IdP.
                window.location.assign(ssoLoginUrl(d.slug));
            } else if (status === 403 && d?.code === 'password_required') {
                // An SSO session may only open its own organization; this one needs a password sign-in.
                try { sessionStorage.setItem(LOGIN_NOTICE, 'Sign in with your password to open this organization.'); } catch { /* private mode */ }
                expireSession();
            }
        }
        return Promise.reject(error);
    }
);
