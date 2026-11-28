import axios from 'axios';
import { getApiBase } from './config';

const client = axios.create({
  baseURL: getApiBase(),
  timeout: 65000,
});

// Track slow requests (e.g. Render free-tier cold start)
let pendingCount = 0;
let wakeTimer = null;

function notifyWakeState(waking) {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('cs-server-waking', { detail: { waking } }));
  }
}

client.interceptors.request.use((config) => {
  pendingCount += 1;
  if (pendingCount === 1 && !wakeTimer) {
    wakeTimer = setTimeout(() => notifyWakeState(true), 2500);
  }
  const token = localStorage.getItem('cs_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

let isRefreshing = false;
let failedQueue = [];

const processQueue = (error, token = null) => {
  failedQueue.forEach((prom) => {
    if (error) {
      prom.reject(error);
    } else {
      prom.resolve(token);
    }
  });
  failedQueue = [];
};

const finishPending = () => {
  pendingCount = Math.max(0, pendingCount - 1);
  if (pendingCount === 0) {
    if (wakeTimer) {
      clearTimeout(wakeTimer);
      wakeTimer = null;
    }
    notifyWakeState(false);
  }
};

client.interceptors.response.use(
  (res) => {
    finishPending();
    return res;
  },
  async (err) => {
    finishPending();
    const originalRequest = err.config;

    if (err.response?.status === 401 && !originalRequest?._retry) {
      const isAuthEndpoint =
        originalRequest?.url?.includes('/auth/login') ||
        originalRequest?.url?.includes('/auth/register') ||
        originalRequest?.url?.includes('/auth/refresh');

      if (!isAuthEndpoint) {
        const refreshToken = localStorage.getItem('cs_refresh_token');
        if (refreshToken) {
          if (isRefreshing) {
            return new Promise((resolve, reject) => {
              failedQueue.push({ resolve, reject });
            })
              .then((token) => {
                originalRequest.headers.Authorization = `Bearer ${token}`;
                return client(originalRequest);
              })
              .catch((e) => Promise.reject(e));
          }

          originalRequest._retry = true;
          isRefreshing = true;

          try {
            const { data } = await axios.post(`${getApiBase()}/auth/refresh`, { refreshToken });
            if (data.token) {
              localStorage.setItem('cs_token', data.token);
              if (data.refreshToken) {
                localStorage.setItem('cs_refresh_token', data.refreshToken);
              }
              processQueue(null, data.token);
              originalRequest.headers.Authorization = `Bearer ${data.token}`;
              return client(originalRequest);
            }
          } catch (refreshErr) {
            processQueue(refreshErr, null);
            localStorage.removeItem('cs_token');
            localStorage.removeItem('cs_refresh_token');
            localStorage.removeItem('cs_user');
            if (typeof window !== 'undefined' && window.location.pathname !== '/login') {
              window.location.href = '/login';
            }
            return Promise.reject(refreshErr);
          } finally {
            isRefreshing = false;
          }
        } else {
          localStorage.removeItem('cs_token');
          localStorage.removeItem('cs_refresh_token');
          localStorage.removeItem('cs_user');
          if (typeof window !== 'undefined' && window.location.pathname !== '/login') {
            window.location.href = '/login';
          }
        }
      }
    }
    return Promise.reject(err);
  }
);

export default client;
