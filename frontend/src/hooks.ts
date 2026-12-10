import { useCallback, useEffect, useMemo, useState } from 'react';
import { message } from 'antd';
import { ApiError, SystemInfo, errorText } from './api';
import { useSession } from './session';

// One place turns API failures into either a logout (expired/disabled token)
// or a readable toast, so pages stay focused on their own data.
export function useApiError() {
  const { logout } = useSession();
  return useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) {
        logout();
        return;
      }
      message.error(errorText(err));
    },
    [logout],
  );
}

// The console is served over the plain HTTP port, while ClientHello / JA3 / JA4
// are only captured on the HTTPS listener. Example URLs built from
// window.location.origin therefore point at the port that cannot see the
// fingerprint. /api/system reports the real HTTPS port; pages ask for it once
// per mount and fall back to the current origin when the page has no session
// (first-run wizard) or the deployment has no HTTPS listener.
export function useFingerprintBase(): string {
  const { token } = useSession();
  const [httpsPort, setHttpsPort] = useState('');
  useEffect(() => {
    if (!token) return;
    let alive = true;
    fetch('/api/system', { headers: { Authorization: 'Bearer ' + token } })
      .then(r => (r.ok ? r.json() as Promise<SystemInfo> : null))
      .then(info => { if (alive && info?.https_port) setHttpsPort(info.https_port); })
      .catch(() => { /* keep the current origin */ });
    return () => { alive = false; };
  }, [token]);
  return useMemo(() => {
    if (!httpsPort) return window.location.origin;
    return `https://${window.location.hostname}:${httpsPort}`;
  }, [httpsPort]);
}
