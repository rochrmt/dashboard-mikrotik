import { useCallback, useEffect, useState } from 'react';
import { api, ApiError } from './api.js';
import Login, { ForcePasswordChange } from './components/Login.jsx';
import Dashboard from './components/Dashboard.jsx';

function BootScreen() {
  return (
    <main className="boot-screen" aria-label="Chargement">
      <div className="brand-mark" aria-hidden="true">M</div>
      <p>Ouverture de la console MikroTik…</p>
    </main>
  );
}

export default function App() {
  const [loading, setLoading] = useState(true);
  const [user, setUser] = useState(null);

  const loadSession = useCallback(async () => {
    try {
      const data = await api('/api/auth/me');
      setUser(data.user);
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) {
        console.warn('Session indisponible', error);
      }
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSession();
  }, [loadSession]);

  const handleLogin = useCallback(async (credentials) => {
    const data = await api('/api/auth/login', {
      method: 'POST',
      body: credentials,
    });
    setUser(data.user);
  }, []);

  const handleLogout = useCallback(async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
    }
  }, []);

  const handleUnauthorized = useCallback(() => {
    setUser(null);
  }, []);

  if (loading) return <BootScreen />;
  if (!user) return <Login onLogin={handleLogin} />;
  if (user.must_change_password) {
    return <ForcePasswordChange user={user} onChanged={loadSession} />;
  }
  return <Dashboard user={user} onLogout={handleLogout} onUnauthorized={handleUnauthorized} />;
}
