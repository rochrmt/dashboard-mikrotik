import { useState } from 'react';
import { AlertTriangle, Eye, EyeOff, Globe, Lock } from '@getpapillon/papicons';
import { api } from '../api.js';

function FieldError({ id, children }) {
  if (!children) return null;
  return <p className="field__error" id={id}>{children}</p>;
}

export default function Login({ onLogin }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event) {
    event.preventDefault();
    setError('');
    if (!username.trim()) {
      setError('Écrivez le nom d’utilisateur');
      return;
    }
    if (!password) {
      setError('Écrivez le mot de passe');
      return;
    }
    setBusy(true);
    try {
      await onLogin({ username: username.trim(), password });
    } catch (err) {
      setError(err.message || 'Connexion refusée');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-screen">
      <section className="login-card" aria-labelledby="login-title">
        <div className="login-card__brand">
          <div className="brand-mark" aria-hidden="true">M</div>
          <div>
            <p className="eyebrow">Réseau central</p>
            <h1 id="login-title">Console MikroTik</h1>
          </div>
        </div>
        <p className="login-card__lead">
          Supervisez les routeurs du groupe Zabbix et appliquez les configurations à distance par SSH.
        </p>
        <form className="form" onSubmit={submit} noValidate>
          <div className="field">
            <label htmlFor="login-username">Nom d’utilisateur</label>
            <input
              id="login-username"
              name="username"
              autoComplete="username"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              aria-invalid={error && !username.trim() ? 'true' : 'false'}
            />
          </div>
          <div className="field field--password">
            <label htmlFor="login-password">Mot de passe</label>
            <div className="password-wrap">
              <input
                id="login-password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                aria-invalid={error && !password ? 'true' : 'false'}
              />
              <button
                type="button"
                className="icon-button"
                aria-label={showPassword ? 'Masquer le mot de passe' : 'Afficher le mot de passe'}
                onClick={() => setShowPassword((value) => !value)}
              >
                {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
              </button>
            </div>
          </div>
          <FieldError id="login-error">{error}</FieldError>
          <button className="btn btn--primary btn--full" type="submit" disabled={busy}>
            <Lock size={18} />
            {busy ? 'Vérification…' : 'Ouvrir la console'}
          </button>
          <p className="form__note" role="status">
            Accès réservé au réseau VPN d’administration.
          </p>
        </form>
        <div className="login-card__fact">
          <Globe size={18} />
          <span>WireGuard, Zabbix et SSH sont réunis dans une seule console.</span>
        </div>
      </section>
    </main>
  );
}

export function ForcePasswordChange({ user, onChanged }) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event) {
    event.preventDefault();
    setError('');
    if (!currentPassword) {
      setError('Écrivez le mot de passe actuel');
      return;
    }
    if (newPassword.length < 12) {
      setError('Le nouveau mot de passe doit contenir au moins 12 caractères');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('La confirmation ne correspond pas au nouveau mot de passe');
      return;
    }
    setBusy(true);
    try {
      await api('/api/auth/change-password', {
        method: 'POST',
        body: { current_password: currentPassword, new_password: newPassword },
      });
      await onChanged();
    } catch (err) {
      setError(err.message || 'Impossible de modifier le mot de passe');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-screen">
      <section className="login-card" aria-labelledby="password-title">
        <div className="login-card__brand">
          <div className="brand-mark" aria-hidden="true">M</div>
          <div>
            <p className="eyebrow">Première connexion</p>
            <h1 id="password-title">Changer le mot de passe</h1>
          </div>
        </div>
        <p className="login-card__lead">
          Le compte {user.username} utilise encore un mot de passe initial. Choisissez un mot de passe d’exploitation.
        </p>
        <form className="form" onSubmit={submit} noValidate>
          <div className="field">
            <label htmlFor="current-password">Mot de passe actuel</label>
            <input
              id="current-password"
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(event) => setCurrentPassword(event.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="new-password">Nouveau mot de passe</label>
            <input
              id="new-password"
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="confirm-password">Confirmation</label>
            <input
              id="confirm-password"
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(event) => setConfirmPassword(event.target.value)}
            />
          </div>
          {error ? (
            <p className="field__error"><AlertTriangle size={15} /> {error}</p>
          ) : null}
          <button className="btn btn--primary btn--full" type="submit" disabled={busy}>
            {busy ? 'Enregistrement…' : 'Enregistrer le mot de passe'}
          </button>
        </form>
      </section>
    </main>
  );
}
