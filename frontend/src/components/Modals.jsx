import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle, Clock, Copy, Cross, Info, Pen, Wifi } from '@getpapillon/papicons';
import { api } from '../api.js';

// Pays verifies contre le domaine reglementaire du routeur (orthographe anglaise exacte).
// Les noms francais courants (Cameroun, Maroc, Espagne...) sont aussi acceptes :
// le serveur les traduit automatiquement.
export const WIFI_COUNTRIES = [
  'Afghanistan', 'Albania', 'Algeria', 'Argentina', 'Armenia', 'Australia', 'Austria',
  'Azerbaijan', 'Bahrain', 'Belarus', 'Belgium', 'Belize', 'Bolivia', 'Brazil',
  'Brunei Darussalam', 'Bulgaria', 'Burkina Faso', 'Cambodia', 'Cameroon', 'Canada',
  'Chad', 'Chile', 'China', 'Colombia', 'Costa Rica', 'Croatia', 'Cyprus', 'Denmark',
  'Dominican Republic', 'Ecuador', 'Egypt', 'El Salvador', 'Estonia', 'Ethiopia',
  'Finland', 'France', 'Georgia', 'Germany', 'Ghana', 'Greece', 'Guatemala', 'Honduras',
  'Hong Kong', 'Hungary', 'Iceland', 'India', 'Indonesia', 'Ireland', 'Israel', 'Italy',
  'Ivory Coast', 'Jamaica', 'Japan', 'Jordan', 'Kazakhstan', 'Kenya', 'Kuwait', 'Latvia',
  'Lebanon', 'Liechtenstein', 'Lithuania', 'Luxembourg', 'Malaysia', 'Malta', 'Mexico',
  'Moldova', 'Monaco', 'Montenegro', 'Morocco', 'Namibia', 'Nepal', 'Netherlands',
  'New Zealand', 'Nicaragua', 'Nigeria', 'Norway', 'Oman', 'Pakistan', 'Panama',
  'Paraguay', 'Peru', 'Philippines', 'Poland', 'Portugal', 'Qatar', 'Romania', 'Russia',
  'Rwanda', 'Saudi Arabia', 'Senegal', 'Serbia', 'Singapore', 'Slovenia', 'South Africa',
  'South Korea', 'Spain', 'Sri Lanka', 'Sweden', 'Switzerland', 'Taiwan', 'Tanzania',
  'Thailand', 'Togo', 'Tunisia', 'Turkey', 'Uganda', 'Ukraine', 'United Arab Emirates',
  'United Kingdom', 'United States', 'Uruguay', 'Venezuela', 'Zimbabwe',
];

export function Modal({ title, children, onClose, wide = false }) {
  const firstFieldRef = useRef(null);

  useEffect(() => {
    function onKeyDown(event) {
      if (event.key === 'Escape') onClose();
    }
    document.addEventListener('keydown', onKeyDown);
    const first = firstFieldRef.current;
    if (first) first.focus();
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  return (
    <div className="modal-backdrop" onMouseDown={(event) => {
      if (event.target === event.currentTarget) onClose();
    }}>
      <section className={wide ? 'modal modal--wide' : 'modal'} role="dialog" aria-modal="true" aria-labelledby="modal-title">
        <header className="modal__header">
          <h2 id="modal-title">{title}</h2>
          <button type="button" className="icon-button" aria-label="Fermer la fenêtre" onClick={onClose}>
            <Cross size={18} />
          </button>
        </header>
        {children}
      </section>
    </div>
  );
}

export function ModalError({ error }) {
  if (!error) return null;
  return <p className="form__error" role="alert"><AlertTriangle size={16} /> {error}</p>;
}

export function AddRouterModal({ onClose, onSubmit }) {
  const [form, setForm] = useState({
    name: '',
    vpn_ip: '',
    ssh_username: 'central-automation',
    ssh_port: 22,
    site: '',
    notes: '',
    zabbix_hostid: '',
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  function update(key, value) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  async function submit(event) {
    event.preventDefault();
    setError('');
    if (!form.name.trim()) return setError('Écrivez le nom du routeur');
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(form.vpn_ip.trim())) return setError('Écrivez une adresse IPv4 VPN valide');
    setBusy(true);
    try {
      await onSubmit({
        ...form,
        name: form.name.trim(),
        vpn_ip: form.vpn_ip.trim(),
        ssh_port: Number(form.ssh_port) || 22,
        enabled: true,
      });
    } catch (err) {
      setError(err.message || 'Impossible d’ajouter le routeur');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="Ajouter un routeur" onClose={onClose} wide>
      <form className="form form--grid" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="router-name">Nom du routeur</label>
          <input id="router-name" value={form.name} onChange={(event) => update('name', event.target.value)} autoFocus />
        </div>
        <div className="field">
          <label htmlFor="router-ip">Adresse IP VPN</label>
          <input id="router-ip" inputMode="numeric" value={form.vpn_ip} onChange={(event) => update('vpn_ip', event.target.value)} placeholder="10.20.0.2" />
        </div>
        <div className="field">
          <label htmlFor="router-site">Site</label>
          <input id="router-site" value={form.site} onChange={(event) => update('site', event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="router-zabbix">Identifiant hôte Zabbix</label>
          <input id="router-zabbix" inputMode="numeric" value={form.zabbix_hostid} onChange={(event) => update('zabbix_hostid', event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="router-ssh-user">Utilisateur SSH central</label>
          <input id="router-ssh-user" value={form.ssh_username} onChange={(event) => update('ssh_username', event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="router-ssh-port">Port SSH</label>
          <input id="router-ssh-port" type="number" min="1" max="65535" value={form.ssh_port} onChange={(event) => update('ssh_port', event.target.value)} />
        </div>
        <div className="field field--span">
          <label htmlFor="router-notes">Notes d’exploitation</label>
          <textarea id="router-notes" rows="3" value={form.notes} onChange={(event) => update('notes', event.target.value)} />
        </div>
        <ModalError error={error} />
        <div className="modal__actions">
          <button type="button" className="btn btn--secondary" onClick={onClose}>Annuler</button>
          <button type="submit" className="btn btn--primary" disabled={busy}>{busy ? 'Ajout…' : 'Ajouter le routeur'}</button>
        </div>
      </form>
    </Modal>
  );
}

export function WifiModal({ router, onClose, onSubmit }) {
  const [form, setForm] = useState({
    interface: 'wifi1',
    ssid: '',
    passphrase: '',
    country: 'France',
    enabled: true,
    security_mode: 'wpa2-wpa3',
    backup_before: true,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  function update(key, value) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  async function submit(event) {
    event.preventDefault();
    setError('');
    if (!form.ssid.trim()) return setError('Écrivez le nom du réseau Wi-Fi');
    if (form.passphrase.length < 8) return setError('La clé Wi-Fi doit contenir au moins 8 caractères');
    setBusy(true);
    try {
      await onSubmit({ ...form, ssid: form.ssid.trim() });
    } catch (err) {
      setError(err.message || 'La configuration Wi-Fi a été refusée');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={`Configurer le Wi-Fi de ${router.name}`} onClose={onClose} wide>
      <div className="modal__notice">
        <Wifi size={18} />
        <p>
          La console applique la configuration sur le paquet RouterOS <code>wifi</code>.
          {form.backup_before ? ' Une sauvegarde export et binaire sera créée avant modification.' : ' La sauvegarde préalable est désactivée.'}
          {' '}Les clients sans fil devront se reconnecter avec la nouvelle clé.
        </p>
      </div>
      <form className="form form--grid" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="wifi-interface">Interface Wi-Fi</label>
          <select id="wifi-interface" value={form.interface} onChange={(event) => update('interface', event.target.value)}>
            <option value="wifi1">wifi1</option>
            <option value="wifi2">wifi2</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="wifi-country">Pays réglementaire</label>
          <input id="wifi-country" list="wifi-countries" value={form.country} onChange={(event) => update('country', event.target.value)} />
          <datalist id="wifi-countries">
            {WIFI_COUNTRIES.map((country) => <option key={country} value={country} />)}
          </datalist>
        </div>
        <div className="field field--span">
          <label htmlFor="wifi-ssid">Nom du réseau Wi-Fi</label>
          <input id="wifi-ssid" value={form.ssid} onChange={(event) => update('ssid', event.target.value)} maxLength="32" autoFocus />
        </div>
        <div className="field field--span">
          <label htmlFor="wifi-passphrase">Clé Wi-Fi</label>
          <input id="wifi-passphrase" type="password" autoComplete="off" value={form.passphrase} onChange={(event) => update('passphrase', event.target.value)} minLength="8" maxLength="63" />
        </div>
        <div className="field">
          <label htmlFor="wifi-security">Sécurité</label>
          <select id="wifi-security" value={form.security_mode} onChange={(event) => update('security_mode', event.target.value)}>
            <option value="wpa2-wpa3">WPA2/WPA3 transition</option>
            <option value="wpa2">WPA2 seulement</option>
            <option value="wpa3">WPA3 seulement</option>
          </select>
        </div>
        <div className="check-row">
          <label>
            <input type="checkbox" checked={form.enabled} onChange={(event) => update('enabled', event.target.checked)} />
            Activer l’interface
          </label>
          <label>
            <input type="checkbox" checked={form.backup_before} onChange={(event) => update('backup_before', event.target.checked)} />
            Sauvegarder avant modification
          </label>
        </div>
        <ModalError error={error} />
        <div className="modal__actions">
          <button type="button" className="btn btn--secondary" onClick={onClose}>Annuler</button>
          <button type="submit" className="btn btn--primary" disabled={busy}>{busy ? 'Application…' : 'Appliquer la configuration Wi-Fi'}</button>
        </div>
      </form>
    </Modal>
  );
}

export function ChangePasswordModal({ onClose, onDone }) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event) {
    event.preventDefault();
    setError('');
    if (!currentPassword) return setError('Écrivez le mot de passe actuel');
    if (newPassword.length < 12) return setError('Le nouveau mot de passe doit contenir au moins 12 caractères');
    if (newPassword !== confirmPassword) return setError('La confirmation ne correspond pas au nouveau mot de passe');
    setBusy(true);
    try {
      await api('/api/auth/change-password', {
        method: 'POST',
        body: { current_password: currentPassword, new_password: newPassword },
      });
      onDone();
    } catch (err) {
      setError(err.message || 'Impossible de modifier le mot de passe');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="Changer le mot de passe" onClose={onClose}>
      <form className="form" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="modal-current-password">Mot de passe actuel</label>
          <input id="modal-current-password" type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} autoFocus />
        </div>
        <div className="field">
          <label htmlFor="modal-new-password">Nouveau mot de passe</label>
          <input id="modal-new-password" type="password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="modal-confirm-password">Confirmation</label>
          <input id="modal-confirm-password" type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} />
        </div>
        <ModalError error={error} />
        <div className="modal__actions">
          <button type="button" className="btn btn--secondary" onClick={onClose}>Annuler</button>
          <button type="submit" className="btn btn--primary" disabled={busy}>{busy ? 'Enregistrement…' : 'Enregistrer le mot de passe'}</button>
        </div>
      </form>
    </Modal>
  );
}

export function ProvisionModal({ router, onClose, onSubmit }) {
  const [adminUsername, setAdminUsername] = useState('admin');
  const [adminPassword, setAdminPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event) {
    event.preventDefault();
    setError('');
    if (!adminUsername.trim()) return setError('Écrivez le nom utilisateur administrateur actuel');
    if (!adminPassword) return setError('Écrivez le mot de passe administrateur actuel');
    setBusy(true);
    try {
      await onSubmit({ admin_username: adminUsername.trim(), admin_password: adminPassword });
    } catch (err) {
      setError(err.message || 'Provisionnement refusé');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={`Installer l’accès central sur ${router.name}`} onClose={onClose}>
      <div className="modal__notice">
        <Info size={18} />
        <p>
          Saisissez les identifiants administrateur <strong>du routeur MikroTik</strong> (ceux de WinBox/WebFig, pas ceux de cette console).
          Le mot de passe sert une seule fois à installer la clé SSH centrale. Il n’est ni stocké ni écrit dans le journal.
        </p>
      </div>
      <form className="form" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="provision-user">Utilisateur administrateur du routeur</label>
          <input id="provision-user" autoComplete="username" value={adminUsername} onChange={(event) => setAdminUsername(event.target.value)} autoFocus />
        </div>
        <div className="field">
          <label htmlFor="provision-password">Mot de passe administrateur du routeur</label>
          <input id="provision-password" type="password" autoComplete="off" value={adminPassword} onChange={(event) => setAdminPassword(event.target.value)} />
        </div>
        <ModalError error={error} />
        <div className="modal__actions">
          <button type="button" className="btn btn--secondary" onClick={onClose}>Annuler</button>
          <button type="submit" className="btn btn--primary" disabled={busy}>{busy ? 'Installation…' : 'Installer l’accès central'}</button>
        </div>
      </form>
    </Modal>
  );
}

const DURATION_OPTIONS = [
  { value: 30, label: '30 minutes' },
  { value: 60, label: '1 heure' },
  { value: 120, label: '2 heures' },
  { value: 240, label: '4 heures' },
  { value: 480, label: '8 heures' },
  { value: 720, label: '12 heures' },
  { value: 1440, label: '24 heures' },
  { value: 2880, label: '2 jours' },
  { value: 10080, label: '7 jours' },
];

export function TempNetworkModal({ router, onClose, onSubmit }) {
  const [form, setForm] = useState({
    ssid: '',
    passphrase: '',
    duration_minutes: 120,
    security_mode: 'wpa2-wpa3',
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [created, setCreated] = useState(null);
  const [copied, setCopied] = useState(false);

  function update(key, value) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  async function submit(event) {
    event.preventDefault();
    setError('');
    if (!form.ssid.trim()) return setError('Écrivez le nom du réseau de réunion');
    if (form.passphrase && form.passphrase.length < 8) return setError('La clé doit contenir au moins 8 caractères, ou rester vide pour être générée');
    setBusy(true);
    try {
      const result = await onSubmit({ ...form, ssid: form.ssid.trim(), duration_minutes: Number(form.duration_minutes) });
      setCreated(result);
    } catch (err) {
      setError(err.message || 'La création du réseau a été refusée');
    } finally {
      setBusy(false);
    }
  }

  async function copyKey() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(`Réseau : ${created.ssid}\nClé : ${created.passphrase}`);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  if (created) {
    const expiry = new Date(created.expire_at);
    return (
      <Modal title="Réseau temporaire actif" onClose={onClose}>
        <div className="modal__notice modal__notice--success">
          <CheckCircle size={18} />
          <p>
            Le réseau est diffusé et isolé du réseau interne : les invités ont uniquement accès à Internet.
            Il sera supprimé automatiquement le {expiry.toLocaleDateString('fr-FR')} à {expiry.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })}.
          </p>
        </div>
        <div className="share-box">
          <div>
            <span>Nom du réseau</span>
            <strong>{created.ssid}</strong>
          </div>
          <div>
            <span>Clé Wi-Fi</span>
            <strong className="share-box__key">{created.passphrase}</strong>
          </div>
        </div>
        {created.enforcement === 'console' ? (
          <p className="form__note">
            La suppression à l’heure prévue est assurée par la console centrale.
          </p>
        ) : (
          <p className="form__note">
            La suppression est programmée dans le routeur lui-même : elle aura lieu même si la console est injoignable.
          </p>
        )}
        <div className="modal__actions">
          <button type="button" className="btn btn--secondary" onClick={copyKey}>
            <Copy size={16} /> {copied ? 'Copié !' : 'Copier nom et clé'}
          </button>
          <button type="button" className="btn btn--primary" onClick={onClose}>Terminer</button>
        </div>
      </Modal>
    );
  }

  return (
    <Modal title={`Nouveau réseau temporaire sur ${router.name}`} onClose={onClose}>
      <div className="modal__notice">
        <Clock size={18} />
        <p>
          Un réseau Wi-Fi invité séparé est créé immédiatement, avec Internet seulement, isolé de votre réseau interne.
          Il disparait automatiquement à la fin de la durée choisie. Le réseau principal n’est pas modifié.
        </p>
      </div>
      <form className="form" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="temp-ssid">Nom du réseau de réunion</label>
          <input id="temp-ssid" value={form.ssid} onChange={(event) => update('ssid', event.target.value)} maxLength="32" placeholder="Reunion-Equipe" autoFocus />
        </div>
        <div className="field">
          <label htmlFor="temp-passphrase">Clé Wi-Fi (vide = générée automatiquement)</label>
          <input id="temp-passphrase" value={form.passphrase} onChange={(event) => update('passphrase', event.target.value)} maxLength="63" autoComplete="off" placeholder="Laisser vide pour une clé aléatoire" />
        </div>
        <div className="field">
          <label htmlFor="temp-duration">Suppression automatique après</label>
          <select id="temp-duration" value={form.duration_minutes} onChange={(event) => update('duration_minutes', event.target.value)}>
            {DURATION_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="temp-security">Sécurité</label>
          <select id="temp-security" value={form.security_mode} onChange={(event) => update('security_mode', event.target.value)}>
            <option value="wpa2-wpa3">WPA2/WPA3 transition</option>
            <option value="wpa2">WPA2 seulement</option>
            <option value="wpa3">WPA3 seulement</option>
          </select>
        </div>
        <ModalError error={error} />
        <div className="modal__actions">
          <button type="button" className="btn btn--secondary" onClick={onClose}>Annuler</button>
          <button type="submit" className="btn btn--primary" disabled={busy}>{busy ? 'Création…' : 'Créer le réseau temporaire'}</button>
        </div>
      </form>
    </Modal>
  );
}

export function RouterInfoModal({ router, onClose, onSubmit }) {
  const [form, setForm] = useState({
    name: router.name || '',
    site: router.site || '',
    notes: router.notes || '',
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  function update(key, value) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  async function submit(event) {
    event.preventDefault();
    setError('');
    const name = form.name.trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9_.#@-]{0,63}$/.test(name)) {
      return setError('Nom invalide : lettres, chiffres, tirets, underscores et points, en commençant par une lettre ou un chiffre');
    }
    setBusy(true);
    try {
      await onSubmit({ name, site: form.site.trim(), notes: form.notes.trim() });
    } catch (err) {
      setError(err.message || 'Enregistrement refusé');
    } finally {
      setBusy(false);
    }
  }

  const nameChanged = form.name.trim() !== router.name;

  return (
    <Modal title={`Informations de ${router.name}`} onClose={onClose}>
      <div className="modal__notice">
        <Pen size={18} />
        <p>
          Le nom est appliqué immédiatement au routeur lui-même : il devient visible dans WebFig, WinBox et en SSH.
          Inversement, si le nom est modifié directement sur le routeur, la console le reprend automatiquement.
          Le site et les notes sont des repères internes à la console, sans effet sur le routeur.
        </p>
      </div>
      <form className="form" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="info-name">Nom du routeur (identité RouterOS)</label>
          <input id="info-name" value={form.name} onChange={(event) => update('name', event.target.value)} maxLength="64" autoFocus />
          {nameChanged ? <small className="field__hint">Le routeur sera renommé immédiatement, y compris dans WebFig.</small> : null}
        </div>
        <div className="field">
          <label htmlFor="info-site">Site (repère console)</label>
          <input id="info-site" value={form.site} onChange={(event) => update('site', event.target.value)} maxLength="80" placeholder="Ex. Agence de Douala" />
        </div>
        <div className="field">
          <label htmlFor="info-notes">Notes (repère console)</label>
          <textarea id="info-notes" value={form.notes} onChange={(event) => update('notes', event.target.value)} maxLength="500" rows="3" placeholder="Contact sur place, particularités du site…" />
        </div>
        <ModalError error={error} />
        <div className="modal__actions">
          <button type="button" className="btn btn--secondary" onClick={onClose} disabled={busy}>Annuler</button>
          <button type="submit" className="btn btn--primary" disabled={busy}>
            {busy ? 'Application…' : nameChanged ? 'Renommer et enregistrer' : 'Enregistrer'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
