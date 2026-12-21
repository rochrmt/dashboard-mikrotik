import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle, Copy } from '@getpapillon/papicons';
import { api } from '../api.js';
import { Modal, ModalError, WIFI_COUNTRIES } from './Modals.jsx';

function SecretLine({ label, value, onCopy }) {
  return (
    <div className="secret-line">
      <span>{label}</span>
      <code>{value}</code>
      <button type="button" className="icon-button" aria-label={`Copier ${label}`} onClick={() => onCopy(value)}>
        <Copy size={16} />
      </button>
    </div>
  );
}

export function NewRouterWizard({ onClose, onDone, onNotify }) {
  const [pending, setPending] = useState([]);
  const [form, setForm] = useState({ name: '', vpn_ip: '', site: '', ssid: 'WIFI MSP', passphrase: '', country: 'Cameroon' });
  const [nextIp, setNextIp] = useState('');
  const [current, setCurrent] = useState(null);
  const [secrets, setSecrets] = useState(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [warning, setWarning] = useState('');

  const load = useCallback(async () => {
    try {
      const data = await api('/api/provisioning');
      setPending(data.pending || []);
      setNextIp(data.next_ip || '');
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  function update(key, value) {
    setForm((state) => ({ ...state, [key]: value }));
  }

  async function copy(value) {
    try {
      await navigator.clipboard.writeText(value);
      onNotify('success', 'Copié');
    } catch {
      onNotify('error', 'Copie impossible : sélectionnez le texte à la main');
    }
  }

  async function create(event) {
    event.preventDefault();
    setError('');
    setBusy('create');
    try {
      const data = await api('/api/provisioning', { method: 'POST', body: { ...form, name: form.name.trim() } });
      setSecrets(data);
      setCurrent({ name: data.name, vpn_ip: data.vpn_ip });
      load();
    } catch (err) {
      setError(err.message || 'Création impossible');
    } finally {
      setBusy('');
    }
  }

  async function verify() {
    setError('');
    setWarning('');
    setBusy('verify');
    try {
      const data = await api(`/api/provisioning/${current.name}/verify`, { method: 'POST' });
      if (!data.zabbix.ok) {
        setWarning(`Routeur ajouté à la console, mais Zabbix a refusé la création de l'hôte : ${data.zabbix.error}. Relancez la vérification après correction.`);
        onDone();
        return;
      }
      onNotify('success', `${current.name} est en ligne et supervisé`);
      onDone();
      onClose();
    } catch (err) {
      setError(err.message || 'Vérification impossible');
    } finally {
      setBusy('');
    }
  }

  async function cancel(name) {
    if (!window.confirm(`Annuler le provisionnement de ${name} ? Le peer WireGuard sera révoqué.`)) return;
    setError('');
    try {
      await api(`/api/provisioning/${name}`, { method: 'DELETE' });
      setCurrent(null);
      setSecrets(null);
      load();
    } catch (err) {
      setError(err.message || 'Annulation impossible');
    }
  }

  if (current) {
    return (
      <Modal title={`Installer ${current.name}`} onClose={onClose} wide>
        <div className="wizard">
          <p className="inline-alert inline-alert--success"><CheckCircle size={17} /> Le tunnel et le script sont prêts pour {current.name} ({current.vpn_ip}).</p>
          {secrets ? (
            <section className="wizard__secrets">
              <h3>À noter maintenant</h3>
              <p>Ces valeurs ne seront plus affichées ici. Elles restent enregistrées sur le VPS dans /root/mikrotik-admin/secrets/{current.name}-router.env.</p>
              <SecretLine label="Wi-Fi" value={secrets.ssid} onCopy={copy} />
              <SecretLine label="Clé Wi-Fi" value={secrets.passphrase} onCopy={copy} />
              <SecretLine label="Mot de passe admin du routeur" value={secrets.admin_password} onCopy={copy} />
            </section>
          ) : null}
          <ol className="wizard__steps">
            <li>
              <strong>Télécharger le script</strong>
              <div><a className="btn btn--primary btn--small" href={`/api/provisioning/${current.name}/script`} download>Télécharger {current.name}.rsc</a></div>
            </li>
            <li>
              <strong>Préparer le routeur</strong>
              <span>Brancher Internet sur ether1, puis le remettre à zéro avec la configuration par défaut : <code>/system reset-configuration</code></span>
            </li>
            <li>
              <strong>Envoyer et exécuter le script</strong>
              <span>WinBox : glisser le fichier dans Files, puis dans le terminal : <code>/import file-name={current.name}.rsc</code></span>
            </li>
            <li>
              <strong>Vérifier</strong>
              <span>Attendre environ une minute que le tunnel monte, puis cliquer ci-dessous : la console teste le routeur, l'ajoute à l'inventaire et crée l'hôte Zabbix.</span>
            </li>
          </ol>
          <ModalError error={error} />
          {warning ? <p className="inline-alert inline-alert--warning"><AlertTriangle size={16} /> {warning}</p> : null}
          <div className="modal__actions">
            <button type="button" className="btn btn--secondary" onClick={() => cancel(current.name)}>Annuler ce routeur</button>
            <button type="button" className="btn btn--secondary" onClick={() => { setCurrent(null); setSecrets(null); }}>Retour</button>
            <button type="button" className="btn btn--primary" onClick={verify} disabled={busy === 'verify'}>
              {busy === 'verify' ? 'Vérification…' : 'Vérifier la connexion'}
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  return (
    <Modal title="Nouveau routeur" onClose={onClose} wide>
      {pending.length > 0 ? (
        <section className="wizard__pending">
          <h3>En attente d'installation</h3>
          {pending.map((item) => (
            <div key={item.name} className="wizard__pending-row">
              <span><strong>{item.name}</strong> · {item.vpn_ip}{item.site ? ` · ${item.site}` : ''}</span>
              <button type="button" className="btn btn--secondary btn--small" onClick={() => { setCurrent(item); setSecrets(null); }}>Reprendre</button>
            </div>
          ))}
        </section>
      ) : null}
      <form className="form form--grid" onSubmit={create} noValidate>
        <div className="field">
          <label htmlFor="new-name">Nom du routeur</label>
          <input id="new-name" value={form.name} onChange={(event) => update('name', event.target.value)} placeholder="routeur-002" autoFocus />
        </div>
        <div className="field">
          <label htmlFor="new-ip">Adresse VPN</label>
          <input id="new-ip" value={form.vpn_ip} onChange={(event) => update('vpn_ip', event.target.value)} placeholder={nextIp ? `${nextIp} (automatique)` : 'automatique'} />
        </div>
        <div className="field">
          <label htmlFor="new-site">Site</label>
          <input id="new-site" value={form.site} onChange={(event) => update('site', event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="new-country">Pays réglementaire</label>
          <input id="new-country" list="new-countries" value={form.country} onChange={(event) => update('country', event.target.value)} />
          <datalist id="new-countries">{WIFI_COUNTRIES.map((c) => <option key={c} value={c} />)}</datalist>
        </div>
        <div className="field">
          <label htmlFor="new-ssid">Nom du Wi-Fi</label>
          <input id="new-ssid" value={form.ssid} onChange={(event) => update('ssid', event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="new-pass">Clé Wi-Fi (vide = générée)</label>
          <input id="new-pass" value={form.passphrase} onChange={(event) => update('passphrase', event.target.value)} autoComplete="off" />
        </div>
        <ModalError error={error} />
        <div className="modal__actions">
          <button type="button" className="btn btn--secondary" onClick={onClose}>Fermer</button>
          <button type="submit" className="btn btn--primary" disabled={busy === 'create' || !form.name.trim()}>
            {busy === 'create' ? 'Création…' : 'Créer le tunnel et le script'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
