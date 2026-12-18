import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Add,
  AlertTriangle,
  ArrowLeft,
  Bolt,
  CheckCircle,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Folder,
  Gears,
  List,
  Lock,
  Pen,
  Search,
  Trash,
  User,
  UserCross,
  Users,
  Wifi,
} from '@getpapillon/papicons';
import { api } from '../api.js';
import {
  cleanInterfaceName,
  formatBitsPerSecond,
  formatBytes,
  formatDateTime,
  formatLatency,
  formatPercent,
  formatUptime,
  routerState,
} from '../format.js';
import { ProvisionModal, RouterInfoModal, TempNetworkModal, WifiModal } from './Modals.jsx';

function StatusPill({ router }) {
  const state = routerState(router);
  return <span className={`status-pill status-pill--${state.key}`}>{state.label}</span>;
}

function Fact({ label, children }) {
  return (
    <div className="fact">
      <span>{label}</span>
      <strong>{children || '—'}</strong>
    </div>
  );
}

function ActionButton({ icon: Icon, label, description, onClick, busy }) {
  return (
    <button type="button" className="action-card" onClick={onClick} disabled={busy}>
      <span className="action-card__icon"><Icon size={20} /></span>
      <span>
        <strong>{label}</strong>
        <small>{description}</small>
      </span>
    </button>
  );
}

function timeRemaining(expireAt) {
  const end = new Date(expireAt).getTime();
  const diff = end - Date.now();
  if (Number.isNaN(end)) return '—';
  if (diff <= 0) return 'expiré';
  const minutes = Math.floor(diff / 60000);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);
  if (days > 0) return `${days} j ${hours % 24} h`;
  if (hours > 0) return `${hours} h ${String(minutes % 60).padStart(2, '0')} min`;
  return `${minutes} min`;
}

function TempNetworkCard({ network, onDelete, onCopy, busy }) {
  const [showKey, setShowKey] = useState(false);
  const expiry = new Date(network.expire_at);
  return (
    <li className="temp-net">
      <div className="temp-net__main">
        <strong>{network.ssid}</strong>
        <small>
          fin {expiry.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })}
          {' · '}reste {timeRemaining(network.expire_at)}
          {' · '}par {network.created_by}
        </small>
      </div>
      <div className="temp-net__key">
        <code>{showKey ? network.passphrase : '••••-••••-••••'}</code>
        <button type="button" className="icon-button" aria-label={showKey ? 'Masquer la clé' : 'Afficher la clé'} onClick={() => setShowKey((value) => !value)}>
          {showKey ? <EyeOff size={16} /> : <Eye size={16} />}
        </button>
        <button type="button" className="icon-button" aria-label="Copier la clé" onClick={() => onCopy(network)}>
          <Copy size={16} />
        </button>
      </div>
      <button type="button" className="btn btn--danger btn--small" onClick={() => onDelete(network)} disabled={busy}>
        <Trash size={15} /> Supprimer
      </button>
    </li>
  );
}

export default function RouterDetail({ router, onBack, onNotify, onRefresh, onUnauthorized }) {
  const [busyAction, setBusyAction] = useState('');
  const [actionError, setActionError] = useState('');
  const [testResult, setTestResult] = useState(null);
  const [backups, setBackups] = useState([]);
  const [diagnostics, setDiagnostics] = useState(null);
  const [activeDiagnostic, setActiveDiagnostic] = useState('system');
  const [modal, setModal] = useState('');
  const [tempNetworks, setTempNetworks] = useState([]);
  const [tempError, setTempError] = useState('');
  const [tempBusy, setTempBusy] = useState(false);
  const [clients, setClients] = useState([]);
  const [bannedClients, setBannedClients] = useState([]);
  const [clientsError, setClientsError] = useState('');
  const [clientsBusy, setClientsBusy] = useState(false);
  const [, setClockTick] = useState(0);

  const metrics = router.monitoring || {};
  const interfaces = useMemo(() => router.zabbix?.interfaces_detail || [], [router]);

  const guard = useCallback((error) => {
    if (error.status === 401) onUnauthorized();
    return error.message || 'Action impossible';
  }, [onUnauthorized]);

  const loadBackups = useCallback(async () => {
    try {
      const data = await api(`/api/routers/${router.id}/backups`);
      setBackups(data.files || []);
    } catch {
      setBackups([]);
    }
  }, [router.id]);

  const loadTempNetworks = useCallback(async () => {
    try {
      const data = await api(`/api/routers/${router.id}/temp-networks`);
      setTempNetworks(data.networks || []);
      setTempError(data.router_error || '');
    } catch {
      setTempNetworks([]);
    }
  }, [router.id]);

  const loadClients = useCallback(async () => {
    try {
      const data = await api(`/api/routers/${router.id}/clients`);
      setClients(data.clients || []);
      setBannedClients(data.banned || []);
      setClientsError(data.router_error || '');
    } catch {
      setClientsError('Lecture impossible');
    }
  }, [router.id]);

  useEffect(() => {
    setDiagnostics(null);
    setTestResult(null);
    setActionError('');
    loadBackups();
    loadTempNetworks();
    loadClients();
  }, [loadBackups, loadTempNetworks, loadClients, router.id]);

  useEffect(() => {
    const timer = setInterval(() => loadClients(), 45000);
    return () => clearInterval(timer);
  }, [loadClients]);

  useEffect(() => {
    const timer = setInterval(() => setClockTick((tick) => tick + 1), 30000);
    return () => clearInterval(timer);
  }, []);

  async function runAction(action, callback, successMessage) {
    setBusyAction(action);
    setActionError('');
    try {
      await callback();
      if (successMessage) onNotify('success', successMessage);
      onRefresh(false);
    } catch (error) {
      setActionError(guard(error));
    } finally {
      setBusyAction('');
    }
  }

  async function testSsh() {
    await runAction('test', async () => {
      const result = await api(`/api/routers/${router.id}/actions/test-ssh`, { method: 'POST' });
      setTestResult(result);
    }, 'Connexion SSH centrale validée');
  }

  async function createBackup() {
    await runAction('backup', async () => {
      await api(`/api/routers/${router.id}/actions/backup`, { method: 'POST' });
      await loadBackups();
    }, 'Sauvegarde créée sur le serveur central');
  }

  async function loadDiagnostics() {
    await runAction('diagnostics', async () => {
      const data = await api(`/api/routers/${router.id}/diagnostics`);
      setDiagnostics(data.diagnostics || {});
    }, 'Diagnostics actualisés');
  }

  async function submitWifi(payload) {
    await api(`/api/routers/${router.id}/actions/wifi`, { method: 'POST', body: payload });
    setModal('');
    onNotify('success', `Configuration Wi-Fi appliquée sur ${router.name}`);
    onRefresh(false);
  }

  async function submitProvision(payload) {
    await api(`/api/routers/${router.id}/actions/provision-access`, { method: 'POST', body: payload });
    setModal('');
    onNotify('success', `Accès central installé et vérifié sur ${router.name}`);
    onRefresh(false);
  }

  async function submitRouterInfo(payload) {
    const renamed = payload.name !== router.name;
    if (renamed) {
      await api(`/api/routers/${router.id}/actions/identity`, { method: 'POST', body: { name: payload.name } });
    }
    if (payload.site !== (router.site || '') || payload.notes !== (router.notes || '')) {
      await api(`/api/routers/${router.id}`, { method: 'PATCH', body: { site: payload.site, notes: payload.notes } });
    }
    setModal('');
    onNotify('success', renamed ? `Routeur renommé « ${payload.name} » — visible dans WebFig` : 'Informations du routeur enregistrées');
    onRefresh(false);
  }

  async function submitTempNetwork(payload) {
    const data = await api(`/api/routers/${router.id}/actions/temp-network`, { method: 'POST', body: payload });
    await loadTempNetworks();
    onNotify('success', `Réseau temporaire « ${data.network.ssid} » créé sur ${router.name}`);
    return data.network;
  }

  async function deleteTempNetwork(network) {
    if (!window.confirm(`Supprimer maintenant le réseau « ${network.ssid} » ? Les invités connectés seront déconnectés.`)) return;
    setTempBusy(true);
    try {
      await api(`/api/routers/${router.id}/temp-networks/${network.iface}`, { method: 'DELETE' });
      onNotify('success', `Réseau « ${network.ssid} » supprimé`);
      await loadTempNetworks();
    } catch (error) {
      setActionError(guard(error));
    } finally {
      setTempBusy(false);
    }
  }

  async function copyTempKey(network) {
    try {
      await navigator.clipboard.writeText(`Réseau : ${network.ssid}\nClé : ${network.passphrase}`);
      onNotify('success', 'Nom et clé copiés');
    } catch {
      onNotify('error', 'Copie impossible dans ce navigateur');
    }
  }

  async function banClient(client) {
    const label = client.hostname || client.mac_address;
    if (!window.confirm(`Bannir « ${label} » du Wi-Fi ? L’appareil est déconnecté immédiatement et ne pourra plus se reconnecter à aucun réseau de ce routeur, jusqu’à réautorisation.`)) return;
    setClientsBusy(true);
    try {
      await api(`/api/routers/${router.id}/actions/ban-client`, { method: 'POST', body: { mac_address: client.mac_address, hostname: client.hostname || '' } });
      onNotify('success', `${label} banni du Wi-Fi`);
      await loadClients();
    } catch (error) {
      setActionError(guard(error));
    } finally {
      setClientsBusy(false);
    }
  }

  async function unbanClient(entry) {
    if (!window.confirm(`Réautoriser l’appareil ${entry.mac_address} à se connecter au Wi-Fi ?`)) return;
    setClientsBusy(true);
    try {
      await api(`/api/routers/${router.id}/actions/unban-client`, { method: 'POST', body: { mac_address: entry.mac_address } });
      onNotify('success', `${entry.mac_address} réautorisé`);
      await loadClients();
    } catch (error) {
      setActionError(guard(error));
    } finally {
      setClientsBusy(false);
    }
  }

  async function copyVpnAddress() {
    try {
      await navigator.clipboard.writeText(router.vpn_ip);
      onNotify('success', 'Adresse VPN copiée');
    } catch {
      onNotify('error', 'Copie impossible dans ce navigateur');
    }
  }

  const diagnosticKeys = diagnostics ? Object.keys(diagnostics) : [];

  return (
    <div className="detail-page">
      <button type="button" className="back-link" onClick={onBack}>
        <ArrowLeft size={17} /> Retour aux routeurs
      </button>

      <header className="detail-hero">
        <div>
          <p className="eyebrow">Routeur MikroTik</p>
          <div className="detail-hero__title">
            <h1>{router.name}</h1>
            <button type="button" className="icon-button" title="Modifier les informations du routeur" aria-label="Modifier les informations du routeur" onClick={() => setModal('router-info')}>
              <Pen size={17} />
            </button>
            <StatusPill router={router} />
          </div>
          <p className="detail-hero__lead">
            {router.model || 'Modèle inconnu'} · RouterOS {router.routeros_version || 'inconnue'} · {router.vpn_ip}
          </p>
        </div>
        <div className="detail-hero__actions">
          <button type="button" className="btn btn--secondary" onClick={copyVpnAddress}>
            <Copy size={16} /> Copier l’adresse VPN
          </button>
          <a className="btn btn--primary" href={`http://${router.vpn_ip}`} target="_blank" rel="noreferrer">
            <ExternalLink size={16} /> Ouvrir WebFig
          </a>
        </div>
      </header>

      {actionError ? <p className="inline-alert inline-alert--error"><AlertTriangle size={17} /> {actionError}</p> : null}
      {testResult ? (
        <p className="inline-alert inline-alert--success">
          <CheckCircle size={17} /> SSH validé: identité {testResult.identity || 'inconnue'}, RouterOS {testResult.version || 'inconnue'}, charge CPU {testResult.cpu_load || '—'} %.
        </p>
      ) : null}

      <section className="detail-grid" aria-label="État du routeur">
        <article className="panel panel--wide">
          <div className="panel__head">
            <h2>Métriques de supervision</h2>
            <span>{router.zabbix ? `Hôte Zabbix ${router.zabbix.hostid}` : 'Non lié à Zabbix'}</span>
          </div>
          <div className="kpi-grid kpi-grid--detail">
            <div className="kpi"><span>Disponibilité ICMP</span><strong>{metrics.icmp_ping === 1 ? '100 %' : metrics.icmp_ping === 0 ? '0 %' : '—'}</strong></div>
            <div className="kpi"><span>Temps de réponse</span><strong>{formatLatency(metrics.icmp_response_time)}</strong></div>
            <div className="kpi"><span>CPU moyen</span><strong>{formatPercent(metrics.cpu_utilization)}</strong></div>
            <div className="kpi"><span>Mémoire utilisée</span><strong>{formatPercent(metrics.memory_utilization)}</strong></div>
            <div className="kpi"><span>Uptime</span><strong>{formatUptime(metrics.uptime_seconds)}</strong></div>
            <div className="kpi"><span>Éléments Zabbix</span><strong>{router.zabbix?.items_with_values ?? '—'} / {router.zabbix?.items_count ?? '—'}</strong></div>
          </div>
        </article>

        <article className="panel">
          <div className="panel__head"><h2>Accès d’exploitation</h2></div>
          <div className="facts-list">
            <Fact label="WebFig">http://{router.vpn_ip}</Fact>
            <Fact label="WinBox">{router.vpn_ip}</Fact>
            <Fact label="SSH central">{router.ssh_username}@{router.vpn_ip}:{router.ssh_port}</Fact>
            <Fact label="Site">{router.site}</Fact>
            <Fact label="Notes">{router.notes}</Fact>
          </div>
        </article>
      </section>

      <section className="panel">
        <div className="panel__head">
          <h2>Actions de gestion</h2>
          <span>SSH chiffré, sauvegarde avant changement, journalisation</span>
        </div>
        <div className="actions-grid">
          <ActionButton icon={Lock} label="Installer l’accès central" description="Créer le compte à clé SSH sur le routeur" onClick={() => setModal('provision')} busy={busyAction !== ''} />
          <ActionButton icon={Bolt} label="Tester la connexion SSH" description="Vérifier la clé centrale et lire le système" onClick={testSsh} busy={busyAction !== ''} />
          <ActionButton icon={Download} label="Créer une sauvegarde" description="Exporter .rsc et .backup vers le serveur" onClick={createBackup} busy={busyAction !== ''} />
          <ActionButton icon={Wifi} label="Configurer le Wi-Fi" description="SSID, clé, pays et sécurité WPA" onClick={() => setModal('wifi')} busy={busyAction !== ''} />
          <ActionButton icon={Users} label="Réseau de réunion" description="Wi-Fi invité isolé, supprimé automatiquement" onClick={() => setModal('temp-network')} busy={busyAction !== ''} />
          <ActionButton icon={Search} label="Lire les diagnostics" description="Interfaces, adresses, WireGuard, routes et Wi-Fi" onClick={loadDiagnostics} busy={busyAction !== ''} />
        </div>
        {busyAction ? (
          <p className="busy-line"><Gears size={16} /> Action en cours: {{ test: 'test SSH', backup: 'sauvegarde', diagnostics: 'diagnostics' }[busyAction] || busyAction}. Ne fermez pas cette page.</p>
        ) : null}
      </section>

      <section className="panel">
        <div className="panel__head">
          <h2>Réseaux Wi-Fi temporaires</h2>
          <button type="button" className="btn btn--secondary btn--small" onClick={() => setModal('temp-network')}>
            <Add size={16} /> Nouveau réseau de réunion
          </button>
        </div>
        {tempError ? <p className="inline-alert inline-alert--error"><AlertTriangle size={16} /> Lecture du routeur impossible: {tempError}</p> : null}
        {tempNetworks.length ? (
          <ul className="temp-net-list">
            {tempNetworks.map((network) => (
              <TempNetworkCard key={network.iface} network={network} onDelete={deleteTempNetwork} onCopy={copyTempKey} busy={tempBusy} />
            ))}
          </ul>
        ) : (
          <p className="empty-copy">
            Aucun réseau temporaire actif. Créez un réseau de réunion isolé : il donne uniquement accès à Internet
            et disparait automatiquement à l’heure prévue, sans jamais modifier le réseau principal.
          </p>
        )}
      </section>

      <section className="panel">
        <div className="panel__head">
          <h2>Utilisateurs du réseau</h2>
          <button type="button" className="btn btn--secondary btn--small" onClick={loadClients} disabled={clientsBusy}>Actualiser</button>
        </div>
        {clientsError ? <p className="inline-alert inline-alert--error"><AlertTriangle size={16} /> Lecture du routeur impossible: {clientsError}</p> : null}
        {!clientsError && clients.length === 0 && bannedClients.length === 0 ? (
          <p className="empty-copy">
            Aucun appareil connecté au Wi-Fi pour l’instant. Quand des utilisateurs se connecteront — au réseau
            principal ou à un réseau de réunion — ils apparaitront ici groupés par réseau, avec la possibilité
            de bannir un appareil indésirable.
          </p>
        ) : null}
        {Object.entries(clients.reduce((groups, client) => {
          const key = client.ssid || client.interface || 'Réseau inconnu';
          (groups[key] = groups[key] || []).push(client);
          return groups;
        }, {})).map(([ssid, members]) => (
          <div className="client-group" key={ssid}>
            <h3 className="client-group__title">
              <Wifi size={16} /> {ssid} <span>{members.length} connecté{members.length > 1 ? 's' : ''}</span>
            </h3>
            <ul className="client-list">
              {members.map((client) => (
                <li className={client.evasion_suspect ? 'client-row client-row--suspect' : 'client-row'} key={client.mac_address}>
                  <div className="client-row__main">
                    <strong>{client.hostname || client.mac_address}</strong>
                    <small>
                      {client.ip || 'pas d’adresse IP'} · {client.mac_address}
                      {client.hostname ? '' : ' · nom inconnu'}
                    </small>
                    {client.evasion_suspect ? (
                      <small className="client-row__warning">
                        <AlertTriangle size={13} /> Cet appareil porte le nom d’un appareil déjà banni
                        (sous {client.banned_before_as}) — il a peut-être changé d’adresse MAC pour contourner le bannissement.
                      </small>
                    ) : null}
                  </div>
                  <div className="client-row__meta">
                    <span title="Signal reçu">{client.signal ? `${client.signal} dBm` : '—'}</span>
                    <span title="Ancienneté de connexion">{client.uptime || '—'}</span>
                    <span title="Bande">{client.band || '—'}</span>
                  </div>
                  <button type="button" className="btn btn--danger btn--small" onClick={() => banClient(client)} disabled={clientsBusy}>
                    <UserCross size={15} /> Bannir
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ))}
        {bannedClients.length ? (
          <div className="client-group client-group--banned">
            <h3 className="client-group__title">
              <UserCross size={16} /> Appareils bannis <span>{bannedClients.length}</span>
            </h3>
            <ul className="client-list">
              {bannedClients.map((entry) => (
                <li className="client-row client-row--banned" key={entry.mac_address}>
                  <div className="client-row__main">
                    <strong>{entry.hostname ? `${entry.hostname} · ` : ''}{entry.mac_address}</strong>
                    <small>{entry.comment || 'banni de tous les réseaux Wi-Fi du routeur'}</small>
                  </div>
                  <button type="button" className="btn btn--secondary btn--small" onClick={() => unbanClient(entry)} disabled={clientsBusy}>
                    <User size={15} /> Réautoriser
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </section>

      <section className="detail-grid detail-grid--lower">
        <article className="panel panel--wide">
          <div className="panel__head">
            <h2>Trafic des interfaces</h2>
            <span>Valeurs instantanées lues par Zabbix</span>
          </div>
          {interfaces.length ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Interface</th><th>Entrant</th><th>Sortant</th><th>État</th><th>Erreurs</th></tr>
                </thead>
                <tbody>
                  {interfaces.slice(0, 20).map((item) => (
                    <tr key={item.name}>
                      <td>{cleanInterfaceName(item.name)}</td>
                      <td>↓ {formatBitsPerSecond(item.bits_received)}</td>
                      <td>↑ {formatBitsPerSecond(item.bits_sent)}</td>
                      <td>{item.operational_status === '1' ? 'active' : item.operational_status || '—'}</td>
                      <td>{(item.errors_in || 0) + (item.errors_out || 0)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <p className="empty-copy">Aucune métrique d’interface disponible pour ce routeur.</p>}
        </article>

        <article className="panel">
          <div className="panel__head">
            <h2>Sauvegardes</h2>
            <Folder size={18} />
          </div>
          {backups.length ? (
            <ul className="backup-list">
              {backups.slice(0, 8).map((file) => (
                <li key={file.filename}>
                  <span>{file.filename}</span>
                  <small>{formatBytes(file.size)} · {formatDateTime(file.modified_at)}</small>
                </li>
              ))}
            </ul>
          ) : <p className="empty-copy">Aucune sauvegarde créée par la console.</p>}
        </article>
      </section>

      <section className="panel">
        <div className="panel__head">
          <h2>Diagnostics RouterOS</h2>
          <span>Lecture seule par SSH</span>
        </div>
        {!diagnostics ? (
          <div className="empty-state empty-state--small">
            <List size={28} />
            <p>Chargez les diagnostics pour inspecter l’état réel du routeur sans ouvrir WinBox.</p>
            <button type="button" className="btn btn--secondary" onClick={loadDiagnostics} disabled={busyAction !== ''}>Lire les diagnostics</button>
          </div>
        ) : (
          <div className="diagnostics">
            <div className="diagnostics__tabs" role="tablist" aria-label="Sections de diagnostic">
              {diagnosticKeys.map((key) => (
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeDiagnostic === key}
                  className={activeDiagnostic === key ? 'diag-tab diag-tab--active' : 'diag-tab'}
                  key={key}
                  onClick={() => setActiveDiagnostic(key)}
                >
                  {key}
                </button>
              ))}
            </div>
            <pre className="terminal" tabIndex="0">{diagnostics[activeDiagnostic] || 'Aucune donnée'}</pre>
          </div>
        )}
      </section>

      {modal === 'wifi' ? <WifiModal router={router} onClose={() => setModal('')} onSubmit={submitWifi} /> : null}
      {modal === 'provision' ? <ProvisionModal router={router} onClose={() => setModal('')} onSubmit={submitProvision} /> : null}
      {modal === 'temp-network' ? <TempNetworkModal router={router} onClose={() => setModal('')} onSubmit={submitTempNetwork} /> : null}
      {modal === 'router-info' ? <RouterInfoModal router={router} onClose={() => setModal('')} onSubmit={submitRouterInfo} /> : null}
    </div>
  );
}
