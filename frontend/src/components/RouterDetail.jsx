import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Bolt,
  CheckCircle,
  Copy,
  Download,
  ExternalLink,
  Folder,
  Gears,
  List,
  Lock,
  Search,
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
import { ProvisionModal, WifiModal } from './Modals.jsx';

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

export default function RouterDetail({ router, onBack, onNotify, onRefresh, onUnauthorized }) {
  const [busyAction, setBusyAction] = useState('');
  const [actionError, setActionError] = useState('');
  const [testResult, setTestResult] = useState(null);
  const [backups, setBackups] = useState([]);
  const [diagnostics, setDiagnostics] = useState(null);
  const [activeDiagnostic, setActiveDiagnostic] = useState('system');
  const [modal, setModal] = useState('');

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

  useEffect(() => {
    setDiagnostics(null);
    setTestResult(null);
    setActionError('');
    loadBackups();
  }, [loadBackups, router.id]);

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
          <ActionButton icon={Search} label="Lire les diagnostics" description="Interfaces, adresses, WireGuard, routes et Wi-Fi" onClick={loadDiagnostics} busy={busyAction !== ''} />
        </div>
        {busyAction ? (
          <p className="busy-line"><Gears size={16} /> Action en cours: {{ test: 'test SSH', backup: 'sauvegarde', diagnostics: 'diagnostics' }[busyAction] || busyAction}. Ne fermez pas cette page.</p>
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
    </div>
  );
}
