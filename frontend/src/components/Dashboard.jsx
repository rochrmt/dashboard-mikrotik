import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Add,
  AlertTriangle,
  CheckCircle,
  Clock,
  Cross,
  Gears,
  Globe,
  Home,
  List,
  Lock,
  Logout,
  Search,
  User,
} from '@getpapillon/papicons';
import { api } from '../api.js';
import { formatDateTime, formatPercent } from '../format.js';
import { AddRouterModal, ChangePasswordModal } from './Modals.jsx';
import { NewRouterWizard } from './Provisioning.jsx';
import RouterCard from './RouterCard.jsx';
import RouterDetail from './RouterDetail.jsx';

function Notice({ notice, onClose }) {
  if (!notice) return null;
  return (
    <div className={`notice notice--${notice.type}`} role="status">
      {notice.type === 'success' ? <CheckCircle size={18} /> : <AlertTriangle size={18} />}
      <span>{notice.text}</span>
      <button type="button" className="icon-button" aria-label="Fermer la notification" onClick={onClose}>
        <Cross size={15} />
      </button>
    </div>
  );
}

function Kpi({ label, value, detail, tone = '' }) {
  return (
    <article className={`kpi-card ${tone ? `kpi-card--${tone}` : ''}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </article>
  );
}

function EmptyInventory({ onSync, onAdd, syncBusy }) {
  return (
    <section className="empty-state">
      <Globe size={40} />
      <h2>Aucun routeur dans l’inventaire</h2>
      <p>
        Synchronisez le groupe Zabbix « MikroTik routers » ou ajoutez manuellement un routeur joignable par son adresse VPN.
      </p>
      <div className="btn-row">
        <button type="button" className="btn btn--primary" onClick={onSync} disabled={syncBusy}>
          {syncBusy ? 'Synchronisation…' : 'Synchroniser Zabbix'}
        </button>
        <button type="button" className="btn btn--secondary" onClick={onAdd}>Ajouter un routeur</button>
      </div>
    </section>
  );
}

function AuditList({ events, compact = false }) {
  if (!events?.length) return <p className="empty-copy">Aucune action journalisée.</p>;
  return (
    <div className="table-wrap">
      <table className="audit-table">
        <thead>
          <tr><th>Date</th><th>Acteur</th><th>Action</th><th>Routeur</th><th>Statut</th>{compact ? null : <th>Détail</th>}</tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id}>
              <td>{formatDateTime(event.ts)}</td>
              <td>{event.actor}</td>
              <td><code>{event.action}</code></td>
              <td>{event.router_name || '—'}</td>
              <td><span className={`status-pill status-pill--${event.status === 'success' ? 'online' : 'down'}`}>{event.status}</span></td>
              {compact ? null : <td className="audit-detail">{event.detail || '—'}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Overview({ overview, routers, auditEvents, onOpenRouter, onSync, onAdd, onWizard, syncBusy, zabbixError }) {
  return (
    <div className="overview-page">
      <header className="page-head">
        <div>
          <p className="eyebrow">Console centrale</p>
          <h1>Supervision et gestion MikroTik</h1>
          <p>
            Une interface pour voir l’état des routeurs, ouvrir leur interface et appliquer les configurations à distance.
          </p>
        </div>
        <div className="page-head__actions">
          <button type="button" className="btn btn--secondary" onClick={onSync} disabled={syncBusy}>
            <Search size={16} /> {syncBusy ? 'Synchronisation…' : 'Synchroniser Zabbix'}
          </button>
          <button type="button" className="btn btn--secondary" onClick={onAdd}>
            <Add size={16} /> Ajouter un routeur existant
          </button>
          <button type="button" className="btn btn--primary" onClick={onWizard}>
            <Add size={16} /> Nouveau routeur
          </button>
        </div>
      </header>

      {zabbixError ? (
        <p className="inline-alert inline-alert--error"><AlertTriangle size={17} /> Zabbix est partiellement indisponible: {zabbixError}</p>
      ) : null}

      <section className="kpi-grid" aria-label="Vue d’ensemble">
        <Kpi label="Routeurs inventoriés" value={overview?.routers_total ?? routers.length} detail="dans la console centrale" />
        <Kpi label="Routeurs en ligne" value={overview?.routers_online ?? 0} detail="ICMP ping = 1 dans Zabbix" tone="success" />
        <Kpi label="SNMP disponible" value={overview?.routers_snmp_available ?? 0} detail="interfaces SNMP opérationnelles" />
        <Kpi label="CPU moyen" value={formatPercent(overview?.cpu_average)} detail="sur les routeurs supervisés" />
      </section>

      {routers.length === 0 ? (
        <EmptyInventory onSync={onSync} onAdd={onAdd} syncBusy={syncBusy} />
      ) : (
        <section className="router-grid" aria-label="Routeurs">
          {routers.map((router) => (
            <RouterCard key={router.id} router={router} onOpen={() => onOpenRouter(router.id)} />
          ))}
        </section>
      )}

      <section className="panel">
        <div className="panel__head">
          <h2>Dernières actions</h2>
          <Clock size={18} />
        </div>
        <AuditList events={(auditEvents || []).slice(0, 6)} compact />
      </section>
    </div>
  );
}

function AuditView({ events }) {
  return (
    <div className="audit-page">
      <header className="page-head">
        <div>
          <p className="eyebrow">Journal central</p>
          <h1>Actions d’administration</h1>
          <p>Chaque connexion, sauvegarde, provisionnement et configuration est enregistrée sans les secrets.</p>
        </div>
      </header>
      <section className="panel">
        <AuditList events={events} />
      </section>
    </div>
  );
}

export default function Dashboard({ user, onLogout, onUnauthorized }) {
  const [routers, setRouters] = useState([]);
  const [overview, setOverview] = useState(null);
  const [auditEvents, setAuditEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [zabbixError, setZabbixError] = useState('');
  const [selectedId, setSelectedId] = useState(null);
  const [view, setView] = useState('console');
  const [modal, setModal] = useState('');
  const [notice, setNotice] = useState(null);
  const [syncBusy, setSyncBusy] = useState(false);

  const notify = useCallback((type, text) => {
    setNotice({ type, text, id: Date.now() });
  }, []);

  useEffect(() => {
    if (!notice) return undefined;
    const timer = window.setTimeout(() => setNotice(null), 5200);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const refresh = useCallback(async (showSpinner = true) => {
    if (showSpinner) setLoading(true);
    const [routersResult, overviewResult, auditResult] = await Promise.allSettled([
      api('/api/routers'),
      api('/api/overview'),
      api('/api/audit'),
    ]);
    if ([routersResult, overviewResult, auditResult].some((result) => result.status === 'rejected' && result.reason?.status === 401)) {
      onUnauthorized();
      return;
    }
    if (routersResult.status === 'fulfilled') {
      setRouters(routersResult.value.routers || []);
      setZabbixError(routersResult.value.zabbix_error || '');
    }
    if (overviewResult.status === 'fulfilled') setOverview(overviewResult.value);
    if (auditResult.status === 'fulfilled') setAuditEvents(auditResult.value.events || []);
    const firstError = [routersResult, overviewResult, auditResult].find((result) => result.status === 'rejected');
    setLoadError(firstError?.reason?.message || '');
    setLoading(false);
  }, [onUnauthorized]);

  useEffect(() => {
    refresh(true);
    const timer = window.setInterval(() => refresh(false), 30000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const selectedRouter = useMemo(
    () => routers.find((router) => router.id === selectedId) || null,
    [routers, selectedId],
  );

  async function syncZabbix() {
    setSyncBusy(true);
    try {
      const result = await api('/api/routers/sync-zabbix', { method: 'POST' });
      notify('success', `Synchronisation terminée: ${result.created} créé(s), ${result.updated} mis à jour`);
      await refresh(false);
    } catch (error) {
      if (error.status === 401) onUnauthorized();
      notify('error', error.message || 'Synchronisation Zabbix impossible');
    } finally {
      setSyncBusy(false);
    }
  }

  async function createRouter(payload) {
    const result = await api('/api/routers', { method: 'POST', body: payload });
    setModal('');
    notify('success', `${result.router.name} ajouté à l’inventaire`);
    await refresh(false);
  }

  function openRouter(id) {
    setSelectedId(id);
    setView('console');
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar__brand">
          <div className="brand-mark" aria-hidden="true">M</div>
          <div>
            <strong>MikroTik</strong>
            <span>Console centrale</span>
          </div>
        </div>
        <nav className="sidebar__nav" aria-label="Navigation principale">
          <button
            type="button"
            className={view === 'console' ? 'nav-item nav-item--active' : 'nav-item'}
            onClick={() => { setView('console'); setSelectedId(null); }}
          >
            <Home size={18} /> Console
          </button>
          <button
            type="button"
            className={view === 'audit' ? 'nav-item nav-item--active' : 'nav-item'}
            onClick={() => setView('audit')}
          >
            <List size={18} /> Journal
          </button>
        </nav>
        <div className="sidebar__security">
          <Gears size={17} />
          <p>Actions exécutées par SSH avec sauvegarde et journal.</p>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="topbar__context">
            <span>Réseau VPN d’administration</span>
            <strong>{routers.length} routeur{routers.length > 1 ? 's' : ''}</strong>
          </div>
          <div className="topbar__user">
            <span className="user-chip"><User size={16} /> {user.display_name || user.username}</span>
            <button type="button" className="btn btn--secondary btn--small" onClick={() => refresh(true)}>Actualiser</button>
            <button type="button" className="icon-button" aria-label="Changer le mot de passe" onClick={() => setModal('password')}>
              <Lock size={18} />
            </button>
            <button type="button" className="icon-button" aria-label="Se déconnecter" onClick={onLogout}>
              <Logout size={18} />
            </button>
          </div>
        </header>

        <main className="content" id="top">
          {loading ? (
            <div className="loading-panel" aria-label="Chargement">
              <div className="spinner" aria-hidden="true" />
              <p>Lecture de l’inventaire et des métriques…</p>
            </div>
          ) : null}

          {!loading && loadError ? (
            <p className="inline-alert inline-alert--error"><AlertTriangle size={17} /> {loadError}</p>
          ) : null}

          {!loading && view === 'audit' ? <AuditView events={auditEvents} /> : null}
          {!loading && view === 'console' && selectedRouter ? (
            <RouterDetail
              router={selectedRouter}
              onBack={() => setSelectedId(null)}
              onNotify={notify}
              onRefresh={refresh}
              onUnauthorized={onUnauthorized}
            />
          ) : null}
          {!loading && view === 'console' && !selectedRouter ? (
            <Overview
              overview={overview}
              routers={routers}
              auditEvents={auditEvents}
              onOpenRouter={openRouter}
              onSync={syncZabbix}
              onAdd={() => setModal('add-router')}
              onWizard={() => setModal('wizard')}
              syncBusy={syncBusy}
              zabbixError={zabbixError}
            />
          ) : null}
        </main>
      </div>

      {modal === 'add-router' ? <AddRouterModal onClose={() => setModal('')} onSubmit={createRouter} /> : null}
      {modal === 'wizard' ? <NewRouterWizard onClose={() => setModal('')} onDone={() => refresh(false)} onNotify={notify} /> : null}
      {modal === 'password' ? (
        <ChangePasswordModal
          onClose={() => setModal('')}
          onDone={() => {
            setModal('');
            notify('success', 'Mot de passe modifié');
          }}
        />
      ) : null}
      <Notice notice={notice} onClose={() => setNotice(null)} />
    </div>
  );
}
