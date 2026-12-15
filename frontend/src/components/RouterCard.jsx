import { ArrowRight, ExternalLink, Globe, Wifi } from '@getpapillon/papicons';
import { cleanInterfaceName, formatBitsPerSecond, formatLatency, formatPercent, routerState } from '../format.js';

function Metric({ label, value, percent = null }) {
  return (
    <div className="metric">
      <div className="metric__head">
        <span>{label}</span>
        <strong>{value}</strong>
      </div>
      {percent !== null ? (
        <div className="metric__bar" aria-hidden="true">
          <span style={{ width: `${Math.min(100, Math.max(0, percent))}%` }} />
        </div>
      ) : null}
    </div>
  );
}

export default function RouterCard({ router, onOpen }) {
  const state = routerState(router);
  const metrics = router.monitoring || {};
  const interfaces = (router.zabbix?.interfaces_detail || [])
    .filter((item) => item.bits_received !== undefined || item.bits_sent !== undefined)
    .slice(0, 4);

  return (
    <article className={`router-card router-card--${state.key}`}>
      <header className="router-card__header">
        <div className="router-card__identity">
          <div className="router-card__icon" aria-hidden="true"><Globe size={22} /></div>
          <div>
            <h3>{router.name}</h3>
            <p>{router.model || 'Modèle inconnu'} · {router.vpn_ip}</p>
          </div>
        </div>
        <span className={`status-pill status-pill--${state.key}`}>{state.label}</span>
      </header>

      <div className="router-card__metrics">
        <Metric label="CPU" value={formatPercent(metrics.cpu_utilization)} percent={metrics.cpu_utilization} />
        <Metric label="Mémoire" value={formatPercent(metrics.memory_utilization)} percent={metrics.memory_utilization} />
        <Metric label="Latence" value={formatLatency(metrics.icmp_response_time)} percent={null} />
      </div>

      <div className="interface-list" aria-label={`Interfaces de ${router.name}`}>
        {interfaces.length ? interfaces.map((item) => (
          <div className="interface-row" key={item.name}>
            <span className="interface-row__name">
              {cleanInterfaceName(item.name).startsWith('wifi') ? <Wifi size={15} /> : null}
              {cleanInterfaceName(item.name)}
            </span>
            <span>↓ {formatBitsPerSecond(item.bits_received)}</span>
            <span>↑ {formatBitsPerSecond(item.bits_sent)}</span>
          </div>
        )) : (
          <p className="empty-copy">Aucun trafic d’interface remonté par Zabbix.</p>
        )}
      </div>

      <footer className="router-card__actions">
        <a className="btn btn--secondary" href={`http://${router.vpn_ip}`} target="_blank" rel="noreferrer">
          <ExternalLink size={16} /> Ouvrir WebFig
        </a>
        <button type="button" className="btn btn--primary" onClick={onOpen}>
          Gérer le routeur <ArrowRight size={16} />
        </button>
      </footer>
    </article>
  );
}
