import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from .config import settings
from .db import audit, connect, row_to_dict, rows_to_dicts, utcnow
from .routeros import RouterOSClient, provision_central_access, safe_router_filename, test_router_connection
from .schemas import ClientBanRequest, ClientUnbanRequest, ProvisionAccessRequest, RouterCreate, RouterIdentityUpdate, RouterUpdate, TempNetworkCreate, WifiConfigureRequest
from .security import require_user, require_write_request
from .zabbix import zabbix_client

router = APIRouter(prefix="/api", tags=["routers"])


def router_rows(enabled_only: bool = False) -> list[dict[str, Any]]:
    query = "SELECT * FROM routers"
    if enabled_only:
        query += " WHERE enabled = 1"
    query += " ORDER BY name COLLATE NOCASE"
    with connect() as conn:
        rows = conn.execute(query).fetchall()
    return rows_to_dicts(rows)


def get_router_or_404(router_id: int) -> dict[str, Any]:
    with connect() as conn:
        row = conn.execute("SELECT * FROM routers WHERE id = ?", (router_id,)).fetchone()
    item = row_to_dict(row)
    if not item:
        raise HTTPException(status_code=404, detail="Routeur introuvable")
    return item


def zabbix_hosts_safe(force: bool = False) -> tuple[list[dict[str, Any]], str]:
    try:
        return zabbix_client.fetch_hosts(force=force), ""
    except Exception as exc:
        return [], str(exc)[:300]


def zabbix_indexes(hosts: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    by_hostid: dict[str, Any] = {}
    by_name: dict[str, Any] = {}
    by_ip: dict[str, Any] = {}
    for host in hosts:
        by_hostid[str(host.get("hostid", ""))] = host
        by_name[str(host.get("host", "")).lower()] = host
        for iface in host.get("interfaces", []):
            ip = iface.get("ip", "")
            if ip:
                by_ip[ip] = host
    return by_hostid, by_name, by_ip


def enrich_router(item: dict[str, Any], hosts: list[dict[str, Any]]) -> dict[str, Any]:
    by_hostid, by_name, by_ip = zabbix_indexes(hosts)
    zbx = None
    if item.get("zabbix_hostid"):
        zbx = by_hostid.get(str(item["zabbix_hostid"]))
    if zbx is None:
        zbx = by_name.get(str(item.get("name", "")).lower())
    if zbx is None:
        zbx = by_ip.get(str(item.get("vpn_ip", "")))
    enriched = dict(item)
    enriched["zabbix"] = zbx
    enriched["monitoring"] = zbx.get("metrics", {}) if zbx else {}
    enriched["zabbix_available"] = bool(
        zbx and any(iface.get("available") == "1" for iface in zbx.get("interfaces", []))
    )
    return enriched


def enrich_many(items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], str]:
    hosts, error = zabbix_hosts_safe()
    return [enrich_router(item, hosts) for item in items], error


@router.get("/overview")
def overview(user: dict = Depends(require_user)):
    items = router_rows()
    enriched, zbx_error = enrich_many(items)
    online = sum(1 for item in enriched if item.get("monitoring", {}).get("icmp_ping") == 1.0)
    snmp_available = sum(1 for item in enriched if item.get("zabbix_available"))
    total_cpu = [item.get("monitoring", {}).get("cpu_utilization") for item in enriched]
    cpu_values = [x for x in total_cpu if isinstance(x, (int, float))]
    with connect() as conn:
        recent_audit = rows_to_dicts(
            conn.execute(
                "SELECT * FROM audit_log ORDER BY ts DESC, id DESC LIMIT 12"
            ).fetchall()
        )
    return {
        "routers_total": len(items),
        "routers_online": online,
        "routers_snmp_available": snmp_available,
        "cpu_average": round(sum(cpu_values) / len(cpu_values), 2) if cpu_values else None,
        "zabbix": zabbix_client.status(),
        "zabbix_error": zbx_error,
        "recent_audit": recent_audit,
    }


@router.get("/routers")
def list_routers(user: dict = Depends(require_user)):
    items, zbx_error = enrich_many(router_rows())
    return {"routers": items, "zabbix_error": zbx_error}


@router.post("/routers")
def create_router(payload: RouterCreate, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    now = utcnow()
    try:
        with connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO routers
                (name, vpn_ip, ssh_username, ssh_port, model, routeros_version, site, notes, zabbix_hostid, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload.name,
                    payload.vpn_ip,
                    payload.ssh_username,
                    payload.ssh_port,
                    payload.model,
                    payload.routeros_version,
                    payload.site,
                    payload.notes,
                    payload.zabbix_hostid,
                    1 if payload.enabled else 0,
                    now,
                    now,
                ),
            )
            conn.commit()
            router_id = int(cursor.lastrowid)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Un routeur avec ce nom ou cette IP existe déjà") from exc
    audit(user["username"], "router.create", "success", router_id, payload.name, "Routeur ajouté à l'inventaire")
    return {"router": enrich_router(get_router_or_404(router_id), zabbix_hosts_safe()[0])}


@router.post("/routers/sync-zabbix")
def sync_zabbix(user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    try:
        hosts = zabbix_client.fetch_hosts(force=True)
    except Exception as exc:
        audit(user["username"], "router.sync_zabbix", "failure", detail=str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc
    created = 0
    updated = 0
    skipped = 0
    now = utcnow()
    with connect() as conn:
        for host in hosts:
            name = host.get("host", "")
            ip = ""
            for iface in host.get("interfaces", []):
                if iface.get("type") == "2" and iface.get("ip"):
                    ip = iface["ip"]
                    break
            if not name or not ip:
                skipped += 1
                continue
            metrics = host.get("metrics", {})
            model = metrics.get("hardware_model", "").replace("RouterOS ", "")
            ros_version = metrics.get("operating_system", "")
            existing = conn.execute("SELECT * FROM routers WHERE name = ? OR vpn_ip = ?", (name, ip)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE routers SET vpn_ip = ?, model = ?, routeros_version = ?, zabbix_hostid = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (ip, model, ros_version, str(host.get("hostid", "")), now, existing["id"]),
                )
                updated += 1
            else:
                conn.execute(
                    """
                    INSERT INTO routers
                    (name, vpn_ip, ssh_username, ssh_port, model, routeros_version, zabbix_hostid, enabled, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        name,
                        ip,
                        settings.router_ssh_username,
                        settings.router_ssh_port,
                        model,
                        ros_version,
                        str(host.get("hostid", "")),
                        now,
                        now,
                    ),
                )
                created += 1
        conn.commit()
    detail = f"created={created}; updated={updated}; skipped={skipped}; zabbix_hosts={len(hosts)}"
    audit(user["username"], "router.sync_zabbix", "success", detail=detail)
    return {"created": created, "updated": updated, "skipped": skipped, "zabbix_hosts": len(hosts)}


@router.get("/routers/{router_id}")
def get_router(router_id: int, user: dict = Depends(require_user)):
    item = enrich_router(get_router_or_404(router_id), zabbix_hosts_safe()[0])
    return {"router": item}


@router.patch("/routers/{router_id}")
def update_router(router_id: int, payload: RouterUpdate, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    current = get_router_or_404(router_id)
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return {"router": enrich_router(current, zabbix_hosts_safe()[0])}
    allowed = {"vpn_ip", "ssh_username", "ssh_port", "model", "routeros_version", "site", "notes", "zabbix_hostid", "enabled"}
    if "name" in updates:
        raise HTTPException(
            status_code=400,
            detail="Le nom du routeur se modifie via l'action « Identité » afin d'être appliqué au routeur lui-même",
        )
    assignments = []
    values = []
    for key, value in updates.items():
        if key in allowed:
            assignments.append(f"{key} = ?")
            values.append(1 if key == "enabled" and value is True else 0 if key == "enabled" and value is False else value)
    assignments.append("updated_at = ?")
    values.append(utcnow())
    values.append(router_id)
    try:
        with connect() as conn:
            conn.execute(f"UPDATE routers SET {', '.join(assignments)} WHERE id = ?", values)
            conn.commit()
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Nom ou IP déjà utilisé") from exc
    audit(user["username"], "router.update", "success", router_id, current["name"], "Inventaire modifié")
    return {"router": enrich_router(get_router_or_404(router_id), zabbix_hosts_safe()[0])}


def sync_router_identity(item: dict[str, Any]) -> tuple[bool, str]:
    """Lit l'identité réelle du routeur et met à jour l'inventaire si elle a changé.

    Retourne (modifié, identité réelle). Lève une exception si le routeur est injoignable
    ou si le nom réel entre en conflit avec un autre routeur de l'inventaire.
    """
    with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
        actual = router.identity()
    if not actual or actual == item["name"]:
        return False, actual
    now = utcnow()
    try:
        with connect() as conn:
            conn.execute("UPDATE routers SET name = ?, updated_at = ? WHERE id = ?", (actual, now, item["id"]))
            conn.commit()
    except sqlite3.IntegrityError as exc:
        raise RuntimeError(f"le nom « {actual} » lu sur le routeur est déjà utilisé par un autre routeur de la console") from exc
    audit(
        "console",
        "router.identity_sync",
        "success",
        item["id"],
        actual,
        f"Nom lu sur le routeur: « {item['name']} » → « {actual} » (modifié hors console, ex. WebFig)",
    )
    return True, actual


@router.post("/routers/{router_id}/actions/identity")
def action_set_identity(router_id: int, payload: RouterIdentityUpdate, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    new_name = payload.name
    with connect() as conn:
        conflict = conn.execute("SELECT id FROM routers WHERE name = ? AND id != ?", (new_name, router_id)).fetchone()
    if conflict:
        raise HTTPException(status_code=409, detail="Un autre routeur de la console porte déjà ce nom")
    previous_console_name = item["name"]
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            previous_router_name = router.identity()
            applied = router.set_identity(new_name) if previous_router_name != new_name else previous_router_name
    except HTTPException:
        raise
    except Exception as exc:
        audit(user["username"], "router.identity_set", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc
    if applied != new_name:
        audit(user["username"], "router.identity_set", "failure", router_id, item["name"], f"Relecture incohérente: {applied}")
        raise HTTPException(status_code=502, detail="Le routeur n'a pas confirmé le nouveau nom")
    with connect() as conn:
        conn.execute("UPDATE routers SET name = ?, updated_at = ? WHERE id = ?", (applied, utcnow(), router_id))
        conn.commit()
    audit(
        user["username"],
        "router.identity_set",
        "success",
        router_id,
        applied,
        f"console « {previous_console_name} », routeur « {previous_router_name} » → « {applied} » (visible dans WebFig)",
    )
    return {"router": enrich_router(get_router_or_404(router_id), zabbix_hosts_safe()[0]), "applied": applied, "previous": previous_router_name}


@router.post("/routers/{router_id}/actions/provision-access")
def action_provision_access(router_id: int, payload: ProvisionAccessRequest, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    try:
        result = provision_central_access(
            host=item["vpn_ip"],
            port=int(item["ssh_port"]),
            admin_username=payload.admin_username,
            admin_password=payload.admin_password,
            central_username=item["ssh_username"],
        )
        audit(user["username"], "router.provision_access", "success", router_id, item["name"], "Compte central provisionné et clé validée")
        return result
    except Exception as exc:
        audit(user["username"], "router.provision_access", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc


@router.post("/routers/{router_id}/actions/test-ssh")
def action_test_ssh(router_id: int, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    try:
        result = test_router_connection(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"]))
        with connect() as conn:
            conn.execute(
                "UPDATE routers SET model = COALESCE(NULLIF(?, ''), model), routeros_version = COALESCE(NULLIF(?, ''), routeros_version), updated_at = ? WHERE id = ?",
                (result.get("board_name", ""), result.get("version", ""), utcnow(), router_id),
            )
            conn.commit()
        audit(user["username"], "router.test_ssh", "success", router_id, item["name"], "Connexion SSH centrale validée")
        return result
    except Exception as exc:
        audit(user["username"], "router.test_ssh", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc


@router.get("/routers/{router_id}/diagnostics")
def router_diagnostics(router_id: int, user: dict = Depends(require_user)):
    item = get_router_or_404(router_id)
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            return {"diagnostics": router.diagnostics()}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc


@router.post("/routers/{router_id}/actions/backup")
def action_backup(router_id: int, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            result = router.backup(item["name"])
        files_summary = "; ".join(f"{f['filename']} ({f['size']} o)" for f in result["files"])
        audit(user["username"], "router.backup", "success", router_id, item["name"], files_summary)
        return result
    except Exception as exc:
        audit(user["username"], "router.backup", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc


@router.get("/routers/{router_id}/backups")
def list_backups(router_id: int, user: dict = Depends(require_user)):
    item = get_router_or_404(router_id)
    folder = Path(settings.backup_dir) / safe_router_filename(item["name"])
    files = []
    if folder.exists():
        for path in sorted(folder.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if path.is_file():
                stat = path.stat()
                files.append({"filename": path.name, "size": stat.st_size, "modified_at": int(stat.st_mtime)})
    return {"files": files[:100]}


@router.post("/routers/{router_id}/actions/wifi")
def action_configure_wifi(router_id: int, payload: WifiConfigureRequest, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    backup_info = None
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            if payload.backup_before:
                backup_info = router.backup(item["name"])
            result = router.configure_wifi(
                interface=payload.interface,
                ssid=payload.ssid,
                passphrase=payload.passphrase,
                country=payload.country,
                enabled=payload.enabled,
                security_mode=payload.security_mode,
            )
        detail = f"interface={payload.interface}; ssid={payload.ssid}; enabled={payload.enabled}; backup={'yes' if backup_info else 'no'}"
        audit(user["username"], "router.configure_wifi", "success", router_id, item["name"], detail)
        return {"wifi": result, "backup": backup_info}
    except Exception as exc:
        audit(user["username"], "router.configure_wifi", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc


def generate_temp_passphrase() -> str:
    import secrets as _secrets
    import string as _string

    alphabet = _string.ascii_lowercase + _string.digits
    groups = []
    for _ in range(3):
        groups.append("".join(_secrets.choice(alphabet) for _ in range(4)))
    return "-".join(groups)


def delete_temp_network_everywhere(item: dict[str, Any], iface: str) -> None:
    with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
        router.delete_temp_network(iface)
    with connect() as conn:
        conn.execute("DELETE FROM temp_networks WHERE router_id = ? AND iface = ?", (item["id"], iface))
        conn.commit()


@router.post("/routers/{router_id}/actions/temp-network")
def action_create_temp_network(router_id: int, payload: TempNetworkCreate, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    passphrase = payload.passphrase or generate_temp_passphrase()
    expire_at = datetime.now(timezone.utc) + timedelta(minutes=payload.duration_minutes)
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            result = router.create_temp_network(
                ssid=payload.ssid,
                passphrase=passphrase,
                duration_minutes=payload.duration_minutes,
                security_mode=payload.security_mode,
            )
    except Exception as exc:
        audit(user["username"], "router.temp_network_create", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc

    with connect() as conn:
        conn.execute(
            """
            INSERT INTO temp_networks (router_id, iface, ssid, passphrase, subnet, enforcement, created_by, created_at, expire_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                router_id,
                result["iface"],
                payload.ssid,
                passphrase,
                result["subnet"],
                result["enforcement"],
                user["username"],
                utcnow(),
                expire_at.isoformat(timespec="seconds"),
            ),
        )
        conn.commit()
    audit(
        user["username"], "router.temp_network_create", "success", router_id, item["name"],
        f"ssid={payload.ssid}; iface={result['iface']}; duree={payload.duration_minutes}min; enforcement={result['enforcement']}",
    )
    return {
        "network": {
            "iface": result["iface"],
            "ssid": payload.ssid,
            "passphrase": passphrase,
            "subnet": result["subnet"],
            "enforcement": result["enforcement"],
            "scheduler_error": result.get("scheduler_error", ""),
            "expire_at": expire_at.isoformat(timespec="seconds"),
            "duration_minutes": payload.duration_minutes,
        }
    }


@router.get("/routers/{router_id}/temp-networks")
def list_temp_networks(router_id: int, user: dict = Depends(require_user)):
    item = get_router_or_404(router_id)
    router_state: list[dict[str, Any]] = []
    router_error = ""
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            router_state = router.list_temp_networks()
    except Exception as exc:
        router_error = str(exc)[:240]

    active_ifaces = {entry["iface"] for entry in router_state}
    with connect() as conn:
        rows = rows_to_dicts(
            conn.execute("SELECT * FROM temp_networks WHERE router_id = ? ORDER BY expire_at", (router_id,)).fetchall()
        )
    stale = [row for row in rows if row["iface"] not in active_ifaces]
    if stale and not router_error:
        with connect() as conn:
            for row in stale:
                conn.execute("DELETE FROM temp_networks WHERE id = ?", (row["id"],))
            conn.commit()
        for row in stale:
            audit(
                "console",
                "router.temp_network_reconcile",
                "success",
                router_id,
                item["name"],
                f"iface={row['iface']}; ssid={row['ssid']}; absente du routeur, ligne oubliée",
            )
        rows = [row for row in rows if row["iface"] in active_ifaces]

    networks = []
    for row in rows:
        state = next((entry for entry in router_state if entry["iface"] == row["iface"]), {})
        networks.append({**row, "disabled": state.get("disabled", False), "on_router": row["iface"] in active_ifaces})
    return {"networks": networks, "router_error": router_error}


@router.delete("/routers/{router_id}/temp-networks/{iface}")
def delete_temp_network(router_id: int, iface: str, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    try:
        delete_temp_network_everywhere(item, iface)
    except Exception as exc:
        audit(user["username"], "router.temp_network_delete", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc
    audit(user["username"], "router.temp_network_delete", "success", router_id, item["name"], f"iface={iface}")
    return {"deleted": True, "iface": iface}


@router.get("/routers/{router_id}/clients")
def list_clients(router_id: int, user: dict = Depends(require_user)):
    item = get_router_or_404(router_id)
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            state = router.list_network_clients()
    except Exception as exc:
        return {"clients": [], "banned": [], "router_error": str(exc)[:240]}
    with connect() as conn:
        rows = rows_to_dicts(
            conn.execute(
                "SELECT mac_address, hostname, note, banned_at FROM client_bans WHERE router_id=? AND active=1",
                (router_id,),
            ).fetchall()
        )
    ban_meta = {row["mac_address"]: row for row in rows}
    for banned_entry in state["banned"]:
        meta = ban_meta.get(banned_entry["mac_address"])
        if meta:
            banned_entry["hostname"] = meta["hostname"]
    hostname_bans: dict[str, list[dict]] = {}
    for row in rows:
        if row["hostname"]:
            hostname_bans.setdefault(row["hostname"].lower(), []).append(row)
    for client in state["clients"]:
        client["evasion_suspect"] = False
        client["banned_before_as"] = ""
        hostname = client.get("hostname") or ""
        if not hostname:
            continue
        for row in hostname_bans.get(hostname.lower(), []):
            if row["mac_address"] != client["mac_address"]:
                client["evasion_suspect"] = True
                client["banned_before_as"] = row["mac_address"]
                break
    return {"clients": state["clients"], "banned": state["banned"], "router_error": ""}


@router.post("/routers/{router_id}/actions/ban-client")
def action_ban_client(router_id: int, payload: ClientBanRequest, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            result = router.ban_client(payload.mac_address, payload.note)
    except Exception as exc:
        audit(user["username"], "router.client_ban", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO client_bans (router_id, mac_address, hostname, note, active, banned_by, banned_at, unbanned_at)
            VALUES (?, ?, ?, ?, 1, ?, ?, '')
            ON CONFLICT (router_id, mac_address) DO UPDATE SET
                hostname=excluded.hostname, note=excluded.note, active=1,
                banned_by=excluded.banned_by, banned_at=excluded.banned_at, unbanned_at=''
            """,
            (router_id, payload.mac_address, payload.hostname, payload.note, user["username"], utcnow()),
        )
        conn.commit()
    audit(
        user["username"],
        "router.client_ban",
        "success",
        router_id,
        item["name"],
        f"mac={payload.mac_address}" + (f"; note={payload.note}" if payload.note else ""),
    )
    return result


@router.post("/routers/{router_id}/actions/unban-client")
def action_unban_client(router_id: int, payload: ClientUnbanRequest, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    item = get_router_or_404(router_id)
    try:
        with RouterOSClient(item["vpn_ip"], item["ssh_username"], int(item["ssh_port"])) as router:
            result = router.unban_client(payload.mac_address)
    except Exception as exc:
        audit(user["username"], "router.client_unban", "failure", router_id, item["name"], str(exc)[:500])
        raise HTTPException(status_code=502, detail=str(exc)[:300]) from exc
    with connect() as conn:
        conn.execute(
            "UPDATE client_bans SET active=0, unbanned_at=? WHERE router_id=? AND mac_address=?",
            (utcnow(), router_id, payload.mac_address),
        )
        conn.commit()
    audit(user["username"], "router.client_unban", "success", router_id, item["name"], f"mac={payload.mac_address}")
    return result


@router.get("/audit")
def list_audit(user: dict = Depends(require_user)):
    with connect() as conn:
        rows = rows_to_dicts(
            conn.execute("SELECT * FROM audit_log ORDER BY ts DESC, id DESC LIMIT 200").fetchall()
        )
    return {"events": rows}
