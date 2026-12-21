import ipaddress
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response

from .config import settings
from .db import audit, connect, utcnow
from .routeros import test_router_connection
from .schemas import PROVISION_NAME_RE, ProvisionNewRouter
from .security import require_user, require_write_request
from .zabbix import zabbix_client

router = APIRouter(prefix="/api/provisioning")

PROVISION_DIR = Path(os.getenv("PROVISION_DIR", "/var/lib/dashboard-mikrotik/provision"))
REQUESTS = PROVISION_DIR / "requests"
RESULTS = PROVISION_DIR / "results"
WAIT_SECONDS = 45
BASE_IP = int(ipaddress.ip_address("10.20.0.0"))


def run_worker(payload: dict[str, Any]) -> dict[str, Any]:
    request_id = secrets.token_hex(16)
    REQUESTS.mkdir(parents=True, exist_ok=True)
    tmp = REQUESTS / f".{request_id}.tmp"
    tmp.write_text(json.dumps({**payload, "id": request_id}), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, REQUESTS / f"{request_id}.json")
    result_path = RESULTS / f"req-{request_id}.json"
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        if result_path.exists():
            return json.loads(result_path.read_text(encoding="utf-8"))
        time.sleep(0.4)
    raise HTTPException(status_code=504, detail="Le service de provisionnement du VPS ne répond pas (dashboard-provision.path)")


def load_states() -> list[dict[str, Any]]:
    states = []
    if RESULTS.exists():
        for path in sorted(RESULTS.glob("router-*.json")):
            try:
                states.append(json.loads(path.read_text(encoding="utf-8")))
            except Exception:
                continue
    return states


def load_state(name: str) -> dict[str, Any]:
    if not PROVISION_NAME_RE.match(name):
        raise HTTPException(status_code=404, detail="Provisionnement introuvable")
    path = RESULTS / f"router-{name}.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Provisionnement introuvable ou déjà terminé")
    return json.loads(path.read_text(encoding="utf-8"))


def public_state(state: dict[str, Any]) -> dict[str, Any]:
    return {key: state.get(key, "") for key in ("name", "vpn_ip", "site", "ssid", "country", "created_at")}


def used_ips() -> set[str]:
    with connect() as conn:
        used = {row["vpn_ip"] for row in conn.execute("SELECT vpn_ip FROM routers").fetchall()}
    return used | {state.get("vpn_ip", "") for state in load_states()}


def next_free_ip() -> str:
    used = used_ips()
    for host in ipaddress.ip_network("10.20.0.0/16").hosts():
        text = str(host)
        if int(host) - BASE_IP < 2 or text == "10.20.0.250" or text in used:
            continue
        return text
    raise HTTPException(status_code=409, detail="Plus d'adresse VPN disponible")


@router.get("")
def list_pending(user: dict = Depends(require_user)):
    return {"pending": [public_state(state) for state in load_states()], "next_ip": next_free_ip()}


@router.post("")
def create_provisioning(payload: ProvisionNewRouter, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    with connect() as conn:
        if conn.execute("SELECT 1 FROM routers WHERE name = ?", (payload.name,)).fetchone():
            raise HTTPException(status_code=409, detail="Un routeur porte déjà ce nom dans la console")
    vpn_ip = payload.vpn_ip or next_free_ip()
    if vpn_ip in used_ips():
        raise HTTPException(status_code=409, detail=f"L'adresse {vpn_ip} est déjà attribuée")
    result = run_worker(
        {
            "op": "create", "name": payload.name, "vpn_ip": vpn_ip, "site": payload.site,
            "ssid": payload.ssid, "passphrase": payload.passphrase, "country": payload.country,
        }
    )
    if not result.get("ok"):
        audit(user["username"], "router.provision_create", "failure", None, payload.name, str(result.get("error", ""))[:500])
        raise HTTPException(status_code=422, detail=result.get("error", "Provisionnement refusé"))
    audit(user["username"], "router.provision_create", "success", None, payload.name, f"vpn_ip={vpn_ip}; peer WireGuard et script créés")
    return result["data"]


@router.get("/{name}/script")
def download_script(name: str, user: dict = Depends(require_user)):
    load_state(name)
    path = RESULTS / f"router-{name}.rsc"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Script introuvable")
    audit(user["username"], "router.provision_download", "success", None, name, "Script de provisionnement téléchargé")
    return Response(
        content=path.read_bytes(),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}.rsc"'},
    )


@router.post("/{name}/verify")
def verify_provisioning(name: str, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    state = load_state(name)
    try:
        info = test_router_connection(state["vpn_ip"], settings.router_ssh_username, settings.router_ssh_port)
    except Exception as exc:
        raise HTTPException(
            status_code=409,
            detail="Le routeur n'est pas encore joignable par le VPN. Vérifiez qu'il a Internet et que le script a été importé jusqu'au bout. Détail : " + str(exc)[:200],
        ) from exc
    now = utcnow()
    with connect() as conn:
        row = conn.execute("SELECT id FROM routers WHERE name = ?", (name,)).fetchone()
        if row:
            router_id = int(row["id"])
        else:
            cursor = conn.execute(
                "INSERT INTO routers (name, vpn_ip, ssh_username, ssh_port, model, routeros_version, site, notes, zabbix_hostid, enabled, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', 1, ?, ?)",
                (
                    name, state["vpn_ip"], settings.router_ssh_username, settings.router_ssh_port,
                    info.get("board_name", ""), info.get("version", ""), state.get("site", ""),
                    "Provisionné depuis l'assistant de la console", now, now,
                ),
            )
            router_id = int(cursor.lastrowid)
        conn.commit()
    zabbix = {"ok": True, "error": ""}
    try:
        snmp = state["snmp"]
        hostid = zabbix_client.create_snmp_host(name, state["vpn_ip"], snmp["user"], snmp["auth"], snmp["priv"])
        with connect() as conn:
            conn.execute("UPDATE routers SET zabbix_hostid = ?, updated_at = ? WHERE id = ?", (hostid, utcnow(), router_id))
            conn.commit()
    except Exception as exc:
        zabbix = {"ok": False, "error": str(exc)[:300]}
    audit(
        user["username"], "router.provision_verify", "success", router_id, name,
        f"routeur joignable ({info.get('version', '')}); zabbix={'ok' if zabbix['ok'] else 'echec'}",
    )
    if zabbix["ok"]:
        run_worker({"op": "finalize", "name": name})
    return {"ok": True, "router_id": router_id, "model": info.get("board_name", ""), "version": info.get("version", ""), "zabbix": zabbix}


@router.delete("/{name}")
def cancel_provisioning(name: str, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    load_state(name)
    with connect() as conn:
        if conn.execute("SELECT 1 FROM routers WHERE name = ?", (name,)).fetchone():
            raise HTTPException(status_code=409, detail="Ce routeur est déjà dans la console : supprimez-le d'abord de l'inventaire")
    result = run_worker({"op": "cancel", "name": name})
    if not result.get("ok"):
        raise HTTPException(status_code=422, detail=result.get("error", "Annulation impossible"))
    audit(user["username"], "router.provision_cancel", "success", None, name, "Peer WireGuard révoqué, script supprimé")
    return {"ok": True}
