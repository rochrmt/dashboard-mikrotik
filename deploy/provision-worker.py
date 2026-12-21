#!/usr/bin/env python3
"""Worker root : traite les demandes de provisionnement déposées par la console.

Déclenché par dashboard-provision.path. Ne fait confiance à aucune valeur reçue : tout est revalidé,
aucune commande shell n'est construite par concaténation.
"""
import grp
import ipaddress
import json
import os
import re
import secrets
import stat
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, "/opt/dashboard-mikrotik/backend")
from app.schemas import ROUTEROS_COUNTRIES  # noqa: E402

DATA = Path("/var/lib/dashboard-mikrotik/provision")
REQUESTS = DATA / "requests"
RESULTS = DATA / "results"
SECRETS = Path("/root/mikrotik-admin/secrets")
PEERS = Path("/root/mikrotik-admin/peers")
PUBKEY_FILE = Path("/etc/dashboard-mikrotik/central-automation_ed25519.pub")
SERVER_PUBKEY_FILE = Path("/etc/wireguard/server-public.key")
ADD_PEER = "/usr/local/sbin/mikrotik-wg-add-peer"
REMOVE_PEER = "/usr/local/sbin/mikrotik-wg-remove-peer"
NETWORK = ipaddress.ip_network("10.20.0.0/16")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{1,40}$")
SSID_RE = re.compile(r"^[A-Za-z0-9 ._@#+-]{1,32}$")
PASS_RE = re.compile(r"^[A-Za-z0-9._@#+=:,;!%^&*()\[\]{}<>~ -]{8,63}$")
ID_RE = re.compile(r"^[a-f0-9]{32}$")
MAX_REQUEST = 8192
GROUP = grp.getgrnam("dashboard").gr_gid


def rand(n: int) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def write_atomic(path: Path, content: str, mode: int = 0o640) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    os.chown(tmp, 0, GROUP)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_secret(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def read_request(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REQUEST:
            raise ValueError("demande invalide")
        return json.loads(handle.read().decode("utf-8"))


def validate_name(value) -> str:
    if not isinstance(value, str) or not NAME_RE.match(value):
        raise ValueError("nom invalide")
    return value


def build_rsc(name, ip, ssid, passphrase, country, wg_private, wg_server_public, snmp, admin_password, central_pub, central_password):
    drop = '[find where comment="defconf: drop all not coming from LAN"]'
    lines = [
        f"# Script de provisionnement genere par la console centrale pour {name}",
        "# A importer sur un routeur remis a la configuration d'usine : /import file-name=<ce fichier>",
        "# Contient des secrets : le supprimer apres usage (/file remove).",
        "",
        f"/system identity set name={name}",
        "/system clock set time-zone-name=Africa/Bangui",
        "/system ntp client set enabled=yes",
        "/system ntp client servers add address=pool.ntp.org",
        "/system ntp client servers add address=time.cloudflare.com",
        f'/interface wireguard add name=wg-central mtu=1420 private-key="{wg_private}" comment="VPN gestion centrale"',
        f'/interface wireguard peers add interface=wg-central name=peer1 public-key="{wg_server_public}" endpoint-address=109.199.121.248 endpoint-port=51820 allowed-address=10.20.0.0/16 persistent-keepalive=25s comment="VPS central"',
        f'/ip address add address={ip}/16 interface=wg-central comment="Adresse VPN {name}"',
        f'/ip firewall filter add chain=input action=accept protocol=tcp src-address=10.20.0.250 dst-port=22,80,8291 in-interface=wg-central comment="central-vpn: administration Windows" place-before={drop}',
        f'/ip firewall filter add chain=input action=accept protocol=udp src-address=10.20.0.1 dst-port=161 in-interface=wg-central comment="central-vpn: SNMP Zabbix" place-before={drop}',
        f'/ip firewall filter add chain=input action=accept protocol=tcp src-address=10.20.0.1 dst-port=22 in-interface=wg-central comment="central-vpn: SSH console centrale" place-before={drop}',
        "/ip service set ftp disabled=yes",
        "/ip service set telnet disabled=yes",
        "/ip service set api disabled=yes",
        "/ip service set api-ssl disabled=yes",
        "/snmp community set [find default=yes] addresses=10.20.0.1/32 disabled=yes",
        f'/snmp community add name={snmp["user"]} addresses=10.20.0.1/32 security=private authentication-protocol=SHA1 authentication-password={snmp["auth"]} encryption-protocol=AES encryption-password={snmp["priv"]} comment="Zabbix SNMPv3 central"',
        f"/snmp set enabled=yes contact=\"administration locale\" location={name}",
        f'/interface wifi set [find default-name=wifi1] configuration.mode=ap configuration.ssid="{ssid}" configuration.country="{country}" security.authentication-types=wpa2-psk,wpa3-psk security.passphrase="{passphrase}" security.ft=yes security.ft-over-ds=yes channel.skip-dfs-channels=10min-cac disable-running-check=yes disabled=no',
        "/user group add name=central-automation policy=ssh,ftp,read,write,test,sensitive,policy",
        f"/user add name=central-automation group=central-automation address=10.20.0.1/32 password={central_password}",
        f'/file add name=central.pub contents="{central_pub}"',
        "/user ssh-keys import public-key-file=central.pub user=central-automation",
        "/file remove central.pub",
        f"/user set admin password={admin_password}",
        ':log info "console: provisionnement termine"',
    ]
    return "\n".join(wrap_lines(lines)) + "\n"


def wrap_lines(lines: list[str], first_number: int = 1) -> list[str]:
    out = []
    number = first_number
    for line in lines:
        if not line.startswith("/"):
            out.append(line)
            continue
        label = re.sub(r"[^A-Za-z0-9 /_.-]", "", " ".join(line.split()[:3]))[:40]
        out.append(f':do {{ {line} }} on-error={{ :put "ERREUR ligne {number} : {label}" }}')
        number += 1
    out.append(':put "Script termine : les lignes ERREUR ci-dessus sont a corriger"')
    return out


def op_create(req: dict) -> dict:
    name = validate_name(req.get("name"))
    ip = ipaddress.ip_address(req.get("vpn_ip", ""))
    if ip.version != 4 or ip not in NETWORK or str(ip) in ("10.20.0.1", "10.20.0.250"):
        raise ValueError("adresse VPN non autorisée")
    ssid = req.get("ssid", "")
    if not isinstance(ssid, str) or not SSID_RE.match(ssid):
        raise ValueError("nom de Wi-Fi invalide")
    passphrase = req.get("passphrase") or rand(16)
    if not isinstance(passphrase, str) or not PASS_RE.match(passphrase):
        raise ValueError("clé Wi-Fi invalide (8 à 63 caractères, sans guillemet ni antislash)")
    country = req.get("country", "")
    if country not in ROUTEROS_COUNTRIES:
        raise ValueError("pays non supporté")
    site = str(req.get("site", ""))[:120]
    state_path = RESULTS / f"router-{name}.json"
    if state_path.exists():
        raise ValueError("un provisionnement existe déjà pour ce nom")
    for secret_name in (f"{name}-snmp.env", f"{name}-router.env"):
        if (SECRETS / secret_name).exists():
            raise ValueError("des secrets existent déjà pour ce nom")

    subprocess.run([ADD_PEER, name, str(ip), "--type", "mikrotik"], check=True, capture_output=True, text=True)
    try:
        wg_private = (PEERS / name / "private.key").read_text().strip()
        wg_server_public = SERVER_PUBKEY_FILE.read_text().strip()
        central_pub = PUBKEY_FILE.read_text().strip()
        snmp = {"user": "zbxmon", "auth": rand(24), "priv": rand(24)}
        admin_password = rand(24)
        rsc = build_rsc(name, ip, ssid, passphrase, country, wg_private, wg_server_public, snmp, admin_password, central_pub, rand(32))
        SECRETS.mkdir(mode=0o700, exist_ok=True)
        write_secret(SECRETS / f"{name}-snmp.env", f"SNMP_SECURITY_NAME={snmp['user']}\nSNMP_AUTH_PASSWORD={snmp['auth']}\nSNMP_PRIV_PASSWORD={snmp['priv']}\n")
        write_secret(SECRETS / f"{name}-router.env", f"ROUTER_ADMIN_USERNAME=admin\nROUTER_ADMIN_PASSWORD={admin_password}\nWIFI_SSID={ssid}\nWIFI_PASSPHRASE={passphrase}\n")
        write_atomic(RESULTS / f"router-{name}.rsc", rsc)
        state = {
            "name": name, "vpn_ip": str(ip), "site": site, "ssid": ssid, "country": country,
            "snmp": snmp, "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        write_atomic(state_path, json.dumps(state))
    except Exception:
        subprocess.run([REMOVE_PEER, name], capture_output=True, text=True)
        raise
    return {"name": name, "vpn_ip": str(ip), "ssid": ssid, "passphrase": passphrase, "admin_password": admin_password, "country": country}


def remove_state(name: str) -> None:
    for suffix in ("json", "rsc"):
        try:
            (RESULTS / f"router-{name}.{suffix}").unlink()
        except FileNotFoundError:
            pass


def op_finalize(req: dict) -> dict:
    remove_state(validate_name(req.get("name")))
    return {}


def archive_secrets(name: str) -> None:
    dest = Path("/root/mikrotik-admin/revoked-peers") / f"{name}-secrets-{time.strftime('%Y%m%d-%H%M%S')}"
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    for suffix in ("snmp", "router"):
        src = SECRETS / f"{name}-{suffix}.env"
        if src.exists():
            os.replace(src, dest / src.name)


def op_cancel(req: dict) -> dict:
    name = validate_name(req.get("name"))
    if not (RESULTS / f"router-{name}.json").exists():
        raise ValueError("aucun provisionnement en attente pour ce nom")
    subprocess.run([REMOVE_PEER, name], check=True, capture_output=True, text=True)
    archive_secrets(name)
    remove_state(name)
    return {}


OPS = {"create": op_create, "finalize": op_finalize, "cancel": op_cancel}


def process(path: Path) -> None:
    request_id = path.stem
    try:
        req = read_request(path)
        request_id = req.get("id", "")
        if not isinstance(request_id, str) or not ID_RE.match(request_id):
            raise ValueError("identifiant de demande invalide")
        op = OPS.get(req.get("op"))
        if not op:
            raise ValueError("opération inconnue")
        result = {"ok": True, "data": op(req)}
    except subprocess.CalledProcessError as exc:
        result = {"ok": False, "error": (exc.stderr or exc.stdout or "commande en échec").strip()[:300]}
    except Exception as exc:
        result = {"ok": False, "error": str(exc)[:300]}
    finally:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    if ID_RE.match(str(request_id)):
        write_atomic(RESULTS / f"req-{request_id}.json", json.dumps(result))


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    for old in RESULTS.glob("req-*.json"):
        if time.time() - old.stat().st_mtime > 3600:
            old.unlink()
    for path in sorted(REQUESTS.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            path.unlink(missing_ok=True)
            continue
        process(path)


if __name__ == "__main__":
    main()
