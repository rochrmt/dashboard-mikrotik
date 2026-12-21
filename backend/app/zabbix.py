import re
import threading
import time
from typing import Any

import requests

from .config import settings


class ZabbixError(RuntimeError):
    pass


class ZabbixClient:
    def __init__(self) -> None:
        self._token = settings.zabbix_api_token or ""
        self._token_time = 0.0
        self._cache_lock = threading.Lock()
        self._cache_time = 0.0
        self._cache_hosts: list[dict[str, Any]] | None = None

    def api(self, method: str, params: dict[str, Any], auth: str | None = None) -> Any:
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        }
        token = auth if auth is not None else self._token
        if token:
            payload["auth"] = token
        try:
            response = requests.post(
                settings.zabbix_api_url,
                json=payload,
                timeout=settings.zabbix_timeout,
                verify=settings.zabbix_verify,
            )
            response.raise_for_status()
            data = response.json()
        except Exception as exc:
            raise ZabbixError(f"Zabbix indisponible: {exc}") from exc
        if "error" in data:
            raise ZabbixError(str(data["error"])[:500])
        return data.get("result")

    def login(self) -> str:
        if settings.zabbix_api_token:
            self._token = settings.zabbix_api_token
            return self._token
        if self._token and time.monotonic() - self._token_time < 1800:
            return self._token
        if not settings.zabbix_username or not settings.zabbix_password:
            raise ZabbixError("Identifiants Zabbix non configurés")
        token = self.api(
            "user.login",
            {"username": settings.zabbix_username, "password": settings.zabbix_password},
            auth="",
        )
        self._token = token
        self._token_time = time.monotonic()
        return token

    def authed_api(self, method: str, params: dict[str, Any]) -> Any:
        return self.api(method, params, auth=self.login())

    def fetch_hosts(self, force: bool = False) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._cache_lock:
            if (
                not force
                and self._cache_hosts is not None
                and now - self._cache_time < settings.zabbix_cache_seconds
            ):
                return self._cache_hosts

        groups = self.authed_api(
            "hostgroup.get",
            {"output": ["groupid", "name"], "filter": {"name": "MikroTik routers"}},
        )
        if not groups:
            raise ZabbixError("Groupe Zabbix 'MikroTik routers' introuvable")
        groupid = groups[0]["groupid"]
        hosts = self.authed_api(
            "host.get",
            {
                "output": ["hostid", "host", "name", "status"],
                "groupids": [groupid],
                "selectInterfaces": ["interfaceid", "type", "main", "useip", "ip", "port", "available", "error"],
                "selectParentTemplates": ["templateid", "name"],
                "sortfield": "host",
            },
        )
        if not hosts:
            with self._cache_lock:
                self._cache_hosts = []
                self._cache_time = now
            return []

        hostids = [host["hostid"] for host in hosts]
        items = self.authed_api(
            "item.get",
            {
                "output": ["itemid", "hostid", "name", "key_", "state", "lastclock", "lastvalue"],
                "hostids": hostids,
            },
        )
        by_host: dict[str, list[dict[str, Any]]] = {hostid: [] for hostid in hostids}
        for item in items:
            by_host.setdefault(item.get("hostid", ""), []).append(item)

        enriched = []
        for host in hosts:
            host_items = by_host.get(host["hostid"], [])
            host["metrics"] = summarize_items(host_items)
            host["items_count"] = len(host_items)
            host["items_with_values"] = sum(
                1 for item in host_items if item.get("lastclock") and item.get("lastclock") != "0"
            )
            host["unsupported_count"] = sum(1 for item in host_items if item.get("state") == "1")
            host["interfaces_detail"] = extract_interface_items(host_items)
            enriched.append(host)

        with self._cache_lock:
            self._cache_hosts = enriched
            self._cache_time = now
        return enriched

    def create_snmp_host(self, name: str, ip: str, user: str, auth: str, priv: str) -> str:
        groups = self.authed_api("hostgroup.get", {"output": ["groupid"], "filter": {"name": "MikroTik routers"}})
        templates = self.authed_api("template.get", {"output": ["templateid"], "filter": {"host": "Mikrotik by SNMP"}})
        if not groups or not templates:
            raise ZabbixError("Groupe « MikroTik routers » ou modèle « Mikrotik by SNMP » introuvable dans Zabbix")
        existing = self.authed_api("host.get", {"output": ["hostid"], "filter": {"host": name}})
        if existing:
            return existing[0]["hostid"]
        result = self.authed_api(
            "host.create",
            {
                "host": name,
                "groups": [{"groupid": groups[0]["groupid"]}],
                "templates": [{"templateid": templates[0]["templateid"]}],
                "interfaces": [
                    {
                        "type": 2, "main": 1, "useip": 1, "ip": ip, "dns": "", "port": "161",
                        "details": {
                            "version": 3, "bulk": 1, "securitylevel": 2, "securityname": user,
                            "authprotocol": 1, "authpassphrase": auth,
                            "privprotocol": 1, "privpassphrase": priv, "contextname": "",
                        },
                    }
                ],
            },
        )
        with self._cache_lock:
            self._cache_hosts = None
        return result["hostids"][0]

    def delete_host(self, hostid: str) -> None:
        self.authed_api("host.delete", [hostid])
        with self._cache_lock:
            self._cache_hosts = None

    def status(self) -> dict[str, Any]:
        try:
            version = self.api("apiinfo.version", {}, auth="")
            hosts = self.fetch_hosts()
            return {"ok": True, "version": version, "hosts": len(hosts), "error": ""}
        except Exception as exc:
            return {"ok": False, "version": "", "hosts": 0, "error": str(exc)[:300]}


def numeric(value: Any) -> float | None:
    try:
        return float(value)
    except Exception:
        return None


def summarize_items(items: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "icmp_ping": None,
        "icmp_response_time": None,
        "memory_utilization": None,
        "cpu_utilization": None,
        "hardware_model": "",
        "system_name": "",
        "operating_system": "",
        "uptime_seconds": None,
    }
    cpu_values: list[float] = []
    for item in items:
        key = item.get("key_", "")
        name = item.get("name", "")
        value = item.get("lastvalue")
        if key == "icmpping":
            result["icmp_ping"] = numeric(value)
        elif key == "icmppingsec":
            result["icmp_response_time"] = numeric(value)
        elif key.startswith("vm.memory.util"):
            result["memory_utilization"] = numeric(value)
        elif key == "system.hw.model":
            result["hardware_model"] = str(value or "")
        elif key == "system.name":
            result["system_name"] = str(value or "")
        elif key.startswith("system.sw.os"):
            result["operating_system"] = str(value or "")
        elif key.startswith("system.net.uptime"):
            result["uptime_seconds"] = numeric(value)
        elif "CPU utilization" in name:
            number = numeric(value)
            if number is not None:
                cpu_values.append(number)
    if cpu_values:
        result["cpu_utilization"] = round(sum(cpu_values) / len(cpu_values), 2)
        result["cpu_cores"] = len(cpu_values)
    return result


def extract_interface_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    interfaces: dict[str, dict[str, Any]] = {}
    for item in items:
        name = item.get("name", "")
        key = item.get("key_", "")
        value = item.get("lastvalue")
        if not name.startswith("Interface ") or ":" not in name:
            continue
        left, metric = name.split(":", 1)
        iface = left.replace("Interface ", "", 1).strip()
        iface = re.split(r"\s*\(", iface, maxsplit=1)[0].strip()
        entry = interfaces.setdefault(iface, {"name": iface})
        metric = metric.strip()
        if metric == "Bits received":
            entry["bits_received"] = numeric(value)
        elif metric == "Bits sent":
            entry["bits_sent"] = numeric(value)
        elif metric == "Operational status":
            entry["operational_status"] = value
        elif metric == "Errors in":
            entry["errors_in"] = numeric(value)
        elif metric == "Errors out":
            entry["errors_out"] = numeric(value)
    ordered = sorted(
        interfaces.values(),
        key=lambda x: (0 if x.get("name") == "wg-central" else 1, x.get("name", "")),
    )
    return ordered[:80]


zabbix_client = ZabbixClient()
