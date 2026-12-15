import base64
import hashlib
import re
import secrets
import string
import time
from pathlib import Path
from typing import Any

import paramiko

from .config import settings


class RouterOSSSHError(RuntimeError):
    pass


def ros_quote(value: str) -> str:
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ').replace('\r', ' ') + '"'


def load_private_key(path: str) -> paramiko.PKey:
    errors: list[str] = []
    for key_class in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return key_class.from_private_key_file(path)
        except Exception as exc:
            errors.append(str(exc))
    raise RouterOSSSHError("Clé privée SSH centrale illisible")


def safe_router_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip(".-") or "routeur"


def run_ssh_command(client: paramiko.SSHClient, command: str, timeout: int, sensitive: bool = False, redact: tuple[str, ...] = ()) -> str:
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
    except Exception as exc:
        if sensitive:
            raise RouterOSSSHError("Erreur SSH pendant une commande sensible") from exc
        raise RouterOSSSHError(f"Erreur SSH: {type(exc).__name__}: {str(exc)[:240]}") from exc
    combined = (out + "\n" + err).strip()
    bad = re.search(
        r"(failure:|syntax error|input does not match|no such item|invalid value|already have)",
        combined,
        re.I,
    )
    if rc != 0 or bad:
        detail = combined[:500] or "erreur sans message"
        for secret in redact:
            if secret:
                detail = detail.replace(secret, "***")
        if sensitive and not redact:
            raise RouterOSSSHError("RouterOS a refusé la commande sensible")
        raise RouterOSSSHError(f"RouterOS a refusé la commande: {detail}")
    return out


def validated_public_key() -> str:
    path = settings.router_ssh_public_key or (settings.router_ssh_private_key + ".pub" if settings.router_ssh_private_key else "")
    if not path:
        raise RouterOSSSHError("Clé publique SSH centrale non configurée")
    try:
        public_key = Path(path).read_text(encoding="utf-8").strip()
    except Exception as exc:
        raise RouterOSSSHError("Clé publique SSH centrale illisible") from exc
    parts = public_key.split()
    if len(parts) < 2 or not re.match(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521)$", parts[0]):
        raise RouterOSSSHError("Format de clé publique SSH centrale invalide")
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", parts[1]):
        raise RouterOSSSHError("Contenu de clé publique SSH centrale invalide")
    return public_key


class RouterOSClient:
    def __init__(self, host: str, username: str | None = None, port: int | None = None) -> None:
        self.host = host
        self.username = username or settings.router_ssh_username
        self.port = port or settings.router_ssh_port
        if not settings.router_ssh_private_key:
            raise RouterOSSSHError("ROUTER_SSH_PRIVATE_KEY non configuré")
        self.key = load_private_key(settings.router_ssh_private_key)
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def connect(self) -> None:
        try:
            self.client.connect(
                self.host,
                port=self.port,
                username=self.username,
                pkey=self.key,
                timeout=settings.router_ssh_timeout,
                banner_timeout=settings.router_ssh_timeout,
                auth_timeout=settings.router_ssh_timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except Exception as exc:
            raise RouterOSSSHError(f"Connexion SSH impossible: {type(exc).__name__}: {str(exc)[:240]}") from exc

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:
            pass

    def run(self, command: str, timeout: int | None = None, sensitive: bool = False, redact: tuple[str, ...] = ()) -> str:
        return run_ssh_command(
            self.client,
            command,
            timeout or settings.router_command_timeout,
            sensitive=sensitive,
            redact=redact,
        )

    def identity(self) -> str:
        out = self.run("/system identity print")
        match = re.search(r"name:\s*(.+)", out)
        return match.group(1).strip() if match else ""

    def resource(self) -> dict[str, str]:
        out = self.run("/system resource print")
        result: dict[str, str] = {}
        for line in out.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                result[key.strip()] = value.strip()
        return result

    def diagnostics(self) -> dict[str, str]:
        commands = {
            "system": "/system resource print",
            "identity": "/system identity print",
            "interfaces": "/interface print",
            "addresses": "/ip address print",
            "wireguard": "/interface wireguard print",
            "wifi": "/interface wifi print",
            "routes": "/ip route print",
        }
        result: dict[str, str] = {}
        for key, command in commands.items():
            try:
                result[key] = self.run(command)
            except RouterOSSSHError as exc:
                result[key] = "Indisponible: " + str(exc)[:240]
        return result

    def backup(self, router_name: str) -> dict[str, Any]:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        safe_name = safe_router_filename(router_name)
        base = f"dashboard-{safe_name}-{stamp}"
        backup_key = settings.backup_encryption_key or settings.effective_secret_key
        self.run(f"/export file={base}", timeout=25)
        self.run(
            f"/system backup save name={base} password={ros_quote(backup_key)} encryption=aes-sha256",
            timeout=25,
            sensitive=True,
        )
        time.sleep(1.2)

        target_dir = Path(settings.backup_dir) / safe_name
        target_dir.mkdir(parents=True, exist_ok=True)
        sftp = self.client.open_sftp()
        files: list[dict[str, Any]] = []
        try:
            for suffix in (".rsc", ".backup"):
                remote_name = base + suffix
                local_path = target_dir / remote_name
                sftp.get(remote_name, str(local_path))
                data = local_path.read_bytes()
                files.append(
                    {
                        "filename": remote_name,
                        "path": str(local_path),
                        "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                )
                try:
                    sftp.remove(remote_name)
                except Exception:
                    pass
        finally:
            try:
                sftp.close()
            except Exception:
                pass
        return {"created_at": stamp, "files": files}

    def configure_wifi(
        self,
        interface: str,
        ssid: str,
        passphrase: str,
        country: str,
        enabled: bool,
        security_mode: str,
    ) -> dict[str, Any]:
        auth_types = {
            "wpa2": "wpa2-psk",
            "wpa2-wpa3": "wpa2-psk,wpa3-psk",
            "wpa3": "wpa3-psk",
        }[security_mode]
        disabled = "no" if enabled else "yes"
        command = (
            f"/interface wifi set {interface} disabled={disabled} "
            f"configuration.country={ros_quote(country)} "
            f"configuration.ssid={ros_quote(ssid)} "
            f"security.authentication-types={auth_types} "
            f"security.passphrase={ros_quote(passphrase)}"
        )
        self.run(command, sensitive=True, redact=(passphrase,))
        status = ""
        try:
            status = self.run("/interface wifi print")
        except RouterOSSSHError:
            pass
        return {
            "interface": interface,
            "ssid": ssid,
            "enabled": enabled,
            "security_mode": security_mode,
            "status_preview": status[:3000],
        }

    def reboot(self) -> None:
        try:
            self.run("/system reboot", timeout=5)
        except RouterOSSSHError:
            pass


def openssh_fingerprint(public_key: str) -> str:
    parts = public_key.split()
    blob = base64.b64decode(parts[1].encode("ascii"))
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return "SHA256:" + digest


def random_password(length: int = 40) -> str:
    alphabet = string.ascii_letters + string.digits + "_-=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def routeros_print_has_name(output: str, name: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_.#@-])name=\"?{re.escape(name)}\"?", output))


def vpn_interface_for_host(client: paramiko.SSHClient, host: str, timeout: int) -> str:
    try:
        output = run_ssh_command(client, "/ip address print detail", timeout)
    except RouterOSSSHError:
        return ""
    for block in re.split(r"\n\s*\n", output):
        if re.search(rf"(?<![0-9.])address={re.escape(host)}/", block):
            match = re.search(r"(?:^|\s)interface=\"?([^\"\s]+)\"?", block)
            if match:
                return match.group(1)
    return ""


def ensure_central_ssh_firewall(client: paramiko.SSHClient, host: str, source_cidr: str, timeout: int) -> str:
    comment = "central-vpn: SSH console centrale"
    rules = run_ssh_command(client, "/ip firewall filter print", timeout)
    if comment in rules:
        return "present"
    interface = vpn_interface_for_host(client, host, timeout)
    interface_part = f" in-interface={ros_quote(interface)}" if interface else ""
    match = re.search(
        r"^\s*(\d+)\s+.*?;;; defconf: drop all not coming from LAN",
        rules,
        re.MULTILINE,
    )
    place_before = f" place-before={match.group(1)}" if match else ""
    run_ssh_command(
        client,
        "/ip firewall filter add chain=input action=accept "
        f"protocol=tcp src-address={source_cidr} dst-port=22"
        f"{interface_part} comment={ros_quote(comment)}{place_before}",
        timeout,
    )
    return "created"


def provision_central_access(
    host: str,
    port: int,
    admin_username: str,
    admin_password: str,
    central_username: str,
    source_cidr: str = "10.20.0.1/32",
) -> dict[str, Any]:
    public_key = validated_public_key()
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    group_name = "central-automation"
    remote_key_file = f"central-automation-{int(time.time())}.pub"
    imported = False
    try:
        try:
            client.connect(
                host,
                port=port,
                username=admin_username,
                password=admin_password,
                timeout=settings.router_ssh_timeout,
                banner_timeout=settings.router_ssh_timeout,
                auth_timeout=settings.router_ssh_timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except paramiko.AuthenticationException as exc:
            raise RouterOSSSHError(
                "Authentification refusée par le routeur. Saisissez le nom d'utilisateur et le mot de passe administrateur du routeur lui-même, pas ceux de la console."
            ) from exc
        timeout = settings.router_command_timeout
        groups = run_ssh_command(client, "/user/group/print detail", timeout)
        group_policies = "ssh,ftp,read,write,test,sensitive,policy"
        if not routeros_print_has_name(groups, group_name):
            run_ssh_command(
                client,
                f"/user/group/add name={group_name} policy={group_policies}",
                timeout,
            )
        run_ssh_command(
            client,
            f"/user/group/set [find name={ros_quote(group_name)}] policy={group_policies}",
            timeout,
        )
        users = run_ssh_command(client, "/user/print detail", timeout)
        if not routeros_print_has_name(users, central_username):
            temporary_password = random_password()
            run_ssh_command(
                client,
                f"/user/add name={central_username} group={group_name} password={ros_quote(temporary_password)}",
                timeout,
                sensitive=True,
            )
        run_ssh_command(
            client,
            f"/user/set [find name={ros_quote(central_username)}] group={group_name} address={source_cidr}",
            timeout,
        )
        firewall_rule = ensure_central_ssh_firewall(client, host, source_cidr, timeout)

        sftp = client.open_sftp()
        try:
            try:
                remote = sftp.open(remote_key_file, "w")
            except Exception:
                remote = sftp.open("/" + remote_key_file, "w")
            with remote:
                remote.write(public_key + "\n")
        finally:
            try:
                sftp.close()
            except Exception:
                pass

        fingerprint = openssh_fingerprint(public_key)
        existing_keys = run_ssh_command(client, "/user/ssh-keys/print detail", timeout)
        key_already_present = any(
            fingerprint in line and re.search(rf"user=\"?{re.escape(central_username)}\"?", line)
            for line in existing_keys.splitlines()
        )
        try:
            if key_already_present:
                imported = True
            else:
                run_ssh_command(
                    client,
                    f"/user/ssh-keys/import public-key-file={remote_key_file} user={central_username}",
                    timeout,
                )
                imported = True
        finally:
            try:
                run_ssh_command(client, f"/file/remove {remote_key_file}", timeout)
            except Exception:
                pass
    except RouterOSSSHError:
        raise
    except Exception as exc:
        raise RouterOSSSHError(f"Provisionnement SSH impossible: {type(exc).__name__}: {str(exc)[:240]}") from exc
    finally:
        try:
            client.close()
        except Exception:
            pass

    verification = test_router_connection(host, central_username, port)
    return {
        "ok": True,
        "central_username": central_username,
        "group": group_name,
        "source_restriction": source_cidr,
        "firewall_rule": firewall_rule,
        "key_imported": imported,
        "key_fingerprint": openssh_fingerprint(public_key),
        "verification": verification,
    }


def test_router_connection(host: str, username: str, port: int) -> dict[str, Any]:
    with RouterOSClient(host=host, username=username, port=port) as router:
        resource = router.resource()
        return {
            "ok": True,
            "identity": router.identity(),
            "version": resource.get("version", ""),
            "board_name": resource.get("board-name", ""),
            "uptime": resource.get("uptime", ""),
            "cpu_load": resource.get("cpu-load", ""),
        }
