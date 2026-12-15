import os
import secrets
from dataclasses import dataclass
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[1]


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    app_env: str = os.getenv("APP_ENV", "production")
    database_path: str = os.getenv(
        "DATABASE_PATH", str(BASE_DIR / "data" / "dashboard.db")
    )
    backup_dir: str = os.getenv(
        "BACKUP_DIR", str(BASE_DIR / "data" / "router-backups")
    )
    session_cookie: str = os.getenv("SESSION_COOKIE", "mikdash_session")
    session_ttl_minutes: int = env_int("SESSION_TTL_MINUTES", 720)
    cookie_secure: bool = env_bool("COOKIE_SECURE", True)
    secret_key: str = os.getenv("DASHBOARD_SECRET_KEY", "")
    backup_encryption_key: str = os.getenv("BACKUP_ENCRYPTION_KEY", "")
    zabbix_api_url: str = os.getenv("ZABBIX_API_URL", "https://10.20.0.1/api_jsonrpc.php")
    zabbix_username: str = os.getenv("ZABBIX_USERNAME", "")
    zabbix_password: str = os.getenv("ZABBIX_PASSWORD", "")
    zabbix_api_token: str = os.getenv("ZABBIX_API_TOKEN", "")
    zabbix_ca_cert: str = os.getenv("ZABBIX_CA_CERT", "")
    zabbix_timeout: int = env_int("ZABBIX_TIMEOUT", 12)
    zabbix_cache_seconds: int = env_int("ZABBIX_CACHE_SECONDS", 30)
    router_ssh_username: str = os.getenv("ROUTER_SSH_USERNAME", "central-automation")
    router_ssh_private_key: str = os.getenv("ROUTER_SSH_PRIVATE_KEY", "")
    router_ssh_public_key: str = os.getenv("ROUTER_SSH_PUBLIC_KEY", "")
    router_ssh_port: int = env_int("ROUTER_SSH_PORT", 22)
    router_ssh_timeout: int = env_int("ROUTER_SSH_TIMEOUT", 12)
    router_command_timeout: int = env_int("ROUTER_COMMAND_TIMEOUT", 25)

    @property
    def effective_secret_key(self) -> str:
        if self.secret_key:
            return self.secret_key
        if self.app_env != "production":
            return "dev-only-insecure-secret"
        raise RuntimeError("DASHBOARD_SECRET_KEY est obligatoire en production")

    @property
    def zabbix_verify(self):
        if self.zabbix_ca_cert:
            return self.zabbix_ca_cert
        return True


settings = Settings()


def ensure_directories() -> None:
    Path(settings.database_path).parent.mkdir(parents=True, exist_ok=True)
    Path(settings.backup_dir).mkdir(parents=True, exist_ok=True)
