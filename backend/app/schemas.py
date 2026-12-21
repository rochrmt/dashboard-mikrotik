import ipaddress
import re
import unicodedata
from typing import Literal

from pydantic import BaseModel, Field, field_validator


ROUTER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.#@-]{0,63}$")
SSH_USER_RE = re.compile(r"^(?![.-])[A-Za-z0-9_.#@-]{1,63}[A-Za-z0-9]$")
WIFI_IF_RE = re.compile(r"^wifi[1-9][0-9]*$")

# Pays acceptes par le domaine reglementaire RouterOS (verifies sur le routeur reel).
# RouterOS n'accepte que l'orthographe anglaise exacte, avec majuscules.
ROUTEROS_COUNTRIES = frozenset({
    "Afghanistan", "Albania", "Algeria", "Argentina", "Armenia", "Australia",
    "Austria", "Azerbaijan", "Bahrain", "Belarus", "Belgium", "Belize", "Bolivia",
    "Brazil", "Brunei Darussalam", "Bulgaria", "Burkina Faso", "Cambodia",
    "Cameroon", "Canada", "Chad", "Chile", "China", "Colombia", "Costa Rica", "Croatia",
    "Cyprus", "Denmark", "Dominican Republic", "Ecuador", "Egypt", "El Salvador",
    "Estonia", "Ethiopia", "Finland", "France", "Georgia", "Germany", "Ghana",
    "Greece", "Guatemala", "Honduras", "Hong Kong", "Hungary", "Iceland", "India",
    "Indonesia", "Ireland", "Israel", "Italy", "Ivory Coast", "Jamaica", "Japan",
    "Jordan", "Kazakhstan", "Kenya", "Kuwait", "Latvia", "Lebanon",
    "Liechtenstein", "Lithuania", "Luxembourg", "Malaysia", "Malta", "Mexico",
    "Moldova", "Monaco", "Montenegro", "Morocco", "Namibia", "Nepal",
    "Netherlands", "New Zealand", "Nicaragua", "Nigeria", "Norway", "Oman",
    "Pakistan", "Panama", "Paraguay", "Peru", "Philippines", "Poland", "Portugal",
    "Qatar", "Romania", "Russia", "Rwanda", "Saudi Arabia", "Senegal", "Serbia",
    "Singapore", "Slovenia", "South Africa", "South Korea", "Spain", "Sri Lanka",
    "Sweden", "Switzerland", "Taiwan", "Tanzania", "Thailand", "Togo", "Tunisia",
    "Turkey", "Uganda", "Ukraine", "United Arab Emirates", "United Kingdom",
    "United States", "Uruguay", "Venezuela", "Zimbabwe",
})

# Alias francais (sans accents, minuscules) vers l'orthographe anglaise RouterOS.
COUNTRY_ALIASES = {
    "cameroun": "Cameroon",
    "tchad": "Chad",
    "allemagne": "Germany",
    "espagne": "Spain",
    "italie": "Italy",
    "maroc": "Morocco",
    "algerie": "Algeria",
    "tunisie": "Tunisia",
    "belgique": "Belgium",
    "suisse": "Switzerland",
    "pays-bas": "Netherlands",
    "royaume-uni": "United Kingdom",
    "etats-unis": "United States",
    "cote d'ivoire": "Ivory Coast",
    "senegal": "Senegal",
    "afrique du sud": "South Africa",
    "arabie saoudite": "Saudi Arabia",
    "emirats arabes unis": "United Arab Emirates",
    "republique dominicaine": "Dominican Republic",
    "nouvelle-zelande": "New Zealand",
    "coree du sud": "South Korea",
    "grece": "Greece",
    "pologne": "Poland",
    "portugal": "Portugal",
    "hongrie": "Hungary",
    "autriche": "Austria",
    "suede": "Sweden",
    "norvege": "Norway",
    "danemark": "Denmark",
    "finlande": "Finland",
    "irlande": "Ireland",
    "israel": "Israel",
    "egypte": "Egypt",
    "kenya": "Kenya",
    "nigeria": "Nigeria",
    "tanzanie": "Tanzania",
    "ethiopie": "Ethiopia",
    "roumanie": "Romania",
    "bulgarie": "Bulgaria",
    "croatie": "Croatia",
    "slovenie": "Slovenia",
    "serbie": "Serbia",
    "ukraine": "Ukraine",
    "russie": "Russia",
    "chine": "China",
    "japon": "Japan",
    "inde": "India",
    "indonesie": "Indonesia",
    "malaisie": "Malaysia",
    "singapour": "Singapore",
    "thailande": "Thailand",
    "philippines": "Philippines",
    "mexique": "Mexico",
    "bresil": "Brazil",
    "argentine": "Argentina",
    "chili": "Chile",
    "colombie": "Colombia",
    "perou": "Peru",
    "equateur": "Ecuador",
    "guatemala": "Guatemala",
    "luxembourg": "Luxembourg",
}

_COUNTRIES_BY_LOWER = {c.lower(): c for c in ROUTEROS_COUNTRIES}


def normalize_country(value: str) -> str:
    cleaned = " ".join(value.split())
    ascii_cleaned = unicodedata.normalize("NFKD", cleaned).encode("ascii", "ignore").decode("ascii")
    key = ascii_cleaned.lower().strip()
    if key in COUNTRY_ALIASES:
        return COUNTRY_ALIASES[key].strip()
    if key in _COUNTRIES_BY_LOWER:
        return _COUNTRIES_BY_LOWER[key]
    raise ValueError(
        f"Pays inconnu de RouterOS : {cleaned!r}. Utilisez le nom anglais (ex. Cameroon) "
        "ou un nom francais courant (ex. Cameroun)."
    )


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=300)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=300)
    new_password: str = Field(min_length=12, max_length=300)


class RouterCreate(BaseModel):
    name: str = Field(min_length=2, max_length=64)
    vpn_ip: str
    ssh_username: str = "central-automation"
    ssh_port: int = 22
    model: str = ""
    routeros_version: str = ""
    site: str = ""
    notes: str = ""
    zabbix_hostid: str = ""
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def valid_name(cls, value: str) -> str:
        if not ROUTER_NAME_RE.match(value):
            raise ValueError("Nom de routeur invalide")
        return value

    @field_validator("vpn_ip")
    @classmethod
    def valid_vpn_ip(cls, value: str) -> str:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("Adresse IP VPN invalide") from exc
        if ip.version != 4:
            raise ValueError("Seule IPv4 est supportée")
        return str(ip)

    @field_validator("ssh_username")
    @classmethod
    def valid_ssh_username(cls, value: str) -> str:
        if not SSH_USER_RE.match(value):
            raise ValueError("Nom utilisateur SSH invalide")
        return value

    @field_validator("ssh_port")
    @classmethod
    def valid_port(cls, value: int) -> int:
        if not 1 <= value <= 65535:
            raise ValueError("Port SSH invalide")
        return value


class RouterIdentityUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=64)

    @field_validator("name")
    @classmethod
    def valid_identity(cls, value: str) -> str:
        cleaned = value.strip()
        if not ROUTER_NAME_RE.match(cleaned):
            raise ValueError(
                "Nom invalide : lettres, chiffres, tirets, underscores et points uniquement, en commençant par une lettre ou un chiffre"
            )
        return cleaned


class RouterUpdate(BaseModel):
    name: str | None = None
    vpn_ip: str | None = None
    ssh_username: str | None = None
    ssh_port: int | None = None
    model: str | None = None
    routeros_version: str | None = None
    site: str | None = None
    notes: str | None = None
    zabbix_hostid: str | None = None
    enabled: bool | None = None

    @field_validator("name")
    @classmethod
    def valid_name(cls, value: str | None) -> str | None:
        if value is not None and not ROUTER_NAME_RE.match(value):
            raise ValueError("Nom de routeur invalide")
        return value

    @field_validator("vpn_ip")
    @classmethod
    def valid_vpn_ip(cls, value: str | None) -> str | None:
        if value is None:
            return value
        try:
            ip = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("Adresse IP VPN invalide") from exc
        if ip.version != 4:
            raise ValueError("Seule IPv4 est supportée")
        return str(ip)

    @field_validator("ssh_username")
    @classmethod
    def valid_ssh_username(cls, value: str | None) -> str | None:
        if value is not None and not SSH_USER_RE.match(value):
            raise ValueError("Nom utilisateur SSH invalide")
        return value

    @field_validator("ssh_port")
    @classmethod
    def valid_port(cls, value: int | None) -> int | None:
        if value is not None and not 1 <= value <= 65535:
            raise ValueError("Port SSH invalide")
        return value


class WifiConfigureRequest(BaseModel):
    interface: str = "wifi1"
    ssid: str = Field(min_length=1, max_length=32)
    passphrase: str = Field(min_length=8, max_length=63)
    country: str = Field(default="France", min_length=2, max_length=64)
    enabled: bool = True
    security_mode: Literal["wpa2", "wpa2-wpa3", "wpa3"] = "wpa2-wpa3"
    backup_before: bool = True

    @field_validator("interface")
    @classmethod
    def valid_wifi_interface(cls, value: str) -> str:
        if not WIFI_IF_RE.match(value):
            raise ValueError("Interface Wi-Fi invalide")
        return value

    @field_validator("ssid")
    @classmethod
    def valid_ssid(cls, value: str) -> str:
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("SSID invalide")
        return value

    @field_validator("country")
    @classmethod
    def valid_country(cls, value: str) -> str:
        return normalize_country(value)


class TempNetworkCreate(BaseModel):
    ssid: str = Field(min_length=1, max_length=32)
    passphrase: str = Field(default="", max_length=63)
    duration_minutes: int = Field(default=120, ge=5, le=10080)
    security_mode: Literal["wpa2", "wpa2-wpa3", "wpa3"] = "wpa2-wpa3"

    @field_validator("ssid")
    @classmethod
    def valid_temp_ssid(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ord(ch) < 32 for ch in cleaned):
            raise ValueError("SSID invalide")
        return cleaned

    @field_validator("passphrase")
    @classmethod
    def valid_temp_passphrase(cls, value: str) -> str:
        if value and len(value) < 8:
            raise ValueError("La clé Wi-Fi doit contenir au moins 8 caractères")
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("Clé Wi-Fi invalide")
        return value


MAC_ADDRESS_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


class ClientBanRequest(BaseModel):
    mac_address: str
    note: str = Field(default="", max_length=120)
    hostname: str = Field(default="", max_length=120)

    @field_validator("mac_address")
    @classmethod
    def valid_mac(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not MAC_ADDRESS_RE.match(cleaned):
            raise ValueError("Adresse MAC invalide")
        return cleaned

    @field_validator("hostname")
    @classmethod
    def valid_hostname(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        return cleaned.replace("|", "/").replace('"', "'")

    @field_validator("note")
    @classmethod
    def valid_note(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        return cleaned.replace("|", "/").replace('"', "'")


class ClientUnbanRequest(BaseModel):
    mac_address: str

    @field_validator("mac_address")
    @classmethod
    def valid_mac(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not MAC_ADDRESS_RE.match(cleaned):
            raise ValueError("Adresse MAC invalide")
        return cleaned


class ProvisionAccessRequest(BaseModel):
    admin_username: str = Field(default="admin", min_length=1, max_length=64)
    admin_password: str = Field(min_length=1, max_length=300)

    @field_validator("admin_username")
    @classmethod
    def valid_admin_username(cls, value: str) -> str:
        if not SSH_USER_RE.match(value):
            raise ValueError("Nom utilisateur administrateur invalide")
        return value


class ConfirmActionRequest(BaseModel):
    confirm: bool = False
    backup_before: bool = True


PROVISION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{1,40}$")
PROVISION_SSID_RE = re.compile(r"^[A-Za-z0-9 ._@#+-]{1,32}$")
PROVISION_PASS_RE = re.compile(r"^[A-Za-z0-9._@#+=:,;!%^&*()\[\]{}<>~ -]{8,63}$")


class ProvisionNewRouter(BaseModel):
    name: str
    vpn_ip: str = ""
    site: str = Field(default="", max_length=120)
    ssid: str = "WIFI MSP"
    passphrase: str = ""
    country: str = "Cameroon"

    @field_validator("name")
    @classmethod
    def valid_name(cls, value: str) -> str:
        if not PROVISION_NAME_RE.match(value):
            raise ValueError("Nom invalide : lettres, chiffres et tirets uniquement (2 à 41 caractères)")
        return value

    @field_validator("vpn_ip")
    @classmethod
    def valid_ip(cls, value: str) -> str:
        if not value:
            return value
        try:
            ip = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("Adresse IP VPN invalide") from exc
        if ip.version != 4 or ip not in ipaddress.ip_network("10.20.0.0/16") or str(ip) in ("10.20.0.0", "10.20.0.1", "10.20.0.250", "10.20.255.255"):
            raise ValueError("L'adresse doit appartenir à 10.20.0.0/16 et ne pas être réservée")
        return str(ip)

    @field_validator("ssid")
    @classmethod
    def valid_ssid(cls, value: str) -> str:
        if not PROVISION_SSID_RE.match(value):
            raise ValueError("Nom Wi-Fi invalide : lettres, chiffres, espace et . _ @ # + - (32 caractères max)")
        return value

    @field_validator("passphrase")
    @classmethod
    def valid_passphrase(cls, value: str) -> str:
        if value and not PROVISION_PASS_RE.match(value):
            raise ValueError("Clé Wi-Fi invalide : 8 à 63 caractères, sans guillemet, antislash, $ ni ?")
        return value

    @field_validator("country")
    @classmethod
    def valid_country(cls, value: str) -> str:
        return normalize_country(value)
