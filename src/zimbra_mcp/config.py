"""Zimbra MCP server configuration."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

_TRUE_VALUES = ("true", "1", "yes")


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return raw.lower() in _TRUE_VALUES


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}")
    if value <= 0:
        raise ValueError(f"{name} must be > 0, got {value}")
    return value


def _env_list(name: str) -> list[str]:
    raw = os.getenv(name)
    if raw is None:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _validate_origins(name: str, origins: list[str]) -> None:
    for origin in origins:
        parts = urlsplit(origin)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError(
                f"{name} entries must be http(s) origins (https://host, http://host:port, "
                f"or https://host:* for any port), got {origin!r}"
            )


def _validate_hosts(name: str, hosts: list[str]) -> None:
    for host in hosts:
        if "://" in host or "/" in host:
            raise ValueError(
                f"{name} entries must be hostnames or IPs without a scheme "
                f"(mcp.example.com, 10.0.0.5:8000, or host:* for any port), got {host!r}"
            )


_LOCAL_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")
_LOCAL_ORIGINS = ("http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*")


@dataclass
class ZimbraConfig:
    """Configuration for Zimbra connection."""

    url: str
    user: str
    password: str = field(repr=False)
    timeout: int = 30
    enable_send: bool = False
    enable_hard_delete: bool = False
    enable_filters: bool = False
    download_dir: Path | None = None
    max_attachment_bytes: int = 50 * 1024 * 1024
    allow_insecure_http: bool = False
    multi_user: bool = False
    host: str = "127.0.0.1"
    port: int = 8000
    public_url: str | None = None
    state_dir: Path | None = None
    store_passwords: bool = True
    access_token_ttl: int = 3600
    allowed_origins: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        parts = urlsplit(self.url)
        if parts.scheme not in ("https", "http") or not parts.netloc:
            raise ValueError(f"ZIMBRA_URL must be an http(s) URL, got {self.url!r}")
        if parts.scheme == "http" and not self.allow_insecure_http:
            raise ValueError(
                "ZIMBRA_URL uses plain HTTP: credentials and auth token would be sent "
                "unencrypted. Use https:// or set ZIMBRA_ALLOW_INSECURE_HTTP=true."
            )
        if self.download_dir is not None:
            self.download_dir = Path(self.download_dir).expanduser().resolve()
        _validate_origins("ZIMBRA_ALLOWED_ORIGINS", self.allowed_origins)
        _validate_hosts("ZIMBRA_ALLOWED_HOSTS", self.allowed_hosts)
        if self.multi_user:
            if not self.public_url:
                raise ValueError("ZIMBRA_PUBLIC_URL not defined (required in multi-user mode)")
            self.public_url = self.public_url.rstrip("/")
            public = urlsplit(self.public_url)
            if public.scheme not in ("https", "http") or not public.netloc:
                raise ValueError(f"ZIMBRA_PUBLIC_URL must be an http(s) URL, got {self.public_url!r}")
            if public.scheme == "http" and public.hostname not in ("localhost", "127.0.0.1"):
                raise ValueError(
                    "ZIMBRA_PUBLIC_URL uses plain HTTP on a non-local host: OAuth discovery and the "
                    "Zimbra login page would travel unencrypted. Use https:// or a localhost URL."
                )
            if not 0 < self.port < 65536:
                raise ValueError(f"ZIMBRA_PORT must be a valid port, got {self.port}")
            if not self.allowed_hosts:
                netloc = public.netloc
                hosts = [netloc]
                if ":" not in netloc:
                    hosts.append(f"{netloc}:*")
                hosts += list(_LOCAL_HOSTS)
                self.allowed_hosts = list(dict.fromkeys(hosts))
            if not self.allowed_origins:
                origins = [f"{public.scheme}://{public.netloc}", *_LOCAL_ORIGINS]
                self.allowed_origins = list(dict.fromkeys(origins))
        if self.state_dir is not None:
            self.state_dir = Path(self.state_dir).expanduser().resolve()

    @property
    def base_url(self) -> str:
        """Server root URL (scheme://host[:port]), without the SOAP path."""
        parts = urlsplit(self.url)
        return f"{parts.scheme}://{parts.netloc}"

    @classmethod
    def from_env(cls) -> "ZimbraConfig":
        """Load configuration from environment variables."""
        load_dotenv()

        multi_user = _env_flag("ZIMBRA_MULTI_USER")
        url = os.getenv("ZIMBRA_URL")
        user = os.getenv("ZIMBRA_USER")
        password = os.getenv("ZIMBRA_PASSWORD")

        if not url:
            raise ValueError("ZIMBRA_URL not defined")
        if not multi_user:
            if not user:
                raise ValueError("ZIMBRA_USER not defined")
            if not password:
                raise ValueError("ZIMBRA_PASSWORD not defined")

        download_dir = os.getenv("ZIMBRA_DOWNLOAD_DIR")
        state_dir = os.getenv("ZIMBRA_STATE_DIR")
        if state_dir is None and multi_user:
            state_dir = str(Path.home() / ".local" / "share" / "zimbra-mcp")

        return cls(
            url=url,
            user=user or "",
            password=password or "",
            timeout=_env_int("ZIMBRA_TIMEOUT", 30),
            enable_send=_env_flag("ZIMBRA_ENABLE_SEND"),
            enable_hard_delete=_env_flag("ZIMBRA_ENABLE_HARD_DELETE"),
            enable_filters=_env_flag("ZIMBRA_ENABLE_FILTERS"),
            download_dir=Path(download_dir) if download_dir else None,
            max_attachment_bytes=_env_int("ZIMBRA_MAX_ATTACHMENT_MB", 50) * 1024 * 1024,
            allow_insecure_http=_env_flag("ZIMBRA_ALLOW_INSECURE_HTTP"),
            multi_user=multi_user,
            host=os.getenv("ZIMBRA_HOST", "127.0.0.1"),
            port=_env_int("ZIMBRA_PORT", 8000),
            public_url=os.getenv("ZIMBRA_PUBLIC_URL"),
            state_dir=Path(state_dir) if state_dir else None,
            store_passwords=_env_flag("ZIMBRA_STORE_PASSWORDS", default=True),
            access_token_ttl=_env_int("ZIMBRA_ACCESS_TOKEN_TTL", 3600),
            allowed_origins=_env_list("ZIMBRA_ALLOWED_ORIGINS"),
            allowed_hosts=_env_list("ZIMBRA_ALLOWED_HOSTS"),
        )
