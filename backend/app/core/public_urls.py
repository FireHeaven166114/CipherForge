"""Centralized validation, classification and construction of public application URLs.

Every recipient-facing share link is built here from the configured ``PUBLIC_APP_URL``.
Request headers (``Host``, ``X-Forwarded-Host``) and internal container addresses
(``INTERNAL_API_URL``) are never used to build share URLs, eliminating Host-header poisoning
and internal-address leaks.
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import quote, urlsplit

ShareUrlScope = Literal["local", "lan", "public_https"]

DEFAULT_LOCAL_APP_URL = "http://127.0.0.1:5173"

_LAN_SUFFIXES = (
    ".local",
    ".lan",
    ".home.arpa",
    ".localdomain",
    ".internal",
    ".intranet",
    ".corp",
)
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_PATH_TOKENS = ("%2e", "%2f", "%5c", "%00")
_MAX_TOKEN_LENGTH = 256


class PublicUrlError(ValueError):
    """Raised when a configured URL violates syntax or environment security rules."""


class InvalidShareTokenError(ValueError):
    """Raised when an invalid or unsafe token is supplied to the share URL builder."""


@dataclass(frozen=True)
class ValidatedPublicUrl:
    """A normalized, validated base URL together with its reachability classification."""

    url: str
    scheme: Literal["http", "https"]
    host: str
    hostname: str
    scope: ShareUrlScope


def _parse_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return None


def _classify_host(hostname: str) -> Literal["local", "lan", "public"]:
    if not hostname or any(ord(char) <= 32 or ord(char) == 127 for char in hostname):
        raise PublicUrlError("must include a valid hostname or IP address")
    if any(forbidden in hostname for forbidden in ("@", "/", "\\", "?", "#")):
        raise PublicUrlError("must include a valid hostname or IP address")

    ip = _parse_ip(hostname)
    if ip is not None:
        if ip.is_unspecified:
            raise PublicUrlError("must not use an unspecified bind address such as 0.0.0.0 or ::")
        if ip.is_loopback:
            return "local"
        if ip.is_multicast or ip.is_reserved:
            raise PublicUrlError("must not use a multicast or reserved IP address")
        if (
            ip.is_private
            or ip.is_link_local
            or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK)
        ):
            return "lan"
        return "public"

    lowered = hostname.lower()
    if len(lowered) > 253 or lowered.startswith(".") or lowered.endswith(".") or ".." in lowered:
        raise PublicUrlError("must include a valid hostname")
    labels = lowered.split(".")
    if any(not _DNS_LABEL.fullmatch(label) for label in labels):
        raise PublicUrlError("must include a valid hostname")
    # Reject numeric-only TLDs such as malformed IPv4 addresses (e.g. 999.999.999.999).
    if len(labels) > 1 and labels[-1].isdigit():
        raise PublicUrlError("must include a valid hostname or IPv4 address")

    if lowered == "localhost" or lowered.endswith(".localhost"):
        return "local"
    if len(labels) == 1 or any(lowered.endswith(suffix) for suffix in _LAN_SUFFIXES):
        return "lan"
    return "public"


def _format_authority(hostname: str, port: int | None, scheme: str) -> str:
    ip = _parse_ip(hostname)
    if isinstance(ip, ipaddress.IPv6Address):
        display_host = f"[{ip.compressed}]"
    else:
        display_host = hostname.lower()
    default_port = 443 if scheme == "https" else 80
    if port is None or port == default_port:
        return display_host
    return f"{display_host}:{port}"


def _normalise_path(raw_path: str, *, allow_subpath: bool) -> str:
    if not raw_path or raw_path == "/":
        return ""
    stripped = raw_path.rstrip("/")
    if not stripped:
        return ""
    if not allow_subpath:
        raise PublicUrlError("must not include a path")
    if "//" in stripped:
        raise PublicUrlError("must not contain duplicate slashes in the path")
    lowered = stripped.lower()
    if any(marker in lowered for marker in _FORBIDDEN_PATH_TOKENS):
        raise PublicUrlError("contains an unsafe path segment")
    segments = stripped.split("/")
    if any(segment in {".", ".."} for segment in segments):
        raise PublicUrlError("must not contain relative path segments")
    return stripped


def _parse_url(
    raw: str,
    *,
    allow_http_local: bool,
    allow_http_lan: bool,
    allow_http_public: bool,
    allow_local: bool,
    allow_lan: bool,
    allow_subpath: bool,
) -> ValidatedPublicUrl:
    cleaned = raw.strip()
    if not cleaned:
        raise PublicUrlError("must not be empty")
    if any(ord(char) <= 32 or ord(char) == 127 for char in cleaned):
        raise PublicUrlError("must not contain whitespace or control characters")
    if "?" in cleaned or "#" in cleaned:
        raise PublicUrlError("must not contain a query string or fragment")
    if "\\" in cleaned:
        raise PublicUrlError("must not contain backslashes")

    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        raise PublicUrlError("is not a valid URL") from None

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise PublicUrlError("must be an absolute http:// or https:// URL")
    if not parsed.netloc:
        raise PublicUrlError("must include a host")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise PublicUrlError("must not contain embedded credentials")

    # Reject an empty trailing colon such as "https://example.com:" which urlsplit accepts.
    host_port = parsed.netloc
    if host_port.endswith(":"):
        raise PublicUrlError("contains an invalid port")
    try:
        port = parsed.port
    except ValueError:
        raise PublicUrlError("contains an invalid port") from None
    if port is not None and not (1 <= port <= 65_535):
        raise PublicUrlError("contains an invalid port")

    hostname = parsed.hostname
    if not hostname:
        raise PublicUrlError("must include a valid hostname or IP address")

    host_kind = _classify_host(hostname)
    if host_kind == "local" and not allow_local:
        raise PublicUrlError("must not use localhost or loopback addresses in production")
    if host_kind == "lan" and not allow_lan:
        raise PublicUrlError("must not use private, LAN, or internal addresses in production")

    if scheme == "http":
        if host_kind == "local" and not allow_http_local:
            raise PublicUrlError("must use https:// in production")
        if host_kind == "lan" and not allow_http_lan:
            raise PublicUrlError("must use https:// in production")
        if host_kind == "public" and not allow_http_public:
            raise PublicUrlError("must use https:// for public origins")

    path = _normalise_path(parsed.path, allow_subpath=allow_subpath)
    authority = _format_authority(hostname, port, scheme)
    scope: ShareUrlScope = (
        "local" if host_kind == "local" else ("lan" if host_kind == "lan" else "public_https")
    )
    return ValidatedPublicUrl(
        url=f"{scheme}://{authority}{path}",
        scheme="https" if scheme == "https" else "http",
        host=authority,
        hostname=hostname.lower(),
        scope=scope,
    )


def validate_public_app_url(value: str | None, *, environment: str) -> ValidatedPublicUrl:
    """Validate and normalize ``PUBLIC_APP_URL`` for the active environment."""
    is_production = environment == "production"
    if value is None or not value.strip():
        if is_production:
            raise PublicUrlError(
                "must be set to a valid public https:// URL when ENVIRONMENT=production"
            )
        return _parse_url(
            DEFAULT_LOCAL_APP_URL,
            allow_http_local=True,
            allow_http_lan=True,
            allow_http_public=False,
            allow_local=True,
            allow_lan=True,
            allow_subpath=True,
        )
    return _parse_url(
        value,
        allow_http_local=not is_production,
        allow_http_lan=not is_production,
        allow_http_public=False,
        allow_local=not is_production,
        allow_lan=not is_production,
        allow_subpath=True,
    )


def validate_public_api_url(value: str | None, *, environment: str) -> ValidatedPublicUrl | None:
    """Validate optional ``PUBLIC_API_URL`` when frontend and API use distinct origins."""
    if value is None or not value.strip():
        return None
    is_production = environment == "production"
    return _parse_url(
        value,
        allow_http_local=not is_production,
        allow_http_lan=not is_production,
        allow_http_public=False,
        allow_local=not is_production,
        allow_lan=not is_production,
        allow_subpath=True,
    )


def validate_internal_api_url(value: str | None) -> ValidatedPublicUrl | None:
    """Validate an optional ``INTERNAL_API_URL`` (server-to-server or container network only)."""
    if value is None or not value.strip():
        return None
    return _parse_url(
        value,
        allow_http_local=True,
        allow_http_lan=True,
        allow_http_public=False,
        allow_local=True,
        allow_lan=True,
        allow_subpath=True,
    )


def validate_cors_origin(origin: str, *, environment: str) -> str:
    """Validate a CORS origin entry (scheme + host + optional port, no path/query/fragment)."""
    is_production = environment == "production"
    parsed = _parse_url(
        origin,
        allow_http_local=not is_production,
        allow_http_lan=not is_production,
        allow_http_public=False,
        allow_local=not is_production,
        allow_lan=not is_production,
        allow_subpath=False,
    )
    return parsed.url


def classify_public_url(url: str) -> ShareUrlScope:
    """Classify a valid public app URL as ``local``, ``lan`` or ``public_https``."""
    return validate_public_app_url(url, environment="development").scope


def validate_share_token(token: str) -> str:
    """Ensure ``token`` is a single safe opaque path segment before embedding it in a URL."""
    if not isinstance(token, str) or not token:
        raise InvalidShareTokenError("Share token must be a non-empty string")
    if len(token) > _MAX_TOKEN_LENGTH:
        raise InvalidShareTokenError("Share token exceeds maximum length")
    if any(ord(char) <= 32 or ord(char) == 127 for char in token):
        raise InvalidShareTokenError("Share token must not contain whitespace or control chars")
    if token in {".", ".."} or any(forbidden in token for forbidden in ("/", "\\", "?", "#")):
        raise InvalidShareTokenError("Share token contains unsafe path, query or fragment chars")
    return token


def build_share_path(token: str) -> str:
    """Build the canonical relative share route ``/share/<encoded-token>``."""
    safe_token = validate_share_token(token)
    return f"/share/{quote(safe_token, safe='')}"


def build_share_url(base_url: str, token: str, *, environment: str = "development") -> str:
    """Build the canonical recipient-facing share URL ``<PUBLIC_APP_URL>/share/<encoded-token>``.

    Centralized single source of truth for share-link generation. Preserves intentional base
    subpaths, eliminates duplicate slashes, percent-encodes the token, and enforces environment
    security rules.
    """
    validated = validate_public_app_url(base_url, environment=environment)
    return f"{validated.url}{build_share_path(token)}"
