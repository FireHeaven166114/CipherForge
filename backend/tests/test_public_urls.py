"""Tests for public URL validation, canonical share-link generation, and security invariants.

Covers:
- All 20 public URL validation, normalization, classification, and token-safety unit cases.
- Startup configuration guards for PUBLIC_APP_URL, PUBLIC_API_URL, INTERNAL_API_URL, and CORS.
- All 12 backend integration scenarios: Host-header poisoning immunity, internal URL exclusion,
  production fail-closed behavior, recipient download integrity (SHA-256), wrong password/expiry/
  revocation/max-downloads enforcement, log token redaction, and security/HSTS headers.
"""

from __future__ import annotations

import hashlib
import io
import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.core.config import ConfigurationError, Settings, load_settings
from app.core.logging_config import JsonFormatter, redact
from app.core.public_urls import (
    DEFAULT_LOCAL_APP_URL,
    InvalidShareTokenError,
    PublicUrlError,
    build_share_path,
    build_share_url,
    classify_public_url,
    validate_cors_origin,
    validate_internal_api_url,
    validate_public_api_url,
    validate_public_app_url,
    validate_share_token,
)
from app.main import create_app
from tests.conftest import TokenFactory
from tests.files_helpers import (
    CONTENT,
    PASSWORD,
    WRONG_PASSWORD,
    ApiFactory,
    api_factory,
    assert_error,
)

GUID_A = "11111111-2222-3333-4444-555555555555"
GUID_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
PG_URL = "postgresql+psycopg://cipherforge:StrongSecretValue123@db.internal:5432/cipherforge"
SAMPLE_TOKEN = "Zk3p_Q8rT0-vN1xLw5yU7aB9cD2eF4gH6iJ8kM0nO1p"


def _prod_settings_kwargs(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "_env_file": None,
        "environment": "production",
        "auth_mode": "entra",
        "entra_tenant_id": GUID_A,
        "entra_client_id": GUID_B,
        "database_url": PG_URL,
        "public_app_url": "https://cipherforge.example.com",
    }
    base.update(overrides)
    return base


# ================================================================================================
# 1. UNIT TESTS (20+ cases covering normalization, validation, classification, and token safety)
# ================================================================================================


def test_unit_01_valid_https_production_url_without_trailing_slash() -> None:
    validated = validate_public_app_url("https://cipherforge.example.com", environment="production")
    assert validated.url == "https://cipherforge.example.com"
    assert validated.host == "cipherforge.example.com"
    assert validated.scope == "public_https"
    assert (
        build_share_url(validated.url, SAMPLE_TOKEN, environment="production")
        == f"https://cipherforge.example.com/share/{SAMPLE_TOKEN}"
    )


def test_unit_02_valid_https_production_url_with_trailing_slash_has_no_double_slash() -> None:
    validated = validate_public_app_url(
        "https://cipherforge.example.com///", environment="production"
    )
    assert validated.url == "https://cipherforge.example.com"
    link = build_share_url(
        "https://cipherforge.example.com/", SAMPLE_TOKEN, environment="production"
    )
    assert link == f"https://cipherforge.example.com/share/{SAMPLE_TOKEN}"
    assert "//share/" not in link


def test_unit_03_valid_https_url_preserves_subpath() -> None:
    validated = validate_public_app_url(
        "https://example.com/cipherforge/", environment="production"
    )
    assert validated.url == "https://example.com/cipherforge"
    assert validated.host == "example.com"
    assert validated.scope == "public_https"
    assert (
        build_share_url(validated.url, SAMPLE_TOKEN, environment="production")
        == f"https://example.com/cipherforge/share/{SAMPLE_TOKEN}"
    )


def test_unit_04_valid_https_url_preserves_non_default_port_and_normalizes_default_port() -> None:
    custom = validate_public_app_url(
        "https://cipherforge.example.com:8443", environment="production"
    )
    assert custom.url == "https://cipherforge.example.com:8443"
    assert custom.host == "cipherforge.example.com:8443"
    assert (
        build_share_url(custom.url, SAMPLE_TOKEN, environment="production")
        == f"https://cipherforge.example.com:8443/share/{SAMPLE_TOKEN}"
    )

    default_https = validate_public_app_url(
        "https://cipherforge.example.com:443/", environment="production"
    )
    assert default_https.url == "https://cipherforge.example.com"
    assert default_https.host == "cipherforge.example.com"

    default_http = validate_public_app_url("http://192.168.1.25:80/", environment="development")
    assert default_http.url == "http://192.168.1.25"
    assert default_http.host == "192.168.1.25"


def test_unit_05_valid_lan_ip_url_allowed_in_non_production() -> None:
    for env in ("development", "test"):
        validated = validate_public_app_url("http://192.168.1.25:5173", environment=env)
        assert validated.url == "http://192.168.1.25:5173"
        assert validated.host == "192.168.1.25:5173"
        assert validated.scope == "lan"
        assert (
            build_share_url(validated.url, SAMPLE_TOKEN, environment=env)
            == f"http://192.168.1.25:5173/share/{SAMPLE_TOKEN}"
        )


def test_unit_06_valid_localhost_url_allowed_in_non_production_and_classified_local() -> None:
    for raw in ("http://127.0.0.1:5173", "http://localhost:5173", "http://[::1]:5173"):
        validated = validate_public_app_url(raw, environment="development")
        assert validated.scope == "local"

    unset = validate_public_app_url(None, environment="development")
    assert unset.url == DEFAULT_LOCAL_APP_URL
    assert unset.scope == "local"
    assert unset.host == "127.0.0.1:5173"


def test_unit_07_empty_or_missing_public_app_url_rejected_in_production() -> None:
    for raw in (None, "", "   "):
        with pytest.raises(PublicUrlError, match="ENVIRONMENT=production"):
            validate_public_app_url(raw, environment="production")

    with pytest.raises(ConfigurationError, match="PUBLIC_APP_URL"):
        load_settings(**_prod_settings_kwargs(public_app_url=None))


def test_unit_08_localhost_rejected_in_production() -> None:
    for raw in ("https://localhost", "https://localhost:5173", "https://sub.localhost"):
        with pytest.raises(PublicUrlError, match="localhost or loopback"):
            validate_public_app_url(raw, environment="production")


def test_unit_09_loopback_ipv4_rejected_in_production() -> None:
    for raw in ("https://127.0.0.1", "https://127.0.0.1:5173", "https://127.0.1.1"):
        with pytest.raises(PublicUrlError, match="localhost or loopback"):
            validate_public_app_url(raw, environment="production")


def test_unit_10_loopback_ipv6_rejected_in_production() -> None:
    with pytest.raises(PublicUrlError, match="localhost or loopback"):
        validate_public_app_url("https://[::1]:8443", environment="production")


@pytest.mark.parametrize("env", ["development", "test", "production"])
@pytest.mark.parametrize("raw", ["http://0.0.0.0:5173", "https://0.0.0.0", "http://[::]:5173"])
def test_unit_11_wildcard_bind_address_rejected_in_every_environment(env: str, raw: str) -> None:
    with pytest.raises(PublicUrlError, match=r"0\.0\.0\.0 or ::"):
        validate_public_app_url(raw, environment=env)


@pytest.mark.parametrize(
    "raw",
    [
        "https://10.0.0.5",
        "https://172.16.0.10:8443",
        "https://192.168.1.25",
        "https://169.254.10.20",
        "https://100.64.0.1",
        "https://[fd00::1]",
        "https://cipherforge.local",
        "https://cipherforge.internal",
        "https://backend",
    ],
)
def test_unit_12_private_lan_and_internal_hosts_rejected_in_production(raw: str) -> None:
    with pytest.raises(PublicUrlError, match="private, LAN, or internal"):
        validate_public_app_url(raw, environment="production")


def test_unit_13_plain_http_rejected_in_production() -> None:
    with pytest.raises(PublicUrlError, match="must use https://"):
        validate_public_app_url("http://cipherforge.example.com", environment="production")


def test_unit_14_missing_scheme_rejected() -> None:
    for env in ("development", "production"):
        with pytest.raises(PublicUrlError, match="http:// or https://"):
            validate_public_app_url("cipherforge.example.com", environment=env)


@pytest.mark.parametrize(
    "raw",
    [
        "javascript:alert(1)",
        "ftp://cipherforge.example.com",
        "file:///etc/passwd",
        "data:text/html,hi",
    ],
)
def test_unit_15_invalid_schemes_rejected(raw: str) -> None:
    with pytest.raises(PublicUrlError, match="http:// or https://"):
        validate_public_app_url(raw, environment="development")


def test_unit_16_embedded_credentials_rejected_without_echoing_secret() -> None:
    secret = "SuperSecretPass999!"
    with pytest.raises(PublicUrlError, match="embedded credentials") as exc_info:
        validate_public_app_url(
            f"https://alice:{secret}@cipherforge.example.com", environment="production"
        )
    assert secret not in str(exc_info.value)


def test_unit_17_query_string_rejected() -> None:
    with pytest.raises(PublicUrlError, match="query string"):
        validate_public_app_url("https://cipherforge.example.com?next=/x", environment="production")


def test_unit_18_fragment_rejected() -> None:
    with pytest.raises(PublicUrlError, match="fragment"):
        validate_public_app_url("https://cipherforge.example.com#section", environment="production")


@pytest.mark.parametrize(
    "raw",
    [
        "https://bad host.example.com",
        "https://:443",
        "https://cipherforge.example.com:99999",
        "https://cipherforge.example.com/../etc",
        "https://cipherforge.example.com\\evil",
        "https://cipherforge.example.com\nX-Injected: 1",
    ],
)
def test_unit_19_malformed_or_whitespace_urls_rejected(raw: str) -> None:
    with pytest.raises(PublicUrlError):
        validate_public_app_url(raw, environment="development")


def test_unit_20_token_encoding_and_path_traversal_safety() -> None:
    assert validate_share_token(SAMPLE_TOKEN) == SAMPLE_TOKEN
    assert build_share_path(SAMPLE_TOKEN) == f"/share/{SAMPLE_TOKEN}"
    assert build_share_path("tok+with=chars:1") == "/share/tok%2Bwith%3Dchars%3A1"

    for bad_token in (
        "",
        "   ",
        ".",
        "..",
        "../secret",
        "abc/def",
        "abc\\def",
        "abc?x=1",
        "abc#frag",
        "abc def",
        "abc\ndef",
    ):
        with pytest.raises(InvalidShareTokenError):
            build_share_path(bad_token)


def test_unit_auxiliary_url_and_cors_validators() -> None:
    validated_api = validate_public_api_url(
        "https://api.cipherforge.example.com/", environment="production"
    )
    assert validated_api is not None
    assert validated_api.url == "https://api.cipherforge.example.com"
    with pytest.raises(PublicUrlError, match="must use https://"):
        validate_public_api_url("http://api.cipherforge.example.com", environment="production")

    internal = validate_internal_api_url("http://backend:8000/")
    assert internal is not None and internal.url == "http://backend:8000"
    with pytest.raises(PublicUrlError, match=r"0\.0\.0\.0 or ::"):
        validate_internal_api_url("http://0.0.0.0:8000")

    assert (
        validate_cors_origin("https://cipherforge.example.com/", environment="production")
        == "https://cipherforge.example.com"
    )
    with pytest.raises(PublicUrlError, match="localhost or loopback"):
        validate_cors_origin("https://localhost:5173", environment="production")
    with pytest.raises(PublicUrlError, match="must not include a path"):
        validate_cors_origin("https://cipherforge.example.com/subpath", environment="production")

    assert classify_public_url("http://127.0.0.1:5173") == "local"
    assert classify_public_url("http://192.168.1.50:5173") == "lan"
    assert classify_public_url("https://cipherforge.example.com") == "public_https"

    # Settings production startup accepts valid public HTTPS URL and rejects bad CORS/API URL.
    prod = load_settings(
        **_prod_settings_kwargs(
            cors_origins="https://cipherforge.example.com",
            public_api_url="https://api.cipherforge.example.com/",
            internal_api_url="http://backend:8000",
        )
    )
    assert prod.public_app_url == "https://cipherforge.example.com"
    assert prod.public_api_url == "https://api.cipherforge.example.com"
    assert prod.internal_api_url == "http://backend:8000"
    assert prod.cors_origins == ["https://cipherforge.example.com"]

    with pytest.raises(ConfigurationError, match="CORS_ORIGINS"):
        load_settings(**_prod_settings_kwargs(cors_origins="http://localhost:5173"))


# ================================================================================================
# 2. BACKEND INTEGRATION TESTS (12 scenarios)
# ================================================================================================


@pytest.fixture
def make_api(
    make_settings: Callable[..., Settings],
    entra_validator: Any,
    tokens: TokenFactory,
    db_url: str,
    tmp_path: Path,
) -> Iterator[ApiFactory]:
    yield from api_factory(make_settings, entra_validator, tokens, db_url, tmp_path)


def test_integration_01_share_creation_uses_configured_public_app_url(
    make_api: ApiFactory,
) -> None:
    api = make_api(public_app_url="https://cipherforge.example.com/")
    status = api.request("GET", "/files/status")
    assert status.status_code == 200
    status_body = status.json()
    assert status_body["public_app_url"] == "https://cipherforge.example.com"
    assert status_body["share_url_scope"] == "public_https"
    assert status_body["share_url_host"] == "cipherforge.example.com"
    assert status_body["share_creation_blocked_reason"] is None

    file_id = api.new_file()
    created = api.share(file_id, expires_in_hours=24, max_downloads=3)
    assert created.status_code == 201
    body = created.json()
    assert body["url"] == f"https://cipherforge.example.com/share/{body['token']}"
    assert body["path"] == f"/share/{body['token']}"
    assert body["reachability"] == "public_https"
    assert body["host"] == "cipherforge.example.com"


def test_integration_02_host_and_forwarded_host_headers_cannot_poison_share_links(
    make_api: ApiFactory,
) -> None:
    api = make_api(public_app_url="https://cipherforge.example.com/portal/")
    file_id = api.new_file()

    response = api.request(
        "POST",
        f"/files/{file_id}/shares",
        headers={
            "Host": "evil.attacker.example",
            "X-Forwarded-Host": "phish.attacker.example:8443",
            "X-Forwarded-Proto": "http",
            "Forwarded": "for=203.0.113.5;host=spoof.attacker.example;proto=http",
        },
        json={"expires_in_hours": 12, "max_downloads": 2},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["url"] == f"https://cipherforge.example.com/portal/share/{body['token']}"
    assert body["host"] == "cipherforge.example.com"
    assert body["reachability"] == "public_https"
    for poisoned in ("attacker.example", "evil.", "phish.", "spoof."):
        assert poisoned not in body["url"]


def test_integration_03_internal_api_url_never_leaks_into_share_links_or_status(
    make_api: ApiFactory,
) -> None:
    api = make_api(
        public_app_url="https://cipherforge.example.com",
        internal_api_url="http://backend:8000",
    )
    status = api.request("GET", "/files/status").json()
    assert "backend:8000" not in str(status)
    assert status["public_app_url"] == "https://cipherforge.example.com"

    file_id = api.new_file()
    body = api.share(file_id).json()
    assert body["url"].startswith("https://cipherforge.example.com/share/")
    assert "backend:8000" not in body["url"]
    assert "127.0.0.1" not in body["url"]


def test_integration_04_share_creation_reports_canonical_metadata_across_scopes(
    make_api: ApiFactory,
) -> None:
    lan_api = make_api(public_app_url="http://192.168.1.25:5173")
    lan_file = lan_api.new_file()
    lan_body = lan_api.share(lan_file).json()
    assert lan_body["url"] == f"http://192.168.1.25:5173/share/{lan_body['token']}"
    assert lan_body["reachability"] == "lan"
    assert lan_body["host"] == "192.168.1.25:5173"

    local_api = make_api(public_app_url=None)
    local_file = local_api.new_file()
    local_body = local_api.share(local_file).json()
    assert local_body["url"] == f"http://127.0.0.1:5173/share/{local_body['token']}"
    assert local_body["reachability"] == "local"
    assert local_body["host"] == "127.0.0.1:5173"


def test_integration_05_production_fails_closed_at_startup_and_service_layer(
    make_api: ApiFactory,
) -> None:
    # Startup guard blocks production boot with missing/local/http PUBLIC_APP_URL.
    for bad in (
        None,
        "http://127.0.0.1:5173",
        "http://cipherforge.example.com",
        "https://10.0.0.5",
    ):
        with pytest.raises(ConfigurationError, match="PUBLIC_APP_URL"):
            load_settings(**_prod_settings_kwargs(public_app_url=bad))

    # Defense-in-depth: even if settings were mutated post-startup in production, service refuses
    # to emit an invalid share link and reports the block on /files/status.
    api = make_api(public_app_url="https://cipherforge.example.com")
    file_id = api.new_file()
    object.__setattr__(api.service._settings, "environment", "production")
    object.__setattr__(api.service._settings, "public_app_url", "http://127.0.0.1:5173")

    status = api.request("GET", "/files/status")
    assert status.status_code == 200
    assert status.json()["public_app_url"] is None
    assert status.json()["share_url_scope"] is None
    assert "PUBLIC_APP_URL" in status.json()["share_creation_blocked_reason"]

    refused = api.share(file_id)
    assert_error(refused, 503, "share_url_misconfigured")


def test_integration_06_recipient_metadata_and_password_download_preserve_sha256(
    make_api: ApiFactory,
) -> None:
    api = make_api(public_app_url="https://cipherforge.example.com")
    payload = b"CipherForge production-style encrypted file content\x00\xff\n" * 64
    expected_sha = hashlib.sha256(payload).hexdigest()

    file_id = api.new_file(payload, name="incident-report.bin")
    created = api.share(file_id, max_downloads=2, password=PASSWORD).json()
    token = created["token"]
    assert created["url"] == f"https://cipherforge.example.com/share/{token}"

    info = api.info(token)
    assert info.status_code == 200
    assert info.json()["password_required"] is True
    assert info.json()["file_name"] is None
    assert info.json()["downloads_remaining"] == 2

    downloaded = api.fetch_with(token, PASSWORD)
    assert downloaded.status_code == 200
    assert hashlib.sha256(downloaded.content).hexdigest() == expected_sha
    assert "incident-report.bin" in downloaded.headers["content-disposition"]


def test_integration_07_wrong_password_rejected_and_locked_out(make_api: ApiFactory) -> None:
    api = make_api(
        public_app_url="https://cipherforge.example.com",
        share_password_attempt_limit=2,
    )
    link = api.new_link(password=PASSWORD)

    first = api.fetch_with(link.token, WRONG_PASSWORD)
    assert_error(first, 403, "invalid_password")

    second = api.fetch_with(link.token, WRONG_PASSWORD)
    assert_error(second, 403, "invalid_password")

    locked = api.fetch_with(link.token, PASSWORD)
    assert_error(locked, 429, "too_many_attempts")


def test_integration_08_expired_share_link_rejected(make_api: ApiFactory) -> None:
    api = make_api(public_app_url="https://cipherforge.example.com")
    link = api.new_link(expires_in_hours=1)
    api.clock.advance(hours=2)

    assert_error(api.info(link.token), 410, "share_expired")
    assert_error(api.fetch(link.token), 410, "share_expired")


def test_integration_09_revoked_share_link_rejected(make_api: ApiFactory) -> None:
    api = make_api(public_app_url="https://cipherforge.example.com")
    link = api.new_link()

    revoked = api.revoke(link)
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"

    assert_error(api.info(link.token), 410, "share_revoked")
    assert_error(api.fetch(link.token), 410, "share_revoked")


def test_integration_10_max_downloads_limit_enforced(make_api: ApiFactory) -> None:
    api = make_api(public_app_url="https://cipherforge.example.com")
    link = api.new_link(max_downloads=1)

    first = api.fetch(link.token)
    assert first.status_code == 200
    assert first.content == CONTENT

    assert_error(api.info(link.token), 410, "share_limit_reached")
    assert_error(api.fetch(link.token), 410, "share_limit_reached")


def test_integration_11_raw_share_token_never_appears_in_structured_logs(
    make_api: ApiFactory,
) -> None:
    api = make_api(public_app_url="https://cipherforge.example.com")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        link = api.new_link(password=PASSWORD)
        assert api.info(link.token).status_code == 200
        assert api.fetch_with(link.token, WRONG_PASSWORD).status_code == 403
        assert api.fetch_with(link.token, PASSWORD).status_code == 200
        # Even if a developer accidentally logs a share URL directly, JsonFormatter scrubs it.
        logging.getLogger("cipherforge.test").info(
            "debug link https://cipherforge.example.com/share/%s and /api/v1/shares/%s/download",
            link.token,
            link.token,
        )
    finally:
        root.removeHandler(handler)

    logged = stream.getvalue()
    assert link.token not in logged
    assert PASSWORD not in logged
    assert "[redacted]" in logged or "[REDACTED]" in logged
    assert link.token not in redact(f"https://cipherforge.example.com/share/{link.token}")


def test_integration_12_security_headers_and_conditional_hsts(
    make_api: ApiFactory, make_settings: Callable[..., Settings]
) -> None:
    api = make_api(public_app_url="https://cipherforge.example.com")
    link = api.new_link()

    for response in (api.info(link.token), api.fetch(link.token)):
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["cache-control"] == "no-store"
        # Non-production plain HTTP must NOT emit HSTS.
        assert "strict-transport-security" not in response.headers

    # Production HTTPS emits HSTS; production plain HTTP does not.
    prod_settings = make_settings(
        environment="production",
        auth_mode="entra",
        entra_tenant_id=GUID_A,
        entra_client_id=GUID_B,
        database_url=PG_URL,
        public_app_url="https://cipherforge.example.com",
    )
    app = create_app(prod_settings)
    with TestClient(app, base_url="https://cipherforge.example.com") as https_client:
        res = https_client.get("/health")
        assert res.status_code == 200
        assert res.headers["strict-transport-security"] == "max-age=63072000; includeSubDomains"
    with TestClient(app, base_url="http://cipherforge.example.com") as http_client:
        res = http_client.get("/health")
        assert res.status_code == 200
        assert "strict-transport-security" not in res.headers
