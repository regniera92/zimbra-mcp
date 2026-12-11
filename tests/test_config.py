"""Tests for ZimbraConfig."""

from pathlib import Path
from unittest.mock import patch

import pytest

from zimbra_mcp.config import ZimbraConfig


class TestZimbraConfig:
    @patch("zimbra_mcp.config.load_dotenv")
    def test_from_env_success(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u@test.com")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "pw")
        monkeypatch.setenv("ZIMBRA_TIMEOUT", "60")

        cfg = ZimbraConfig.from_env()

        assert cfg.url == "https://z.test/service/soap"
        assert cfg.user == "u@test.com"
        assert cfg.password == "pw"
        assert cfg.timeout == 60

    @patch("zimbra_mcp.config.load_dotenv")
    def test_from_env_default_timeout(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u@test.com")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "pw")
        monkeypatch.delenv("ZIMBRA_TIMEOUT", raising=False)

        cfg = ZimbraConfig.from_env()
        assert cfg.timeout == 30

    @patch("zimbra_mcp.config.load_dotenv")
    def test_from_env_missing_url(self, _mock_dotenv, monkeypatch):
        monkeypatch.delenv("ZIMBRA_URL", raising=False)
        monkeypatch.setenv("ZIMBRA_USER", "u@test.com")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "pw")

        with pytest.raises(ValueError, match="ZIMBRA_URL"):
            ZimbraConfig.from_env()

    @patch("zimbra_mcp.config.load_dotenv")
    def test_from_env_missing_user(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.delenv("ZIMBRA_USER", raising=False)
        monkeypatch.setenv("ZIMBRA_PASSWORD", "pw")

        with pytest.raises(ValueError, match="ZIMBRA_USER"):
            ZimbraConfig.from_env()

    @patch("zimbra_mcp.config.load_dotenv")
    def test_from_env_missing_password(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u@test.com")
        monkeypatch.delenv("ZIMBRA_PASSWORD", raising=False)

        with pytest.raises(ValueError, match="ZIMBRA_PASSWORD"):
            ZimbraConfig.from_env()

    def test_direct_construction(self):
        cfg = ZimbraConfig(url="https://z.test", user="u", password="p")
        assert cfg.timeout == 30
        assert cfg.enable_send is False

    @patch("zimbra_mcp.config.load_dotenv")
    def test_enable_send_true(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u@test.com")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "pw")
        monkeypatch.setenv("ZIMBRA_ENABLE_SEND", "true")

        cfg = ZimbraConfig.from_env()
        assert cfg.enable_send is True

    @patch("zimbra_mcp.config.load_dotenv")
    def test_enable_send_yes(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u@test.com")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "pw")
        monkeypatch.setenv("ZIMBRA_ENABLE_SEND", "yes")

        cfg = ZimbraConfig.from_env()
        assert cfg.enable_send is True

    @patch("zimbra_mcp.config.load_dotenv")
    def test_enable_send_1(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u@test.com")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "pw")
        monkeypatch.setenv("ZIMBRA_ENABLE_SEND", "1")

        cfg = ZimbraConfig.from_env()
        assert cfg.enable_send is True

    @patch("zimbra_mcp.config.load_dotenv")
    def test_enable_send_default_false(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u@test.com")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "pw")
        monkeypatch.delenv("ZIMBRA_ENABLE_SEND", raising=False)

        cfg = ZimbraConfig.from_env()
        assert cfg.enable_send is False


class TestConfigSecurity:
    def test_plain_http_refused(self):
        with pytest.raises(ValueError, match="HTTP"):
            ZimbraConfig(url="http://z.test/service/soap", user="u", password="p")

    def test_plain_http_opt_in(self):
        cfg = ZimbraConfig(url="http://z.test/service/soap", user="u", password="p", allow_insecure_http=True)
        assert cfg.base_url == "http://z.test"

    def test_invalid_scheme_refused(self):
        with pytest.raises(ValueError):
            ZimbraConfig(url="file:///etc/passwd", user="u", password="p")

    def test_password_not_in_repr(self):
        cfg = ZimbraConfig(url="https://z.test/service/soap", user="u", password="hunter2")
        assert "hunter2" not in repr(cfg)

    def test_base_url(self):
        cfg = ZimbraConfig(url="https://z.test:8443/service/soap/", user="u", password="p")
        assert cfg.base_url == "https://z.test:8443"

    def test_safe_defaults(self):
        cfg = ZimbraConfig(url="https://z.test/service/soap", user="u", password="p")
        assert cfg.enable_hard_delete is False
        assert cfg.download_dir is None
        assert cfg.max_attachment_bytes == 50 * 1024 * 1024

    @patch("zimbra_mcp.config.load_dotenv")
    def test_from_env_security_options(self, _mock_dotenv, monkeypatch, tmp_path):
        monkeypatch.setenv("ZIMBRA_URL", "http://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "p")
        monkeypatch.setenv("ZIMBRA_ALLOW_INSECURE_HTTP", "true")
        monkeypatch.setenv("ZIMBRA_ENABLE_HARD_DELETE", "true")
        monkeypatch.setenv("ZIMBRA_DOWNLOAD_DIR", str(tmp_path))
        monkeypatch.setenv("ZIMBRA_MAX_ATTACHMENT_MB", "5")

        cfg = ZimbraConfig.from_env()
        assert cfg.allow_insecure_http is True
        assert cfg.enable_hard_delete is True
        assert cfg.download_dir == tmp_path.resolve()
        assert cfg.max_attachment_bytes == 5 * 1024 * 1024

    @patch("zimbra_mcp.config.load_dotenv")
    def test_invalid_timeout(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "p")
        monkeypatch.setenv("ZIMBRA_TIMEOUT", "abc")
        with pytest.raises(ValueError, match="ZIMBRA_TIMEOUT"):
            ZimbraConfig.from_env()


class TestMultiUserConfig:
    @patch("zimbra_mcp.config.load_dotenv")
    def test_multi_user_without_credentials(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_MULTI_USER", "true")
        monkeypatch.setenv("ZIMBRA_PUBLIC_URL", "https://mcp.test")
        monkeypatch.delenv("ZIMBRA_USER", raising=False)
        monkeypatch.delenv("ZIMBRA_PASSWORD", raising=False)
        monkeypatch.delenv("ZIMBRA_STATE_DIR", raising=False)

        cfg = ZimbraConfig.from_env()

        assert cfg.multi_user is True
        assert cfg.user == ""
        assert cfg.password == ""
        assert cfg.public_url == "https://mcp.test"
        assert cfg.host == "127.0.0.1"
        assert cfg.port == 8000
        assert cfg.state_dir == (Path.home() / ".local" / "share" / "zimbra-mcp").resolve()
        assert cfg.store_passwords is True
        assert cfg.access_token_ttl == 3600

    @patch("zimbra_mcp.config.load_dotenv")
    def test_multi_user_env_overrides(self, _mock_dotenv, monkeypatch, tmp_path):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_MULTI_USER", "true")
        monkeypatch.setenv("ZIMBRA_PUBLIC_URL", "https://mcp.test/")
        monkeypatch.setenv("ZIMBRA_HOST", "0.0.0.0")
        monkeypatch.setenv("ZIMBRA_PORT", "9000")
        monkeypatch.setenv("ZIMBRA_STATE_DIR", str(tmp_path))
        monkeypatch.setenv("ZIMBRA_STORE_PASSWORDS", "false")
        monkeypatch.setenv("ZIMBRA_ACCESS_TOKEN_TTL", "600")

        cfg = ZimbraConfig.from_env()

        assert cfg.public_url == "https://mcp.test"
        assert cfg.host == "0.0.0.0"
        assert cfg.port == 9000
        assert cfg.state_dir == tmp_path.resolve()
        assert cfg.store_passwords is False
        assert cfg.access_token_ttl == 600

    @patch("zimbra_mcp.config.load_dotenv")
    def test_single_user_still_requires_credentials(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.delenv("ZIMBRA_MULTI_USER", raising=False)
        monkeypatch.delenv("ZIMBRA_USER", raising=False)
        monkeypatch.delenv("ZIMBRA_PASSWORD", raising=False)

        with pytest.raises(ValueError, match="ZIMBRA_USER"):
            ZimbraConfig.from_env()

    def test_multi_user_requires_public_url(self):
        with pytest.raises(ValueError, match="ZIMBRA_PUBLIC_URL"):
            ZimbraConfig(url="https://z.test/service/soap", user="", password="", multi_user=True)

    def test_multi_user_public_url_http_refused_on_remote_host(self):
        with pytest.raises(ValueError, match="plain HTTP"):
            ZimbraConfig(
                url="https://z.test/service/soap", user="", password="",
                multi_user=True, public_url="http://mcp.test",
            )

    def test_multi_user_public_url_http_allowed_on_localhost(self):
        cfg = ZimbraConfig(
            url="https://z.test/service/soap", user="", password="",
            multi_user=True, public_url="http://localhost:8000",
        )
        assert cfg.public_url == "http://localhost:8000"

    def test_multi_user_invalid_port(self):
        with pytest.raises(ValueError, match="ZIMBRA_PORT"):
            ZimbraConfig(
                url="https://z.test/service/soap", user="", password="",
                multi_user=True, public_url="https://mcp.test", port=99999,
            )


class TestAllowedOriginsHosts:
    @patch("zimbra_mcp.config.load_dotenv")
    def test_from_env_parses_comma_separated_lists(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "p")
        monkeypatch.setenv("ZIMBRA_ALLOWED_ORIGINS", "https://owui.test, http://10.0.0.5:3000")
        monkeypatch.setenv("ZIMBRA_ALLOWED_HOSTS", "mcp.test, 10.0.0.5:8000")

        cfg = ZimbraConfig.from_env()

        assert cfg.allowed_origins == ["https://owui.test", "http://10.0.0.5:3000"]
        assert cfg.allowed_hosts == ["mcp.test", "10.0.0.5:8000"]

    @patch("zimbra_mcp.config.load_dotenv")
    def test_from_env_unset_lists_stay_empty(self, _mock_dotenv, monkeypatch):
        monkeypatch.setenv("ZIMBRA_URL", "https://z.test/service/soap")
        monkeypatch.setenv("ZIMBRA_USER", "u")
        monkeypatch.setenv("ZIMBRA_PASSWORD", "p")
        monkeypatch.delenv("ZIMBRA_ALLOWED_ORIGINS", raising=False)
        monkeypatch.delenv("ZIMBRA_ALLOWED_HOSTS", raising=False)

        cfg = ZimbraConfig.from_env()

        assert cfg.allowed_origins == []
        assert cfg.allowed_hosts == []

    def test_origin_without_scheme_refused(self):
        with pytest.raises(ValueError, match="ZIMBRA_ALLOWED_ORIGINS"):
            ZimbraConfig(url="https://z.test", user="u", password="p", allowed_origins=["mcp.test"])

    def test_origin_wrong_scheme_refused(self):
        with pytest.raises(ValueError, match="ZIMBRA_ALLOWED_ORIGINS"):
            ZimbraConfig(url="https://z.test", user="u", password="p", allowed_origins=["ftp://mcp.test"])

    def test_origin_with_port_wildcard_accepted(self):
        cfg = ZimbraConfig(
            url="https://z.test", user="u", password="p", allowed_origins=["http://mcp.test:*"],
        )
        assert cfg.allowed_origins == ["http://mcp.test:*"]

    def test_host_with_scheme_refused(self):
        with pytest.raises(ValueError, match="ZIMBRA_ALLOWED_HOSTS"):
            ZimbraConfig(url="https://z.test", user="u", password="p", allowed_hosts=["https://mcp.test"])

    def test_host_with_path_refused(self):
        with pytest.raises(ValueError, match="ZIMBRA_ALLOWED_HOSTS"):
            ZimbraConfig(url="https://z.test", user="u", password="p", allowed_hosts=["mcp.test/mcp"])

    def test_multi_user_defaults_derived_from_public_url(self):
        cfg = ZimbraConfig(
            url="https://z.test/service/soap", user="", password="",
            multi_user=True, public_url="https://mcp.test",
        )
        assert "mcp.test" in cfg.allowed_hosts
        assert "mcp.test:*" in cfg.allowed_hosts
        assert "localhost:*" in cfg.allowed_hosts
        assert "https://mcp.test" in cfg.allowed_origins
        assert "http://localhost:*" in cfg.allowed_origins

    def test_multi_user_defaults_with_public_port(self):
        cfg = ZimbraConfig(
            url="https://z.test/service/soap", user="", password="",
            multi_user=True, public_url="http://localhost:8000",
        )
        assert "localhost:8000" in cfg.allowed_hosts
        assert "localhost:*" in cfg.allowed_hosts
        assert cfg.allowed_hosts.count("localhost:*") == 1
        assert "http://localhost:8000" in cfg.allowed_origins

    def test_multi_user_explicit_lists_replace_defaults(self):
        cfg = ZimbraConfig(
            url="https://z.test/service/soap", user="", password="",
            multi_user=True, public_url="https://mcp.test",
            allowed_hosts=["edge.test"], allowed_origins=["https://owui.test"],
        )
        assert cfg.allowed_hosts == ["edge.test"]
        assert cfg.allowed_origins == ["https://owui.test"]

    def test_single_user_keeps_lists_empty(self):
        cfg = ZimbraConfig(url="https://z.test/service/soap", user="u", password="p")
        assert cfg.allowed_origins == []
        assert cfg.allowed_hosts == []
