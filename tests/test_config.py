import os
import sys

import pytest

from ztb_mcp.config import ConfigFileError, Settings, load_settings


@pytest.mark.parametrize("raw", ['"test-key"', "'test-key'", '  "test-key" ', "test-key"])
def test_quoted_values_are_unwrapped(raw):
    # `docker run --env-file` keeps the quotes of KEY="value"; a quoted key would get a 401.
    s = Settings(api_url='"https://ztb.test/"', api_key=raw, _env_file=None)
    assert s.api_key.get_secret_value() == "test-key"
    assert s.api_url == "https://ztb.test"


def test_unbalanced_quotes_are_kept():
    s = Settings(api_url="https://ztb.test", api_key='"test-key', _env_file=None)
    assert s.api_key.get_secret_value() == '"test-key'


# ---- env file selection (--env-file / ZTB_ENV_FILE / ./.env) --------------------------------------

ENV_VARS = ("ZTB_API_URL", "ZTB_API_KEY", "ZTB_TIMEOUT", "ZTB_VERIFY_TLS", "ZTB_CA_BUNDLE", "ZTB_ENV_FILE")


@pytest.fixture
def clean_env(monkeypatch, tmp_path):
    """No ZTB_* variables, and an empty working directory (so no ./.env)."""
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    return cwd


def env_file(path, url="https://from-file.test", key="test-key"):
    path.write_text(f"ZTB_API_URL={url}\nZTB_API_KEY={key}\n")
    return path


def test_default_reads_dotenv_in_working_directory(clean_env):
    env_file(clean_env / ".env", url="https://cwd.test")
    assert load_settings().api_url == "https://cwd.test"


def test_cli_env_file_is_used(clean_env, tmp_path):
    env_file(clean_env / ".env", url="https://cwd.test")
    path = env_file(tmp_path / "ztb.env")
    s = load_settings(str(path))
    assert s.api_url == "https://from-file.test"
    assert s.api_key.get_secret_value() == "test-key"


def test_ztb_env_file_variable_is_used(clean_env, tmp_path, monkeypatch):
    monkeypatch.setenv("ZTB_ENV_FILE", str(env_file(tmp_path / "ztb.env")))
    assert load_settings().api_url == "https://from-file.test"


def test_cli_wins_over_ztb_env_file(clean_env, tmp_path, monkeypatch):
    monkeypatch.setenv("ZTB_ENV_FILE", str(env_file(tmp_path / "a.env", url="https://a.test")))
    assert load_settings(str(env_file(tmp_path / "b.env", url="https://b.test"))).api_url == "https://b.test"


def test_process_environment_still_wins_over_the_file(clean_env, tmp_path, monkeypatch):
    monkeypatch.setenv("ZTB_API_URL", "https://process.test")
    assert load_settings(str(env_file(tmp_path / "ztb.env"))).api_url == "https://process.test"


def test_env_file_path_expands_home(clean_env, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    env_file(tmp_path / "ztb.env")
    assert load_settings("~/ztb.env").api_url == "https://from-file.test"


def test_missing_explicit_env_file_is_an_error(clean_env, tmp_path):
    env_file(clean_env / ".env")  # no silent fallback to ./.env
    with pytest.raises(ConfigFileError, match="env file not found: .*nope.env"):
        load_settings(str(tmp_path / "nope.env"))


def test_env_file_that_is_a_directory_is_an_error(clean_env, tmp_path):
    with pytest.raises(ConfigFileError, match="not a regular file"):
        load_settings(str(tmp_path))


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX permissions, non-root")
def test_unreadable_env_file_is_an_error_without_its_content(clean_env, tmp_path):
    path = env_file(tmp_path / "ztb.env", key="secret-value-123")
    path.chmod(0)
    try:
        with pytest.raises(ConfigFileError) as exc:
            load_settings(str(path))
    finally:
        path.chmod(0o600)
    assert "not readable" in str(exc.value) and "secret-value-123" not in str(exc.value)


def run_main(monkeypatch, *argv):
    from ztb_mcp import server

    monkeypatch.setattr(sys, "argv", ["ztb-mcp", *argv])
    monkeypatch.setattr(server, "build_server", lambda *a, **k: pytest.fail("must not start"))
    with pytest.raises(SystemExit) as exc:
        server.main()
    return str(exc.value.code)


def test_main_reports_a_missing_env_file(clean_env, tmp_path, monkeypatch):
    message = run_main(monkeypatch, "--env-file", str(tmp_path / "nope.env"))
    assert message.startswith("ztb-mcp: env file not found:") and "nope.env" in message


def test_main_reports_invalid_settings_without_values(clean_env, tmp_path, monkeypatch):
    path = env_file(tmp_path / "ztb.env", url="ftp://bad.test", key="secret-value-123")
    message = run_main(monkeypatch, "--env-file", str(path))
    assert "ZTB_API_URL" in message and f"env file {path}" in message
    assert "secret-value-123" not in message and "ftp://bad.test" not in message
