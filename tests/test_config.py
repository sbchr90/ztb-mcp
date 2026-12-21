import pytest

from ztb_mcp.config import Settings


@pytest.mark.parametrize("raw", ['"test-key"', "'test-key'", '  "test-key" ', "test-key"])
def test_quoted_values_are_unwrapped(raw):
    # `docker run --env-file` keeps the quotes of KEY="value"; a quoted key would get a 401.
    s = Settings(api_url='"https://ztb.test/"', api_key=raw, _env_file=None)
    assert s.api_key.get_secret_value() == "test-key"
    assert s.api_url == "https://ztb.test"


def test_unbalanced_quotes_are_kept():
    s = Settings(api_url="https://ztb.test", api_key='"test-key', _env_file=None)
    assert s.api_key.get_secret_value() == '"test-key'
