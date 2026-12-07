import mcp_transact


def test_package_version() -> None:
    assert mcp_transact.__version__ == "0.1.0"
