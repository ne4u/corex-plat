"""Shared Valkey key namespaces for MCP gateway state.

The Rust gateway isolates its runtime state under ``mcp:gw:``. Backend code
reads the Rust namespace first and keeps legacy ``mcp:`` compatibility during
the migration window; backend-initiated catalog writes are mirrored to both.
"""

MCP_GW_CATALOG_PREFIX = "mcp:gw:catalog:"
MCP_LEGACY_CATALOG_PREFIX = "mcp:catalog:"
MCP_CATALOG_PREFIXES = (MCP_GW_CATALOG_PREFIX, MCP_LEGACY_CATALOG_PREFIX)


def catalog_keys(server_id: int) -> list[str]:
    """Return Rust-first catalog keys for one MCP server."""
    return [f"{prefix}{server_id}" for prefix in MCP_CATALOG_PREFIXES]
