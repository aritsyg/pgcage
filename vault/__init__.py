"""UNCOMMITTABLE Public-Heist Vault (`vault/`, strictly outside the `pgcage` PyPI wheel).

Proves live on PostgreSQL 18.7 that publishing a database's write password cannot let any
untrusted visitor commit a single unauthorized cent: every write hits real PostgreSQL
triggers and dies at COMMIT with SQLSTATE 25P99 (PHANTOM_UNCOMMITTABLE) plus an
HMAC-authenticated logical WAL Kill Receipt.
"""
from __future__ import annotations

__all__ = ["VAULT_GENESIS_CENTS", "VAULT_PUBLIC_PASSWORD", "VAULT_PUBLIC_USER"]

VAULT_GENESIS_CENTS = 100_000_000  # $1,000,000.00 exact conservation total
VAULT_PUBLIC_USER = "heist"
VAULT_PUBLIC_PASSWORD = "uncommittable"
