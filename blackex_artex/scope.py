"""Helpers for binding proof traffic to the target of an engagement."""
from __future__ import annotations

from urllib.parse import urlsplit


def host_from_target(target: str) -> str:
    """Normalize a host or URL to the host component used by RoE checks."""
    parsed = urlsplit(target if "://" in target else f"//{target}")
    return (parsed.hostname or "").lower().rstrip(".")


def host_belongs_to_target(host: str, target: str) -> bool:
    """Accept the target host and its subdomains, never sibling domains."""
    target_host = host_from_target(target)
    proof_host = host.lower().rstrip(".")
    return bool(target_host and (
        proof_host == target_host or proof_host.endswith("." + target_host)))
