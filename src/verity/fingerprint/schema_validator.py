"""Strict runtime validation of the JSON format for MCP Knowledge Base passports."""

from __future__ import annotations

import re
from typing import Any

from mcp_fingerprints.schema_validator import (
    PassportSchemaValidator as _BasePassportSchemaValidator,
)

__all__ = [
    "PassportSchemaValidator",
    "normalize_purl",
    "validate_fingerprint_provenance_record",
]

_PURL_TYPES = frozenset(
    {
        "pypi",
        "npm",
        "github",
        "golang",
        "go",
        "generic",
        "docker",
        "cargo",
        "maven",
        "nuget",
    }
)
_PURL_RE = re.compile(r"^pkg:(?P<type>[A-Za-z0-9.+-]+)/(?P<rest>.+)$")
_REPO_URL_RE = re.compile(r"^https://github\.com/[^/\s]+/[^/\s]+/?$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_REKOR_INDEX_RE = re.compile(r"^[0-9]+$")
_ID_RE = re.compile(r"^mcpfp-[a-z0-9-]+$")

_REGISTRIES = frozenset(
    {"mcp-registry", "glama", "smithery", "mcp-so", "pypi", "npm"}
)
_METHODS = frozenset(
    {"static-manifest", "runtime-probe", "registry-ingest", "advisory-ingest"}
)


def normalize_purl(purl: str) -> str:
    """Return a canonical PURL string, raising ``ValueError`` for malformed input."""
    if not isinstance(purl, str) or not purl.strip():
        raise ValueError(f"Invalid PURL: {purl!r}")
    match = _PURL_RE.match(purl.strip())
    if not match:
        raise ValueError(f"Invalid PURL syntax: {purl!r}")
    ptype = match.group("type").lower()
    if ptype not in _PURL_TYPES:
        raise ValueError(f"Unsupported PURL type '{ptype}' in {purl!r}")

    rest = match.group("rest")
    version: str | None = None
    idx = rest.rfind("@")
    if idx > 0:
        name = rest[:idx]
        version = rest[idx + 1 :]
    else:
        name = rest
    if not name:
        raise ValueError(f"Invalid PURL name in {purl!r}")

    if ptype == "pypi":
        name = name.lower().replace("_", "-")
    elif ptype == "npm":
        name = name.lower()
        if name.startswith("@") and not name.startswith("%40"):
            name = "%40" + name[1:]
    elif ptype == "github":
        name = name.lower()
        if version is not None:
            version = version.lower()
    else:
        name = name.lower()

    normalized = f"pkg:{ptype}/{name}"
    if version:
        normalized = f"{normalized}@{version}"
    return normalized


def _validate_sigstore(sig: dict[str, Any], errors: list[str]) -> None:
    idx = sig.get("rekor_log_index")
    if idx is not None and (
        not isinstance(idx, str) or not _REKOR_INDEX_RE.match(idx)
    ):
        errors.append(
            f"provenance.sigstore.rekor_log_index must be digits (got {idx!r})"
        )
    log_id = sig.get("rekor_log_id")
    if log_id is not None and (
        not isinstance(log_id, str) or not _HEX64_RE.match(log_id)
    ):
        errors.append(
            "provenance.sigstore.rekor_log_id must be 64 lowercase hex chars"
        )
    integrated = sig.get("integrated_time")
    if integrated is not None and (
        isinstance(integrated, bool) or not isinstance(integrated, int)
    ):
        errors.append("provenance.sigstore.integrated_time must be an integer")
    san = sig.get("certificate_san")
    if san is not None and not isinstance(san, str):
        errors.append("provenance.sigstore.certificate_san must be a string")
    issuer = sig.get("certificate_issuer")
    if issuer is not None and not isinstance(issuer, str):
        errors.append("provenance.sigstore.certificate_issuer must be a string")
    bundle = sig.get("bundle_sha256")
    if bundle is not None and (
        not isinstance(bundle, str) or not _HEX64_RE.match(bundle)
    ):
        errors.append(
            "provenance.sigstore.bundle_sha256 must be 64 lowercase hex chars"
        )


def validate_fingerprint_provenance_record(
    data: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Validate an ``MCPFingerprintRecord`` provenance document."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return False, ["record must be a JSON object"]

    rid = data.get("id")
    if not isinstance(rid, str) or not _ID_RE.match(rid):
        errors.append(f"id must match ^mcpfp-[a-z0-9-]+$ (got {rid!r})")

    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append("name must be a non-empty string")

    upstream = data.get("upstream")
    if not isinstance(upstream, dict):
        errors.append("upstream must be an object")
    else:
        repo_url = upstream.get("repo_url")
        if not isinstance(repo_url, str) or not _REPO_URL_RE.match(repo_url):
            errors.append(
                f"upstream.repo_url must be a GitHub URL (got {repo_url!r})"
            )
        purl = upstream.get("purl")
        if purl is not None:
            try:
                normalize_purl(purl)
            except ValueError as exc:
                errors.append(f"upstream.purl invalid: {exc}")
        commit_sha = upstream.get("commit_sha")
        if commit_sha is not None and (
            not isinstance(commit_sha, str) or not _SHA_RE.match(commit_sha)
        ):
            errors.append(
                "upstream.commit_sha must be 40 lowercase hex chars "
                f"(got {commit_sha!r})"
            )
        refs = upstream.get("registry_refs")
        if refs is not None:
            if not isinstance(refs, list):
                errors.append("upstream.registry_refs must be a list")
            else:
                for i, ref in enumerate(refs):
                    if not isinstance(ref, dict):
                        errors.append(
                            f"upstream.registry_refs[{i}] must be an object"
                        )
                        continue
                    if ref.get("registry") not in _REGISTRIES:
                        errors.append(
                            f"upstream.registry_refs[{i}].registry invalid: "
                            f"{ref.get('registry')!r}"
                        )
                    if not isinstance(ref.get("url"), str):
                        errors.append(
                            f"upstream.registry_refs[{i}].url must be a string"
                        )

    provenance = data.get("provenance")
    if not isinstance(provenance, dict):
        errors.append("provenance must be an object")
    else:
        observed_at = provenance.get("observed_at")
        if not isinstance(observed_at, str) or not observed_at.strip():
            errors.append("provenance.observed_at must be a non-empty string")
        if provenance.get("method") not in _METHODS:
            errors.append(
                f"provenance.method invalid: {provenance.get('method')!r}"
            )
        sigstore = provenance.get("sigstore")
        if sigstore is not None:
            if not isinstance(sigstore, dict):
                errors.append("provenance.sigstore must be an object")
            else:
                _validate_sigstore(sigstore, errors)

    return (not errors, errors)


class PassportSchemaValidator(_BasePassportSchemaValidator):
    """Passport validator with structured provenance checks."""

    @classmethod
    def validate_provenance_record(
        cls, data: dict[str, Any]
    ) -> tuple[bool, list[str]]:
        """Validate structured provenance metadata for a fingerprint record."""
        return validate_fingerprint_provenance_record(data)
