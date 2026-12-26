"""Authenticated human approval (SEC-026).

A named approver is no longer a bare string anyone can type. By
default an approval must be signed with the Release OS role key
(``~/.config/release-os/identity.key``, SEC-025) and that key must
be registered, active, in the Release OS registry under a label
exactly equal to the approver name. The signature covers the whole
approval payload (release, repo, ref, destination, config hash,
check event seq, note, timestamp) under its own domain,
``release-os-approval-v1`` — distinct from the attestation-export
domain, so neither signature verifies in the other's place.

The only alternative is the explicit, labelled legacy opt-out
(``allow_unauthenticated_legacy`` / CLI
``--allow-unauthenticated-legacy``): the payload then records
``authentication.mode == "unauthenticated-legacy"`` and the approver
is claimed, not proven. Ledger audit and attestation export/verify
treat that mode as a finding unless their own explicit legacy
opt-out is given; it is never silently upgraded.

Honest limit: this proves the holder of the registered Release OS
key approved these exact bytes, and that the local registry labels
that key with the approver's name. It does not prove legal
identity, and a single operator holding the key + registry is
still a single-operator trust root.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from release.local_identity import (
    IdentityError,
    LocalIdentity,
    load_registry,
    registry_trusts,
    verify_signature_block,
)

APPROVAL_DOMAIN = "release-os-approval-v1"

AUTHENTICATED = "authenticated"
UNAUTHENTICATED_LEGACY = "unauthenticated-legacy"

LEGACY_WARNING = (
    "UNAUTHENTICATED LEGACY APPROVAL: approver name is claimed, not "
    "proven — recorded only because the explicit legacy opt-out was "
    "given; audit/export/verify flag it by default"
)


def approval_core(payload: Dict[str, Any]) -> Dict[str, Any]:
    """The signed bytes' value: the payload minus its authentication."""
    return {k: v for k, v in payload.items() if k != "authentication"}


def authenticate_identity(approver: str, identity: LocalIdentity,
                          registry: Dict[str, Any]) -> None:
    """Raise IdentityError unless `identity` is a registered, active
    Release OS key whose registry label is exactly `approver`."""
    if not registry_trusts(registry, identity.public_key):
        raise IdentityError(
            "approver key is not registered/active in the Release OS "
            f"registry (fingerprint {identity.fingerprint[:16]}…) — "
            "run `release identity-init --label <approver>` first; "
            "an unregistered key cannot authenticate an approval")
    label = registry[identity.fingerprint].get("label")
    if label != approver:
        raise IdentityError(
            f"approver name {approver!r} does not match the registry "
            f"label {label!r} for this key — refusing to record an "
            "approval under a name the key is not registered to")


def sign_approval(payload: Dict[str, Any],
                  identity: LocalIdentity) -> Dict[str, Any]:
    """Return payload + authenticated signature block (new dict)."""
    signed = dict(payload)
    signed["authentication"] = {
        "mode": AUTHENTICATED,
        "signature": identity.signature_block(
            APPROVAL_DOMAIN, approval_core(payload)),
        "warning": (
            "signature proves the holder of the registered Release OS "
            "key approved these exact bytes; registry label binds the "
            "key to the approver name; not legal identity"
        ),
    }
    return signed


def legacy_approval(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return payload + explicit unauthenticated-legacy label."""
    labelled = dict(payload)
    labelled["authentication"] = {
        "mode": UNAUTHENTICATED_LEGACY,
        "warning": LEGACY_WARNING,
    }
    return labelled


def verify_approval(payload: Any,
                    registry: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Verify an approval payload's authentication.

    Returns {mode, fingerprint, errors} where mode is
    ``authenticated-trusted`` (valid signature, registered active
    key, registry label == approver), ``authenticated-untrusted-key``
    (valid signature, key not registered / label mismatch),
    ``unauthenticated-legacy`` (explicit legacy label or a pre-fix
    payload with no authentication at all), or ``invalid``.
    ``registry=None`` loads the default Release OS registry.
    """
    if not isinstance(payload, dict):
        return {"mode": "invalid", "fingerprint": None,
                "errors": ["approval payload is not a JSON object"]}
    auth = payload.get("authentication")
    if not isinstance(auth, dict) or auth.get("mode") != AUTHENTICATED:
        mode = (auth.get("mode") if isinstance(auth, dict) else None)
        return {
            "mode": UNAUTHENTICATED_LEGACY,
            "fingerprint": None,
            "errors": [
                "approval is not authenticated "
                f"(authentication mode {mode!r}); approver "
                f"{payload.get('approver')!r} is claimed, not proven"
            ],
        }
    if registry is None:
        registry = load_registry()
    outcome = verify_signature_block(
        auth.get("signature"), APPROVAL_DOMAIN, approval_core(payload),
        registry=registry)
    errors = list(outcome["errors"])
    fingerprint = outcome["fingerprint"]
    if outcome["mode"] == "signed-invalid":
        return {"mode": "invalid", "fingerprint": fingerprint,
                "errors": errors or ["approval signature is invalid"]}
    # Signature is valid; trust additionally binds key -> approver name.
    entry = registry.get(fingerprint or "") if registry else None
    label = entry.get("label") if isinstance(entry, dict) else None
    signer_label = (auth.get("signature") or {}).get("signerLabel")
    if signer_label is not None and signer_label != payload.get("approver"):
        errors.append(
            f"approval signerLabel {signer_label!r} != approver "
            f"{payload.get('approver')!r}")
    if outcome["mode"] != "signed-trusted":
        errors.append(
            "approval signing key is not registered/active in the "
            "Release OS registry")
        return {"mode": "authenticated-untrusted-key",
                "fingerprint": fingerprint, "errors": errors}
    if label != payload.get("approver"):
        errors.append(
            f"registry label {label!r} != approver "
            f"{payload.get('approver')!r}")
        return {"mode": "authenticated-untrusted-key",
                "fingerprint": fingerprint, "errors": errors}
    if errors:
        return {"mode": "invalid", "fingerprint": fingerprint,
                "errors": errors}
    return {"mode": "authenticated-trusted", "fingerprint": fingerprint,
            "errors": []}
