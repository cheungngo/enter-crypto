"""ADR-004 Runtime Cryptographic Attestation Gate (Enter-Core-Formal-Bridge-0 + Enter-Formal-Hygiene-A v6)."""

from __future__ import annotations
import hashlib
from dataclasses import dataclass
from typing import Dict, Iterable, List, Set
from .lattice import VerificationVector

STANDARD_LEAN_AXIOMS: Set[str] = {"propext", "Quot.sound", "Classical.choice"}
REQUIRED_KERNELS: Set[str] = {"leanchecker-paranoid", "nanoda", "con-leche", "con-ron"}
REQUIRED_COMPARATORS: Set[str] = {"lake-comparator", "con-leche-compare", "con-ron-compare"}
FORBIDDEN_TOKENS: Set[str] = {"sorry", "sorryAx", "native_decide", "Lean.ofReduceBool", "Lean.trustCompiler"}


@dataclass(frozen=True)
class AttestationReceipt:
    claim_id: str
    export_sha256: str
    permitted_axioms: Tuple[str, ...]
    observed_axioms: Tuple[str, ...]
    kernel_exit_codes: Dict[str, int]
    comparator_exit_codes: Dict[str, int]
    kfi: VerificationVector
    bar_increment: int = 0


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_receipt(
    receipt: AttestationReceipt,
    expected_sha256: str,
    min_floor: VerificationVector = VerificationVector(3, 2, 3),
) -> Tuple[bool, List[str]]:
    """Fail-closed runtime verification gate returning (passed, list_of_failures)."""
    errors: List[str] = []

    if receipt.bar_increment != 0:
        errors.append(f"BAR_INCREMENT violation: expected 0, got {receipt.bar_increment}")

    if receipt.export_sha256.lower() != expected_sha256.lower():
        errors.append(f"SHA256 mismatch: expected {expected_sha256}, got {receipt.export_sha256}")

    # Axiom whitelist check
    allowed = set(receipt.permitted_axioms)
    if not allowed.issubset(STANDARD_LEAN_AXIOMS):
        extra = sorted(allowed - STANDARD_LEAN_AXIOMS)
        errors.append(f"Unpermitted axiom in config whitelist: {extra}")

    observed = set(receipt.observed_axioms)
    forbidden_hit = sorted(observed & FORBIDDEN_TOKENS)
    if forbidden_hit:
        errors.append(f"Forbidden proof token/axiom detected: {forbidden_hit}")
    unlisted = sorted(observed - allowed)
    if unlisted:
        errors.append(f"Observed axiom outside permitted_axioms: {unlisted}")

    # Multi-kernel consensus check
    for k in sorted(REQUIRED_KERNELS):
        if k not in receipt.kernel_exit_codes:
            errors.append(f"Missing required kernel check: {k}")
        elif receipt.kernel_exit_codes[k] != 0:
            errors.append(f"Kernel {k} failed with exit code {receipt.kernel_exit_codes[k]}")

    # Statement-identity comparator check
    for c in sorted(REQUIRED_COMPARATORS):
        if c not in receipt.comparator_exit_codes:
            errors.append(f"Missing required comparator check: {c}")
        elif receipt.comparator_exit_codes[c] != 0:
            errors.append(f"Comparator {c} failed with exit code {receipt.comparator_exit_codes[c]}")

    # (K, F, I) floor check
    if not receipt.kfi.meets_floor(min_floor):
        errors.append(f"KFI floor not met: got {receipt.kfi.as_tuple()}, need >= {min_floor.as_tuple()}")

    return (len(errors) == 0, errors)
