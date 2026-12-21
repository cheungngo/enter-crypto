from enter_verify.attestation import (
    AttestationReceipt,
    verify_receipt,
    STANDARD_LEAN_AXIOMS,
    REQUIRED_KERNELS,
    REQUIRED_COMPARATORS,
)
from enter_verify.lattice import VerificationVector

BSD_SHA = "c2327151e29c760b517d08201c5c254d08d567b52db6d2eed7fefb0361396481"


def _good_receipt(**overrides):
    base = dict(
        claim_id="WeierstrassCurve.Affine.Rat.weakBSD",
        export_sha256=BSD_SHA,
        permitted_axioms=tuple(sorted(STANDARD_LEAN_AXIOMS)),
        observed_axioms=tuple(sorted(STANDARD_LEAN_AXIOMS)),
        kernel_exit_codes={k: 0 for k in REQUIRED_KERNELS},
        comparator_exit_codes={c: 0 for c in REQUIRED_COMPARATORS},
        kfi=VerificationVector(3, 3, 3),
        bar_increment=0,
    )
    base.update(overrides)
    return AttestationReceipt(**base)


def test_valid_receipt_passes():
    ok, errs = verify_receipt(_good_receipt(), BSD_SHA, VerificationVector(3, 3, 3))
    assert ok and errs == []


def test_rejects_sorry_and_native_decide():
    ok, errs = verify_receipt(_good_receipt(observed_axioms=("propext", "native_decide")), BSD_SHA)
    assert not ok
    assert any("Forbidden" in e for e in errs)


def test_rejects_missing_nanoda_kernel():
    kc = {k: 0 for k in REQUIRED_KERNELS if k != "nanoda"}
    ok, errs = verify_receipt(_good_receipt(kernel_exit_codes=kc), BSD_SHA)
    assert not ok
    assert any("nanoda" in e for e in errs)


def test_rejects_bar_increment_nonzero():
    ok, errs = verify_receipt(_good_receipt(bar_increment=1), BSD_SHA)
    assert not ok
    assert any("BAR_INCREMENT" in e for e in errs)
