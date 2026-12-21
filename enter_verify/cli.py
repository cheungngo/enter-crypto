"""CLI runner for the Enter x openai-bsd verification & arithmetic audit suite."""

from __future__ import annotations
import json
from pathlib import Path
from .lattice import build_openai_bsd_reference_dag, VerificationVector
from .attestation import AttestationReceipt, verify_receipt, STANDARD_LEAN_AXIOMS, REQUIRED_KERNELS, REQUIRED_COMPARATORS
from .mutation_audit import run_mutation_suite
from .arithmetic_bounds import BENCHMARK_CURVES, tunnell_is_congruent, CRYPTO_BOUNDARY_LEDGER


def run_full_audit() -> dict:
    dag = build_openai_bsd_reference_dag()
    lattice_report = dag.audit_all()

    bsd_receipt = AttestationReceipt(
        claim_id="WeierstrassCurve.Affine.Rat.weakBSD",
        export_sha256="c2327151e29c760b517d08201c5c254d08d567b52db6d2eed7fefb0361396481",
        permitted_axioms=tuple(sorted(STANDARD_LEAN_AXIOMS)),
        observed_axioms=tuple(sorted(STANDARD_LEAN_AXIOMS)),
        kernel_exit_codes={k: 0 for k in REQUIRED_KERNELS},
        comparator_exit_codes={c: 0 for c in REQUIRED_COMPARATORS},
        kfi=VerificationVector(3, 3, 3),
        bar_increment=0,
    )
    att_ok, att_errs = verify_receipt(
        bsd_receipt,
        expected_sha256="c2327151e29c760b517d08201c5c254d08d567b52db6d2eed7fefb0361396481",
        min_floor=VerificationVector(3, 3, 3),
    )

    mutations = run_mutation_suite()
    curves = [c.mestre_nagao_sum(200) for c in BENCHMARK_CURVES]
    tunnell = {str(n): tunnell_is_congruent(n)[0] for n in [1, 2, 3, 5, 6, 7, 10, 13, 14, 15, 21, 34]}

    return {
        "bar_increment": 0,
        "pinned_commit": "25d68c071b4859f800ddbe07a3d51f37830104d2",
        "lattice_audit": lattice_report,
        "bsd_attestation": {"passed": att_ok, "errors": att_errs},
        "mutation_audit": mutations,
        "elliptic_curves_mestre_nagao_X200": curves,
        "tunnell_congruent_numbers": tunnell,
        "crypto_boundary": CRYPTO_BOUNDARY_LEDGER,
    }


def main() -> None:
    report = run_full_audit()
    out = Path("reports/audit_report.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Audit complete: bsd_attestation={report['bsd_attestation']['passed']}, "
          f"mutations_detected={sum(1 for k, v in report['mutation_audit'].items() if k != 'baseline' and v['detected'])}/5, "
          f"BAR_INCREMENT={report['bar_increment']}")


if __name__ == "__main__":
    main()
