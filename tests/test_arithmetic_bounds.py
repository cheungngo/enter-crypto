from enter_verify.arithmetic_bounds import (
    tunnell_is_congruent,
    BENCHMARK_CURVES,
    CRYPTO_BOUNDARY_LEDGER,
)


def test_tunnell_congruent_numbers():
    # Classical congruent numbers: 5, 6, 7, 13, 14, 15, 21, 34
    for n in (5, 6, 7, 13, 14, 15, 21, 34):
        ok, _ = tunnell_is_congruent(n)
        assert ok is True, f"{n} should be congruent"
    # Classical non-congruent squarefree numbers: 1, 2, 3, 10, 11, 17, 19
    for n in (1, 2, 3, 10, 11, 17, 19):
        ok, _ = tunnell_is_congruent(n)
        assert ok is False, f"{n} should not be congruent"


def test_frobenius_traces_and_hasse_bound():
    for curve in BENCHMARK_CURVES:
        stats = curve.mestre_nagao_sum(150)
        assert stats["hasse_bound_holds"] is True
        assert stats["primes_used"] >= 30


def test_crypto_boundary_non_threats():
    for prim, info in CRYPTO_BOUNDARY_LEDGER.items():
        assert info["threatened_by_openai_bsd"] is False, f"{prim} must remain non-threatened"
