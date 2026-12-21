from enter_verify.mutation_audit import run_mutation_suite


def test_all_five_mutations_detected():
    res = run_mutation_suite()
    assert res["baseline"]["passed"] is True
    for name in ("drop-edge", "add-edge", "axiom-smuggle", "tier-spoof", "hash-tamper"):
        assert res[name]["detected"] is True, f"Mutation {name} was NOT caught!"
