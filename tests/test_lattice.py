import pytest
from enter_verify.lattice import VerificationVector, VerificationDAG, build_openai_bsd_reference_dag


def test_componentwise_minimum_proposition_2_1():
    dag = build_openai_bsd_reference_dag()
    # Groth16Verifier is locally (3,3,3) but depends on Tier-3 PoseidonWrapper (3,1,3)
    assert dag.effective_tier("ZK.Groth16Verifier").as_tuple() == (3, 1, 3)
    assert dag.effective_tier("Oai386.BSD").as_tuple() == (3, 3, 3)
    assert dag.effective_tier("Oai386.ShaAV").as_tuple() == (3, 2, 3)
    assert dag.effective_tier("Oai386.FunctionFieldBSD").as_tuple() == (3, 1, 3)
    assert dag.effective_tier("Oai386.StrongBSD_Q").as_tuple() == (0, 0, 0)
    assert dag.effective_tier("Oai386.SymPowerRH_m_ge_2").as_tuple() == (0, 0, 0)


def test_cycle_detection():
    dag = VerificationDAG()
    dag.add_node("A", VerificationVector(3, 3, 3))
    dag.add_node("B", VerificationVector(3, 3, 3), parents=["A"])
    dag.add_edge("B", "A")
    with pytest.raises(ValueError, match="Cycle"):
        dag.assert_acyclic()
