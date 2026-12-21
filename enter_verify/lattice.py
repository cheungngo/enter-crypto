"""Math08-A x openai-bsd Three-Axis (K, F, I) Verification Lattice.

Implements Definition 2.1 and Proposition 2.1:
  tau_loc(v) = (K(v), F(v), I(v)) in {0, 1, 2, 3}^3
  tau_eff(v) = componentwise minimum of tau_loc(u) over all u in Anc(v).
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Iterable, List, Set, Tuple


@dataclass(frozen=True)
class VerificationVector:
    """Three-axis verification vector (Kernel Consensus, Statement Fidelity, Build Isolation)."""
    kernel: int     # 0=uncompiled, 1=single kernel, 2=comparator+1 kernel, 3=>=4 kernels+dual compare
    fidelity: int   # 0=prose, 1=Tier-3 existential, 2=Tier-2 wrapper, 3=Tier-1 rfl Mathlib/NIST
    isolation: int  # 0=untrusted build, 1=cached, 2=LAKE_NO_CACHE=1, 3=air-gapped+quarantine+mutation

    def __post_init__(self) -> None:
        for name, val in (("kernel", self.kernel), ("fidelity", self.fidelity), ("isolation", self.isolation)):
            if not isinstance(val, int) or not (0 <= val <= 3):
                raise ValueError(f"{name} must be an int in 0..3, got {val!r}")

    def meet(self, other: "VerificationVector") -> "VerificationVector":
        """Componentwise minimum (lattice meet)."""
        return VerificationVector(
            kernel=min(self.kernel, other.kernel),
            fidelity=min(self.fidelity, other.fidelity),
            isolation=min(self.isolation, other.isolation),
        )

    def as_tuple(self) -> Tuple[int, int, int]:
        return (self.kernel, self.fidelity, self.isolation)

    def meets_floor(self, floor: "VerificationVector") -> bool:
        return (
            self.kernel >= floor.kernel
            and self.fidelity >= floor.fidelity
            and self.isolation >= floor.isolation
        )


class VerificationDAG:
    """Finite acyclic dependency graph with componentwise-minimum trust propagation."""

    def __init__(self) -> None:
        self._nodes: Dict[str, VerificationVector] = {}
        self._parents: Dict[str, Set[str]] = {}

    def add_node(self, node_id: str, vec: VerificationVector, parents: Iterable[str] = ()) -> None:
        self._nodes[node_id] = vec
        self._parents.setdefault(node_id, set()).update(parents)

    def add_edge(self, parent_id: str, child_id: str) -> None:
        if parent_id not in self._nodes or child_id not in self._nodes:
            raise KeyError(f"Unknown node in edge {parent_id} -> {child_id}")
        self._parents[child_id].add(parent_id)

    def nodes(self) -> List[str]:
        return sorted(self._nodes.keys())

    def edges(self) -> List[Tuple[str, str]]:
        out: List[Tuple[str, str]] = []
        for child, ps in self._parents.items():
            for p in ps:
                out.append((p, child))
        return sorted(out)

    def assert_acyclic(self) -> None:
        state: Dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done

        def dfs(u: str) -> None:
            state[u] = 1
            for p in self._parents.get(u, ()):
                if p not in self._nodes:
                    raise KeyError(f"Dangling ancestor reference: {p} required by {u}")
                st = state.get(p, 0)
                if st == 1:
                    raise ValueError(f"Cycle detected involving {u} -> {p}")
                if st == 0:
                    dfs(p)
            state[u] = 2

        for n in self._nodes:
            if state.get(n, 0) == 0:
                dfs(n)

    def ancestors(self, node_id: str) -> Set[str]:
        if node_id not in self._nodes:
            raise KeyError(f"Unknown node: {node_id}")
        self.assert_acyclic()
        visited: Set[str] = set()
        stack = [node_id]
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            for p in self._parents.get(cur, ()):
                if p not in visited:
                    stack.append(p)
        return visited

    def effective_tier(self, node_id: str) -> VerificationVector:
        anc = self.ancestors(node_id)
        eff = self._nodes[node_id]
        for u in anc:
            eff = eff.meet(self._nodes[u])
        return eff

    def audit_all(self) -> Dict[str, Dict[str, Tuple[int, int, int]]]:
        self.assert_acyclic()
        return {
            n: {
                "local": self._nodes[n].as_tuple(),
                "effective": self.effective_tier(n).as_tuple(),
            }
            for n in self.nodes()
        }


def build_openai_bsd_reference_dag() -> VerificationDAG:
    """Canonical DAG for Family 386 (25d68c071b48) + Enter cryptographic/ZK example."""
    dag = VerificationDAG()
    # Core Mathlib spec
    dag.add_node("Mathlib.v4.34.1", VerificationVector(3, 3, 3))
    # Family 386 challenges
    dag.add_node("Oai386.BSD", VerificationVector(3, 3, 3), parents=["Mathlib.v4.34.1"])
    dag.add_node("Oai386.ShaFiniteness", VerificationVector(3, 3, 3), parents=["Mathlib.v4.34.1"])
    dag.add_node("Oai386.EllipticRH", VerificationVector(3, 2, 3), parents=["Oai386.BSD"])
    dag.add_node("Oai386.ShaAV", VerificationVector(3, 2, 3), parents=["Mathlib.v4.34.1"])
    dag.add_node("Oai386.TateDivisorsSurface", VerificationVector(3, 1, 3), parents=["Mathlib.v4.34.1"])
    dag.add_node("Oai386.FunctionFieldBSD", VerificationVector(3, 1, 3), parents=["Oai386.TateDivisorsSurface"])
    # Unformalized claims (Tier 0)
    dag.add_node("Oai386.StrongBSD_Q", VerificationVector(0, 0, 0), parents=["Oai386.BSD"])
    dag.add_node("Oai386.SymPowerRH_m_ge_2", VerificationVector(0, 0, 0), parents=["Oai386.EllipticRH"])
    # ZK Rollup example (Proposition 2.1): Tier-1 Groth16 verifier depending on Tier-3 custom Poseidon wrapper
    dag.add_node("ZK.PoseidonWrapper_Tier3", VerificationVector(3, 1, 3), parents=["Mathlib.v4.34.1"])
    dag.add_node("ZK.Groth16Verifier", VerificationVector(3, 3, 3), parents=["Mathlib.v4.34.1", "ZK.PoseidonWrapper_Tier3"])
    return dag
