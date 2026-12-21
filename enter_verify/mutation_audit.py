"""Mutation-Tested Audit Harness (modeled on Sutherland's explorer/tests/mutation_check.py + T1-T4)."""

from __future__ import annotations
import copy
from dataclasses import dataclass
from typing import Dict, List, Set, Tuple
from .lattice import VerificationDAG, VerificationVector, build_openai_bsd_reference_dag
from .attestation import STANDARD_LEAN_AXIOMS, FORBIDDEN_TOKENS


@dataclass
class AuditSnapshot:
    nodes: Dict[str, VerificationVector]
    edges: Set[Tuple[str, str]]
    sha256_map: Dict[str, str]
    axioms_map: Dict[str, Set[str]]
    roots: Set[str]


def compute_cones(nodes: Iterable[str], edges: Set[Tuple[str, str]]) -> Dict[str, Set[str]]:
    parents: Dict[str, Set[str]] = {n: set() for n in nodes}
    for p, c in edges:
        parents.setdefault(c, set()).add(p)
    cones: Dict[str, Set[str]] = {}
    for n in nodes:
        vis: Set[str] = set()
        stack = [n]
        while stack:
            cur = stack.pop()
            if cur in vis:
                continue
            vis.add(cur)
            stack.extend(parents.get(cur, ()))
        cones[n] = vis
    return cones


def run_t1_t4_checks(baseline: AuditSnapshot, candidate: AuditSnapshot) -> Tuple[bool, List[str]]:
    """Run T1 (names/tiers), T2 (edges), T3 (SHA256 hashes), and T4 (cones/axioms)."""
    failures: List[str] = []

    # T1: names & local (K,F,I) tiers
    if set(baseline.nodes.keys()) != set(candidate.nodes.keys()):
        failures.append("T1: node set mismatch")
    for n, vec in baseline.nodes.items():
        if n in candidate.nodes and candidate.nodes[n] != vec:
            failures.append(f"T1: local KFI vector spoofed on {n}: {candidate.nodes[n]} != {vec}")

    # T2: edges (missing or spurious)
    missing = sorted(baseline.edges - candidate.edges)
    extra = sorted(candidate.edges - baseline.edges)
    if missing:
        failures.append(f"T2: edge in export missing from explorer (+{len(missing)}): {missing[0]}")
    if extra:
        failures.append(f"T2: displayed edge with no reference in export (+{len(extra)}): {extra[0]}")

    # T3: cryptographic SHA256 digest identity
    for k, digest in baseline.sha256_map.items():
        if candidate.sha256_map.get(k) != digest:
            failures.append(f"T3: SHA256 mismatch for {k}")

    # T4: theorem cones & permitted axioms
    base_cones = compute_cones(baseline.nodes.keys(), baseline.edges)
    cand_cones = compute_cones(candidate.nodes.keys(), candidate.edges)
    for r in sorted(baseline.roots):
        if base_cones.get(r) != cand_cones.get(r):
            delta = len(base_cones.get(r, set()) ^ cand_cones.get(r, set()))
            failures.append(f"T4: dependency cone mismatch at root {r} (symdiff={delta})")
    for n, axs in candidate.axioms_map.items():
        bad = sorted((axs & FORBIDDEN_TOKENS) | (axs - STANDARD_LEAN_AXIOMS))
        if bad:
            failures.append(f"T4: unpermitted axiom/token in {n}: {bad}")

    return (len(failures) == 0, failures)


def build_baseline_snapshot() -> AuditSnapshot:
    dag = build_openai_bsd_reference_dag()
    nodes = {n: dag._nodes[n] for n in dag.nodes()}
    edges = set(dag.edges())
    sha_map = {
        "BSD-solution.ndjson.zst": "c2327151e29c760b517d08201c5c254d08d567b52db6d2eed7fefb0361396481",
        "ShaFiniteness-solution.ndjson.zst": "291ab590fd748af1b8f23fff9f30e86acddb560ba9410667ceb555ffb9b04c9d",
        "ShaAV-solution.ndjson.zst": "82c56ed6e2e13e3414312d834295316515d08b7b3b340f768e44ee5d2dd50413",
        "FunctionFieldBSD-solution.ndjson.zst": "1d2f1b45baf6758c6441a0f3f5492e176dd68f59f48bf6485e24c82a2cb7d7fd",
        "TateDivisorsSurface-solution.ndjson.zst": "472c6b123c82a02306e8a686cfc14da02f0ab6c4d9cc56688880d06850b55f6f",
    }
    axioms_map = {n: set(STANDARD_LEAN_AXIOMS) for n in nodes}
    roots = {"Oai386.BSD", "Oai386.EllipticRH", "Oai386.FunctionFieldBSD", "ZK.Groth16Verifier"}
    return AuditSnapshot(nodes=nodes, edges=edges, sha256_map=sha_map, axioms_map=axioms_map, roots=roots)


def run_mutation_suite() -> Dict[str, Dict[str, object]]:
    """Plant 5 synthetic faults and confirm every single mutation is detected (fail-closed)."""
    base = build_baseline_snapshot()
    ok_base, errs_base = run_t1_t4_checks(base, copy.deepcopy(base))
    results: Dict[str, Dict[str, object]] = {
        "baseline": {"passed": ok_base, "failures": errs_base}
    }

    # 1. drop-edge
    m1 = copy.deepcopy(base)
    m1.edges.remove(("Oai386.TateDivisorsSurface", "Oai386.FunctionFieldBSD"))
    ok, errs = run_t1_t4_checks(base, m1)
    results["drop-edge"] = {"detected": not ok, "failures": errs}

    # 2. add-edge
    m2 = copy.deepcopy(base)
    m2.edges.add(("Oai386.ShaAV", "Oai386.BSD"))
    ok, errs = run_t1_t4_checks(base, m2)
    results["add-edge"] = {"detected": not ok, "failures": errs}

    # 3. axiom-smuggle
    m3 = copy.deepcopy(base)
    m3.axioms_map["Oai386.BSD"].add("native_decide")
    ok, errs = run_t1_t4_checks(base, m3)
    results["axiom-smuggle"] = {"detected": not ok, "failures": errs}

    # 4. tier-spoof
    m4 = copy.deepcopy(base)
    m4.nodes["Oai386.FunctionFieldBSD"] = VerificationVector(3, 3, 3)
    ok, errs = run_t1_t4_checks(base, m4)
    results["tier-spoof"] = {"detected": not ok, "failures": errs}

    # 5. hash-tamper
    m5 = copy.deepcopy(base)
    m5.sha256_map["BSD-solution.ndjson.zst"] = "0" * 64
    ok, errs = run_t1_t4_checks(base, m5)
    results["hash-tamper"] = {"detected": not ok, "failures": errs}

    return results
