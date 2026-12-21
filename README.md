# Enter × openai-bsd: Zero-Trust Crypto/ZK Verification & Expansion Repository

Complete, self-contained implementation of the **Enter Calculus × `openai-bsd` Verification & Expansion Plan**, combining Andrew Sutherland's MIT zero-trust verification architecture (`https://math.mit.edu/~drew/openai-bsd/`, 48/48 checks across 6 challenges of `openai/math` commit `25d68c071b4859f800ddbe07a3d51f37830104d2`, Scope Document 386) with the live governance and audit sheets of `enter.grok.me`.

## Standing Epistemic Locks

Every module, registry entry, and LaTeX sheet in this repository strictly enforces:
- `BAR_INCREMENT = 0`
- `wired = false`, `declaredPath = null`, `Host C` not created
- `O.1/H3/A1--A3`: `NOT_CLOSED`
- `XV-B` not opened; `XVI-N` not discharged
- `No external clock`: `OPEN`; `time-machine bar`: `0 of 3`; `Cortical register`: `0 of 3`
- All `openai/math` and MIT verification artifacts remain strictly quarantined documentary records; no premise is silently imported into Ngo Cheung's conical or quantum-gravity Enter sheets.

## Repository Layout

```text
enter-oai386-crypto-verification/
├── pyproject.toml
├── README.md
├── enter_verify/                       # Executable Python verification engine
│   ├── __init__.py
│   ├── lattice.py                      # 3-axis (K, F, I) DAG & Proposition 2.1
│   ├── attestation.py                  # ADR-004 fail-closed runtime gate
│   ├── mutation_audit.py               # T1-T4 checks & 5 synthetic fault injections
│   ├── arithmetic_bounds.py            # Tunnell criterion, Frobenius a_p(E), Mestre-Nagao, crypto non-threat ledger
│   └── cli.py                          # Generates reports/audit_report.json
├── lean_harness/                       # Zero-trust Lean 4 / comparator templates
│   ├── lean-toolchain                  # leanprover/lean4:v4.34.1
│   ├── lakefile.toml                   # Declarative build-script quarantine (autoImplicit=false)
│   ├── operator-policy.json            # AWS IAM blast-radius containment policy
│   ├── ComparatorChallenges/
│   │   ├── EnterFiniteCert.{lean,json}
│   │   ├── names-EnterFiniteCert.txt
│   │   └── CryptoSpec.{lean,json}      # Zero-trust Crypto/ZK comparator challenge
│   └── scripts/replay_verify.sh        # Air-gapped LAKE_NO_CACHE=1 multi-kernel replay script
├── registry/                           # Verifiable digests, ADR-004 register, & /openai patch
│   ├── SHA256SUMS.openai-bsd           # Verified MIT export digests
│   ├── register.yaml                   # ADR-004 attestation register
│   ├── openai_family_386_patch.json    # Workstream B patch (/openai 752 -> 756)
│   └── workstream_manifest.json        # Complete 20-sheet manifest
├── sheets/                             # 20 pure-ASCII, two-pass pdflatex-verified LaTeX sheets
│   ├── master/                         # Oai386-Enter-Crypto-Verification-Plan.tex (1)
│   ├── new/                            # Workstream C new companion sheets (5)
│   └── upgrades/                       # Workstream A live upgrades (13) + OpenAI-v2.tex (1)
├── reports/
│   ├── audit_report.json               # Live CLI verification output
│   └── tex_compile_report.json         # Two-pass pdflatex verification across all 20 sheets
└── tests/                              # End-to-end pytest verification suite
    ├── test_lattice.py
    ├── test_attestation.py
    ├── test_mutation_audit.py
    ├── test_arithmetic_bounds.py
    └── test_registry_and_tex.py
```

## Quick Start

```bash
# Run full test suite
PYTHONPATH=. pytest -v

# Run CLI audit & regenerate reports/audit_report.json
PYTHONPATH=. python3 -m enter_verify.cli
```
