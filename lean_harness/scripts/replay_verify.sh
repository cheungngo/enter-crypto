#!/usr/bin/env bash
set -euo pipefail

# Zero-trust multi-kernel replay harness adapted from math.mit.edu/~drew/openai-bsd/
# Usage: ./replay_verify.sh <TargetName> <SolutionExport.ndjson.zst> <SHA256SUMS>

TARGET="${1:?Target name required (e.g. EnterFiniteCert)}"
SOL_ZST="${2:?Solution export .ndjson.zst required}"
SUMS_FILE="${3:?SHA256SUMS file required}"

echo "[1/5] Verifying cryptographic digest of untrusted solution export..."
sha256sum -c "${SUMS_FILE}"

echo "[2/5] Building verifier-owned challenge from source (LAKE_NO_CACHE=1)..."
LAKE_NO_CACHE=1 lake build "ComparatorChallenges.${TARGET}"
lake env lean4export "ComparatorChallenges.${TARGET}" -- $(cat "ComparatorChallenges/names-${TARGET}.txt")   > "${TARGET}-challenge.ndjson"

echo "[3/5] Decompressing untrusted solution export..."
zstd -d -f "${SOL_ZST}" -o "${TARGET}-solution.ndjson"

echo "[4/5] Running dual statement-identity comparators..."
lake comparator --config "ComparatorChallenges/${TARGET}.json"   --challenge-from-export "${TARGET}-challenge.ndjson"   --solution-from-export "${TARGET}-solution.ndjson"
con-leche --compare "${TARGET}-challenge.ndjson" "${TARGET}-solution.ndjson"
con-ron   --compare "${TARGET}-challenge.ndjson" "${TARGET}-solution.ndjson"

echo "[5/5] Running differential four-kernel consensus..."
leanchecker-paranoid --from-export "${TARGET}-solution.ndjson"
nanoda_bin nanoda.json
con-leche "${TARGET}-solution.ndjson"
con-ron   "${TARGET}-solution.ndjson"

echo "VERDICT: ALL CHECKS PASSED (exit 0) for ${TARGET}"
