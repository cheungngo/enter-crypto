"""Pillar II: Unconditional Computational Number Theory & Cryptography Boundary Verification."""

from __future__ import annotations
import math
from dataclasses import dataclass
from typing import Dict, List, Tuple


def is_squarefree(n: int) -> bool:
    if n <= 0:
        return False
    d = 2
    while d * d <= n:
        if n % (d * d) == 0:
            return False
        d += 1
    return True


def _count_ternary_form(a: int, b: int, c: int, target: int) -> int:
    """Count integer triples (x, y, z) with a*x^2 + b*y^2 + c*z^2 = target."""
    count = 0
    xmax = math.isqrt(target // a)
    for x in range(-xmax, xmax + 1):
        rem_x = target - a * x * x
        ymax = math.isqrt(rem_x // b)
        for y in range(-ymax, ymax + 1):
            rem_xy = rem_x - b * y * y
            if rem_xy % c == 0:
                q = rem_xy // c
                z = math.isqrt(q)
                if z * z == q:
                    count += 1 if z == 0 else 2
    return count


def tunnell_is_congruent(n: int) -> Tuple[bool, Tuple[int, int]]:
    """Unconditional Tunnell's criterion (under Weak BSD) for squarefree positive integer n.

    Returns (is_congruent, (count_A, count_B)) where congruent iff count_A == 2 * count_B.
    """
    if not is_squarefree(n):
        raise ValueError(f"n must be positive and squarefree, got {n}")
    if n % 2 == 1:
        f = _count_ternary_form(2, 1, 8, n)
        g = _count_ternary_form(2, 1, 32, n)
        return (f == 2 * g, (f, g))
    else:
        m = n // 2
        h = _count_ternary_form(4, 1, 8, m)
        k = _count_ternary_form(4, 1, 32, m)
        return (h == 2 * k, (h, k))


def primes_up_to(limit: int) -> List[int]:
    if limit < 2:
        return []
    sieve = [True] * (limit + 1)
    sieve[0] = sieve[1] = False
    for p in range(2, math.isqrt(limit) + 1):
        if sieve[p]:
            for m in range(p * p, limit + 1, p):
                sieve[m] = False
    return [i for i, ok in enumerate(sieve) if ok]


@dataclass(frozen=True)
class EllipticCurveWeierstrass:
    """General Weierstrass curve y^2 + a1*x*y + a3*y = x^3 + a2*x^2 + a4*x + a6 over Z."""
    label: str
    a1: int
    a2: int
    a3: int
    a4: int
    a6: int
    conductor: int
    known_rank: int

    def point_count_mod_p(self, p: int) -> int:
        """Exact count |E(F_p)| including point at infinity."""
        # For small/medium primes: count solutions to y^2 + (a1*x+a3)y - (x^3+a2*x^2+a4*x+a6) = 0 mod p
        if p == 2:
            pts = 1
            for x in range(2):
                for y in range(2):
                    lhs = (y * y + self.a1 * x * y + self.a3 * y) % 2
                    rhs = (x**3 + self.a2 * x * x + self.a4 * x + self.a6) % 2
                    if lhs == rhs:
                        pts += 1
            return pts
        pts = 1
        # Complete the square: (2y + a1*x + a3)^2 = 4(x^3 + a2*x^2 + a4*x + a6) + (a1*x + a3)^2
        for x in range(p):
            rhs = (4 * (x**3 + self.a2 * x * x + self.a4 * x + self.a6) + (self.a1 * x + self.a3) ** 2) % p
            if rhs == 0:
                pts += 1
            else:
                # Euler criterion
                if pow(rhs, (p - 1) // 2, p) == 1:
                    pts += 2
        return pts

    def frobenius_trace(self, p: int) -> int:
        return p + 1 - self.point_count_mod_p(p)

    def mestre_nagao_sum(self, x_max: int) -> Dict[str, float]:
        """Compute S(X) = sum_{p <= X, p nmid N} (-a_p * log(p)) / (p + 1 - a_p) and Hasse checks."""
        ps = [p for p in primes_up_to(x_max) if self.conductor % p != 0]
        mn_sum = 0.0
        trace_log_sum = 0.0
        max_hasse_ratio = 0.0
        for p in ps:
            ap = self.frobenius_trace(p)
            hasse_ratio = abs(ap) / (2.0 * math.sqrt(p))
            if hasse_ratio > max_hasse_ratio:
                max_hasse_ratio = hasse_ratio
            denom = p + 1 - ap
            mn_sum += (-ap * math.log(p)) / denom
            trace_log_sum += ap * math.log(p)
        erh_scale = math.sqrt(x_max) * math.log(self.conductor * x_max)
        return {
            "label": self.label,
            "known_rank": self.known_rank,
            "primes_used": len(ps),
            "mestre_nagao_sum": round(mn_sum, 6),
            "trace_log_sum": round(trace_log_sum, 6),
            "erh_error_scale": round(erh_scale, 6),
            "max_hasse_ratio": round(max_hasse_ratio, 6),
            "hasse_bound_holds": max_hasse_ratio <= 1.0 + 1e-12,
        }


BENCHMARK_CURVES = [
    EllipticCurveWeierstrass("11a1", 0, -1, 1, -10, -20, conductor=11, known_rank=0),
    EllipticCurveWeierstrass("37a1", 0, 0, 1, -1, 0, conductor=37, known_rank=1),
    EllipticCurveWeierstrass("389a1", 0, 1, 1, -2, 0, conductor=389, known_rank=2),
]


CRYPTO_BOUNDARY_LEDGER = {
    "SHA-256": {
        "threatened_by_openai_bsd": False,
        "classical_preimage_bits": 256,
        "quantum_preimage_bits": 128,
        "classical_collision_bits": 128,
        "reason": "64-round ARX bitwise Boolean diffusion; zero reduction to elliptic curves over Q or L-functions.",
    },
    "ECC_ECDLP_secp256k1": {
        "threatened_by_openai_bsd": False,
        "classical_attack_bits": 128,
        "reason": "ECDLP operates over finite field F_p; Weak BSD governs global rank over Q and provides no low-height lift oracle.",
    },
    "RSA_2048": {
        "threatened_by_openai_bsd": False,
        "reason": "Integer factorization / ECM L_p[1/2, sqrt(2)] has no polynomial reduction from Weak BSD, Sha finiteness, or EllipticRH.",
    },
    "ML_KEM_Lattices": {
        "threatened_by_openai_bsd": False,
        "reason": "Module-LWE / SIS lattice hardness is independent of arithmetic geometry over Q or F_q(C).",
    },
}
