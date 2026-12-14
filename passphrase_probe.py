#!/usr/bin/env python3
"""
Ballet passphrase structure probe.

Goal: given the two publicly-known Ballet card passphrases, hunt for any
deterministic rule (checksum, parity, positional invariant, character-class
pattern) that constrains how a valid passphrase is formed. Any real constraint
shrinks the search space for the unsolved card AA009926.

We have exactly two (serial, passphrase) pairs:
  AA007448  335Y-K745-C8WT-4D2W-80WP   (card whose sibling was solved in 2020)
  AA012381  594Y-L2RW-4ME7-2XVX-9B41   (passphrase published; its own WIF is lost)

Two whole-string samples carry almost no signal. But if a checksum operates
*per 4-char group*, each of the 10 groups is an independent observation, and a
rule that holds across all 10 is hard to explain by chance. That is the lever
this tool pulls.

Standard library only. Run:  python3 passphrase_probe.py
Self-test:                   python3 passphrase_probe.py --selftest
"""

from __future__ import annotations

import sys
from itertools import product

# --- Ground-truth data -----------------------------------------------------

KNOWN = {
    "AA007448": "335Y-K745-C8WT-4D2W-80WP",
    "AA012381": "594Y-L2RW-4ME7-2XVX-9B41",
}

# Candidate full alphabets to assign indices for modular-checksum tests.
# The true alphabet is uncertain (~32 symbols, includes 0/1/L, excludes I/O),
# so we test several orderings and report which, if any, yields a clean rule.
ALPHABETS = {
    # 0-9 then A-Z minus I,O (34 symbols) -> matches "includes 0,1,L; excludes I,O"
    "no_IO_34": "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ",
    # 0-9 then A-Z minus I,O,U,Z trimmed to 32 (a plausible 32-set)
    "no_IOUZ_32": "0123456789ABCDEFGHJKLMNPQRSTVWXY",
    # Crockford (for contrast; expected to fail since it drops L)
    "crockford_32": "0123456789ABCDEFGHJKMNPQRSTVWXYZ",
    # Observed alphabet only, sorted (indices span just what we have seen)
    # filled in at runtime
}


# --- Parsing ---------------------------------------------------------------

def normalize(passphrase: str) -> str:
    """Strip dashes/whitespace, uppercase. Returns the 20 significant chars."""
    return passphrase.replace("-", "").replace(" ", "").upper()


def groups(passphrase: str) -> list[str]:
    """Split the dashed passphrase into its 5 four-character groups."""
    return normalize(passphrase) and [
        normalize(passphrase)[i : i + 4] for i in range(0, 20, 4)
    ]


def char_class(c: str) -> str:
    return "D" if c.isdigit() else "L"


# --- Analyses --------------------------------------------------------------

def report_charset() -> set[str]:
    print("=" * 70)
    print("1. CHARSET")
    print("=" * 70)
    seen = sorted(set("".join(normalize(p) for p in KNOWN.values())))
    print(f"   Distinct chars observed ({len(seen)}): {' '.join(seen)}")
    for probe in ["0", "1", "L", "I", "O", "U"]:
        state = "present" if probe in seen else "ABSENT"
        print(f"     '{probe}': {state}")
    is_crockford_compatible = "L" not in seen or "I" in seen
    print(f"   Crockford base32 compatible: {not ('L' in seen and 'I' not in seen)}"
          f"  (Crockford drops L -> our data keeps L, so NO)")
    return set(seen)


def report_positional_invariants() -> None:
    print("=" * 70)
    print("2. POSITIONAL INVARIANTS  (same char/class in same slot, both cards)")
    print("=" * 70)
    a = normalize(KNOWN["AA007448"])
    b = normalize(KNOWN["AA012381"])
    same_char = [i for i in range(20) if a[i] == b[i]]
    same_class = [i for i in range(20) if char_class(a[i]) == char_class(b[i])]
    print(f"   card A: {a}")
    print(f"   card B: {b}")
    print(f"   positions with IDENTICAL char : {same_char}"
          + (f"  -> {[a[i] for i in same_char]}" if same_char else ""))
    print(f"   positions with same CLASS (D/L): {same_class}  "
          f"({len(same_class)}/20)")
    # Per-group class fingerprint
    print("   per-group class fingerprint (D=digit, L=letter):")
    for serial in KNOWN:
        fp = " ".join("".join(char_class(c) for c in g) for g in groups(KNOWN[serial]))
        print(f"     {serial}: {fp}")
    ga = ["".join(char_class(c) for c in g) for g in groups(KNOWN["AA007448"])]
    gb = ["".join(char_class(c) for c in g) for g in groups(KNOWN["AA012381"])]
    matches = [i + 1 for i in range(5) if ga[i] == gb[i]]
    print(f"   groups sharing class fingerprint: {matches or 'none'}")


def _check_family(data_vals: list[int], m: int):
    """Yield (scheme_name, predicted_check_value) for several checksum schemes."""
    n = len(data_vals)
    s = sum(data_vals)
    # plain sum
    yield ("sum mod m", s % m)
    # ISO-7064-style complement
    yield ("(m - sum) mod m", (m - s % m) % m)
    # position-weighted (1..n)
    w = sum((i + 1) * v for i, v in enumerate(data_vals))
    yield ("weighted(1..n) mod m", w % m)
    # Luhn-like alternating doubling
    luhn = 0
    for i, v in enumerate(reversed(data_vals)):
        x = v * (2 if i % 2 == 0 else 1)
        luhn += x if x < m else x - (m - 1)
    yield ("luhn-like mod m", luhn % m)
    # geometric weights (powers of 2)
    g = sum((2 ** i) * v for i, v in enumerate(data_vals))
    yield ("pow2-weighted mod m", g % m)


def report_checksum_search(observed: set[str]) -> None:
    print("=" * 70)
    print("3. CHECKSUM SEARCH")
    print("=" * 70)
    # Build runtime observed-sorted alphabet
    alphabets = dict(ALPHABETS)
    alphabets["observed_sorted"] = "".join(sorted(observed))

    # Structural model A: within each group, char[3] checks char[0:3].
    #   -> 10 independent group-observations (5 groups x 2 cards).
    # Structural model B: whole-string char[19] checks char[0:19]. -> 2 obs.
    models = {
        "A: per-group  (char4 checks chars1-3)  [10 checks]": "pergroup",
        "B: whole-20   (char20 checks chars1-19) [2 checks]": "whole",
    }

    any_hit = False
    for model_label, model in models.items():
        print(f"\n   MODEL {model_label}")
        for aname, alpha in alphabets.items():
            idx = {c: i for i, c in enumerate(alpha)}
            m = len(alpha)
            # collect observations as (data_vals, check_val)
            obs = []
            skip = False
            for serial, pp in KNOWN.items():
                if model == "pergroup":
                    for g in groups(pp):
                        if any(c not in idx for c in g):
                            skip = True
                            break
                        obs.append(([idx[c] for c in g[:3]], idx[g[3]]))
                else:
                    s = normalize(pp)
                    if any(c not in idx for c in s):
                        skip = True
                        break
                    obs.append(([idx[c] for c in s[:19]], idx[s[19]]))
                if skip:
                    break
            if skip:
                # alphabet does not cover a needed char
                continue
            # test each scheme: does it hold for ALL observations?
            scheme_names = [name for name, _ in _check_family(obs[0][0], m)]
            for sname in scheme_names:
                ok = True
                for data_vals, check_val in obs:
                    pred = dict(_check_family(data_vals, m))[sname]
                    if pred != check_val:
                        ok = False
                        break
                if ok:
                    any_hit = True
                    k = len(obs)
                    p_chance = (1.0 / m) ** k
                    print(f"     [HIT] alphabet={aname} (m={m})  scheme='{sname}'"
                          f"  holds for all {k}/{k}  P(chance)~{p_chance:.2e}")
    if not any_hit:
        print("\n   No checksum scheme held across the observations for any "
              "tested alphabet.")
        print("   -> No evidence of an internal check digit in the known data.")


def report_verdict() -> None:
    print("=" * 70)
    print("VERDICT")
    print("=" * 70)
    print("   A rule is only useful if it is deterministic AND holds across all")
    print("   observations. Per-group checksum tests give 10 independent checks,")
    print("   so a genuine check digit would pass all 10 and be hard to fake by")
    print("   chance (P ~ (1/32)^10 ~ 1e-15). A whole-string test (2 checks) is")
    print("   much weaker (P ~ 1e-3) and should not be trusted alone.")


# --- Self-test -------------------------------------------------------------

def selftest() -> int:
    assert normalize("335Y-K745-C8WT-4D2W-80WP") == "335YK745C8WT4D2W80WP"
    assert groups("335Y-K745-C8WT-4D2W-80WP") == ["335Y", "K745", "C8WT", "4D2W", "80WP"]
    assert len(normalize(KNOWN["AA012381"])) == 20
    assert char_class("7") == "D" and char_class("Y") == "L"
    print("selftest: OK")
    return 0


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    print("BALLET PASSPHRASE STRUCTURE PROBE")
    print(f"samples: {len(KNOWN)}  ({', '.join(KNOWN)})\n")
    observed = report_charset()
    report_positional_invariants()
    report_checksum_search(observed)
    report_verdict()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
