#!/usr/bin/env python3
"""Model behind index.html and the CSV files. k = bytes per 64 gas; size(G) = k * G / 64.

    python3 model.py          check size_vs_gas.csv, write frame_tx_k.csv, print the page's FRAME table
    python3 model.py --write  also rewrite size_vs_gas.csv from the model

Part 1 reproduces size_vs_gas.csv and the K table in index.html exactly.
Part 2 adds EIP-8141 frame transactions with a lower floor rate for the
proof bytes of a protocol verifier (PROOF_FLOOR_GAS_PER_BYTE, 44 to 64).
"""
import csv, json, pathlib

HERE = pathlib.Path(__file__).parent
GREF = 200_000_000
MEAS = ["el_uncompressed", "el_compressed", "cl_uncompressed", "cl_compressed", "bal", "engine_json"]
REGIMES = ["baseline", "eip8131", "eip8279", "eip8131+eip8279", "eip8311",
           "eip8131+eip8311", "eip8279+eip8311", "eip8131+eip8279+eip8311"]

# ---- Part 1: the published sizes -------------------------------------------
# Baseline k at 200M gas. Four are measured blocks (Amsterdam execution specs,
# commit 391d8a05d): zero calldata to the floor plus skipped EIP-7702
# authorizations (EL), the same plus state-reservoir code (CL), an SLOAD
# pointer chain (BAL) and the 0r0r calldata pattern (snappy). The source of
# el_compressed and engine_json is not recorded; they are kept as published.
S = {
    "el_uncompressed": 2.020261,
    "cl_uncompressed": 2.056100,
    "bal":             1.041948,
    "cl_compressed":   1.958522,
    "el_compressed":   2.034630,
    "engine_json":     4.123260,
}
STD_ZERO = 4                  # standard gas per zero calldata byte
AUTH_B, AUTH_GAS = 133, 7816  # skipped EIP-7702 authorization, not floor-priced
BAL_B, BAL_GAS = 36, 2100     # cold SLOAD key in the BAL, as used for "8131 only"

def flat(F):                  # every byte pays the floor F
    return 64 / F
def free_room(F, b, g):       # zero calldata to floor F; the free F-4 gas per byte buys b bytes per g gas
    return (1 + (F - STD_ZERO) * b / g) * 64 / F

# Published until Dec 2026: cl_compressed under EIP-8131 without EIP-8279 was the
# baseline scaled by the EL ratio (0.9691, 0.6461 with EIP-8311). That ignored the
# unpriced BAL: random SLOAD keys do not compress. CORRECTED replaces it with 0r0r
# calldata (10 gas per byte standard) plus random SLOAD keys and reservoir code.
CORRECTED = True
RES = S["cl_uncompressed"] - S["el_uncompressed"]   # state-reservoir code in the BAL (measured)

def k_model(ri, corrected=None):
    """k per measure for regime index ri = 8131 + 2*8279 + 4*8311."""
    corrected = CORRECTED if corrected is None else corrected
    a, b, c = ri & 1, ri & 2, ri & 4
    F = 96 if c else 64
    el_ideal = flat(F) if a else free_room(F, AUTH_B, AUTH_GAS)
    scale = el_ideal / free_room(64, AUTH_B, AUTH_GAS)
    k = {m: S[m] * scale for m in ("el_uncompressed", "el_compressed", "cl_compressed")}
    if not a and not b: cl = S["cl_uncompressed"] * scale
    elif a and not b:   cl = free_room(F, BAL_B, BAL_GAS)
    elif b and not a:   cl = free_room(F, AUTH_B, AUTH_GAS)
    else:               cl = flat(F)
    k["cl_uncompressed"] = cl
    if corrected and a and not b:
        k["cl_compressed"] = (1 + (F - 10) * 33 / 2100) * 64 / F + RES
    k["bal"] = flat(F) if b else S["bal"]
    k["engine_json"] = S["engine_json"] * cl / S["cl_uncompressed"]
    return k

def size(k, G):               # CSV cell: integer bytes at 200M, scaled linearly, rounded half-up
    b = round(k * GREF / 64)
    return (2 * b * G + GREF) // (2 * GREF)

# ---- Part 2: frame transactions --------------------------------------------
# The worst frame transaction is a row of leanSPHINCS proof frames. A proof
# byte pays r gas at the floor and 16 gas plus its share of the verification
# on the standard side. The gas in between is free and is spent on cold SLOADs,
# whose keys land in the BAL. Frame transactions carry no authorization list,
# so that free gas cannot buy EL block bytes. EIP-8131 as written does not
# price frames, so the proof rate applies under it as well. Under EIP-8311 the
# other frame bytes pay 96 and the proof rate stays r.
FLOORS = list(range(44, 65, 2))
CAP = 2**24
P, CLAIM = 6772, 2 + 40 + 40           # leanSPHINCS proof and claim bytes
VERIFY_LIMIT = 23500 + 100             # verifier cost + warm entry access; charged in full
BASE, PER_FRAME = 9000, 475
SLOAD_GAS, SLOAD_B = 2100, 33          # cold SLOAD; RLP of a 32-byte key in the BAL
OUTER = 110                            # tx fields and list headers outside the frames (not floor-priced)

def L(n):                               # rlp length of a string/list with n payload bytes (n > 1)
    return n + (1 if n < 56 else 2 if n < 256 else 3)
def frame_len(target, limits, value, data):
    return L(1 + 1 + target + L(limits) + value + (1 if data == 0 else L(data)))

PROOF_FRAME = frame_len(21, 3 + 1, 1, CLAIM + P)
VERIFY_FRAME = frame_len(1, 3 + 1, 1, 0)
SENDER_FRAME = frame_len(21, 4 + 1, 1, 0)
PROOF_STD = PER_FRAME + 4 * (42 * 4 + 40) + 16 * P + VERIFY_LIMIT

def frame_tx(F, r, sloads):
    """Largest frame tx: (EL bytes, BAL bytes, gas). F = floor per byte, r = proof floor."""
    best = None
    for n in range(1, 63):
        other = n * (PROOF_FRAME - P) + VERIFY_FRAME + (SENDER_FRAME if sloads else 0)
        floor = BASE + F * other + r * n * P
        if floor > CAP: break
        std = BASE + n * PROOF_STD + PER_FRAME + 200 + ((PER_FRAME + 3000) if sloads else 0)
        free = max(floor - std, 0)
        bal = SLOAD_B * (free // SLOAD_GAS) if sloads else 0
        gas = max(floor, std)
        el = n * PROOF_FRAME + VERIFY_FRAME + (SENDER_FRAME if sloads else 0) + OUTER
        cand = (el, bal, gas, n)
        if best is None or (el + bal) / gas > (best[0] + best[1]) / best[2]: best = cand
    return best

def frame_k(ri, r):
    """Frame-tx candidates per measure for regime ri = 8131 + 2*8279 + 4*8311."""
    b, c = ri & 2, ri & 4
    F = 96 if c else 64
    el, _, gas, _ = frame_tx(F, r, False)
    k_el = 64 * el / gas
    if b:                               # BAL bytes are metered: nothing rides for free
        k_cl = k_el
    else:
        el2, bal, gas2, _ = frame_tx(F, r, True)
        k_cl = 64 * (el2 + bal) / gas2 + RES
    return {"el_uncompressed": k_el, "el_compressed": k_el,
            "cl_uncompressed": k_cl, "cl_compressed": k_cl, "bal": 0.0}


def frame_factor(ri, r):
    """Factor on the published k when frame transactions with proof floor r exist."""
    F = 96 if ri & 4 else 64
    base, cand, full = k_model(ri), frame_k(ri, r), frame_k(ri, F)
    f = {}
    for m in MEAS[:4]:
        # A proof byte at the full floor F is never cheaper than calldata, so the
        # frame transaction counts only by what the discount adds over that.
        f[m] = max(1.0, cand[m] / max(base[m], full[m]))
    f["bal"] = 1.0
    f["engine_json"] = f["cl_uncompressed"]
    return f

if __name__ == "__main__":
    rows = list(csv.DictReader(open(HERE / "size_vs_gas.csv")))
    def mismatches(corrected):
        return sum(int(row[m + "_bytes"]) != size(k_model(REGIMES.index(row["regime"]), corrected)[m], int(row["gas_limit"]))
                   for row in rows for m in MEAS)
    n = len(rows) * len(MEAS)
    print(f"size_vs_gas.csv: {n - mismatches(False)}/{n} cells match the model as first published, "
          f"{n - mismatches(True)}/{n} the corrected model")
    if "--write" in __import__("sys").argv:
        with open(HERE / "size_vs_gas.csv", "w", newline="") as fh:
            w = csv.writer(fh, lineterminator="\r\n")
            w.writerow(["gas_limit", "regime"] + [m + "_bytes" for m in MEAS])
            for G in sorted({int(row["gas_limit"]) for row in rows}):
                for ri, name in enumerate(REGIMES):
                    w.writerow([G, name] + [size(k_model(ri)[m], G) for m in MEAS])
        print("wrote size_vs_gas.csv")

    with open(HERE / "frame_tx_k.csv", "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\r\n")
        w.writerow(["regime", "proof_floor_gas_per_byte"] + [m + "_bytes_per_64_gas" for m in MEAS])
        for ri, name in enumerate(REGIMES):
            for r in FLOORS:
                k, f = k_model(ri), frame_factor(ri, r)
                w.writerow([name, r] + [f"{k[m] * f[m]:.6f}" for m in MEAS])
    print("wrote frame_tx_k.csv")

    # table for index.html: FRAME[measure][regime][floor index]
    table = {m: [[round(frame_factor(ri, r)[m], 4) for r in FLOORS] for ri in range(8)] for m in MEAS[:4]}
    print("const FRAME = " + json.dumps(table).replace('"', "").replace("], [", "],[").replace("]],", "]],\n ") + ";")
