#!/usr/bin/env python3
"""sca_analyze.py -- TVLA (fixed-vs-random Welch t, 1st order, two halves) and known-input CPA.

  python scripts/board/sca_analyze.py results/board/sca_v0.npz

CPA: verify has no secret, so the model is the Hamming weight of each known message byte
(random set only). |rho| above 4.5/sqrt(n) is significant at roughly the TVLA level.
"""
import sys
import numpy as np

HW = np.array([bin(i).count("1") for i in range(256)], np.float64)


def welch(a, b):
    ma, mb = a.mean(0), b.mean(0)
    va, vb = a.var(0, ddof=1), b.var(0, ddof=1)
    return (ma - mb) / np.sqrt(va / len(a) + vb / len(b) + 1e-30)


def main():
    d = np.load(sys.argv[1])
    T = d["traces"].astype(np.float64); g = d["group"]; M = d["msgs"]
    n, S = T.shape
    print(f"{n} traces x {S} samples; fixed={int((g == 0).sum())} random={int((g == 1).sum())}; "
          f"fixed accepts {int(d['verdict'][g == 0].sum())}, cycles min/max {d['cycles'].min()}/{d['cycles'].max()}")
    # TVLA: two independent halves, a point "leaks" if |t| > 4.5 in both with the same sign
    h = np.arange(n) % 2
    t1 = welch(T[(g == 0) & (h == 0)], T[(g == 1) & (h == 0)])
    t2 = welch(T[(g == 0) & (h == 1)], T[(g == 1) & (h == 1)])
    tf = welch(T[g == 0], T[g == 1])
    both = (np.abs(t1) > 4.5) & (np.abs(t2) > 4.5) & (np.sign(t1) == np.sign(t2))
    print(f"TVLA: max|t| all={np.abs(tf).max():.1f} (at {int(np.abs(tf).argmax())}), "
          f"points |t|>4.5 in both halves: {int(both.sum())}/{S}"
          + (f", first {int(np.argmax(both))}, last {S - 1 - int(np.argmax(both[::-1]))}" if both.any() else ""))
    w = 1000
    print("max|t| per 1000 samples:", " ".join(f"{np.abs(tf[i:i + w]).max():.0f}" for i in range(0, S, w)))
    # CPA on the random set
    R = T[g == 1]; Mr = M[g == 1].astype(int); nr = len(R)
    Rc = (R - R.mean(0)) / (R.std(0) + 1e-30)
    thr = 4.5 / np.sqrt(nr)
    print(f"CPA (HW of message byte, {nr} traces, significance |rho|>{thr:.3f}):")
    best = []
    for j in range(Mr.shape[1]):
        h_ = HW[Mr[:, j]]; h_ = (h_ - h_.mean()) / h_.std()
        rho = (Rc * h_[:, None]).mean(0)
        k = int(np.abs(rho).argmax()); best.append((j, k, rho[k]))
    for j, k, r in best:
        print(f"  byte {j:2d}: max|rho|={abs(r):.3f} at sample {k}{'  *' if abs(r) > thr else ''}")
    np.savez_compressed(sys.argv[1].replace(".npz", "_analysis.npz"), t=tf, t1=t1, t2=t2)


if __name__ == "__main__":
    main()
