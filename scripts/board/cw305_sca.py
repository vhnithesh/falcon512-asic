#!/usr/bin/env python3
"""cw305_sca.py -- Husky power capture on the CW305 Falcon verify bitstream.

  D:/eda/cw_venv/Scripts/python.exe scripts/board/cw305_sca.py --n 2000 --out results/board/sca_v0.npz

KAT entry 0 (pk, sig fixed). Per trace a coin flip picks FIXED (official message) or RANDOM
(random message of the same length) -> TVLA fixed-vs-random set. Random-set traces also feed
a known-input CPA (verify has no secret: the target is the HW of the streamed message byte 0).
Trigger: tio_trigger (high from start to done) on Husky tio4. Clock: everything on usb_clk.
"""
import argparse, os, random, sys, time
import numpy as np
sys.path.insert(0, os.path.dirname(__file__))
from cw305_verify import Board, mem, R_STATUS


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bit", default="build/vivado/cw305_verify/cw305_falcon_verify.bit")
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--samples", type=int, default=30000)
    ap.add_argument("--fs", type=float, default=25e6, help="clkgen; ADC = 4x")
    ap.add_argument("--gain", type=float, default=20)
    ap.add_argument("--out", default="results/board/sca_v0.npz")
    a = ap.parse_args()
    import chipwhisperer as cw
    scope = cw.scope()
    scope.gain.db = a.gain
    scope.adc.samples = a.samples
    scope.adc.offset = 0
    scope.clock.clkgen_src = "system"
    scope.clock.adc_mul = 4
    scope.clock.clkgen_freq = a.fs
    scope.clock.reset_adc()
    time.sleep(0.2)
    scope.trigger.triggers = "tio4"
    print("adc locked:", scope.clock.adc_locked, "adc freq:", scope.clock.adc_freq)
    b = Board(a.bit)
    pk = mem("sim/kat/v00_pk.mem")
    s = mem("sim/kat/v00_sig.mem"); sig = s[2:2 + (s[0] << 8 | s[1])]
    m = mem("sim/kat/v00_msg.mem"); msg = m[2:2 + (m[0] << 8 | m[1])]
    rng = random.Random(1)
    T = np.zeros((a.n, a.samples), np.float32); grp = np.zeros(a.n, np.int8)
    msgs = np.zeros((a.n, len(msg)), np.uint8); ver = np.zeros(a.n, np.int8); cyc = np.zeros(a.n, np.int32)
    k = 0; t0 = time.time(); miss = 0
    while k < a.n:
        g = rng.getrandbits(1)
        mm = msg if g == 0 else bytes(rng.getrandbits(8) for _ in msg)
        # upload, then arm and GO with no USB traffic until the trace is captured
        b.wr(3, len(pk).to_bytes(2, "little") + len(sig).to_bytes(2, "little") + len(mm).to_bytes(2, "little"))
        b.load(4, pk, getattr(b, "_pk", None)); b._pk = pk
        b.load(5, sig, getattr(b, "_sig", None)); b._sig = sig
        b.load(6, mm, getattr(b, "_msg", None)); b._msg = mm
        scope.arm()
        b.wr(1, [0, 1])
        if scope.capture():
            miss += 1
            if miss > 20: sys.exit("too many trigger timeouts")
            continue
        st = b.rd(R_STATUS, 9)
        tr = scope.get_last_trace()
        T[k] = tr; grp[k] = g; msgs[k] = np.frombuffer(mm, np.uint8)
        ver[k] = st[0] >> 3 & 1; cyc[k] = int.from_bytes(st[1:5], "little")
        k += 1
        if k % 250 == 0:
            print(f"{k}/{a.n} traces, {time.time() - t0:.0f} s", flush=True)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    np.savez_compressed(a.out, traces=T, group=grp, msgs=msgs, verdict=ver, cycles=cyc,
                        fs=4 * a.fs, gain=a.gain)
    print("saved", a.out, "fixed-set accepts:", int(ver[grp == 0].sum()), "/", int((grp == 0).sum()),
          "random-set accepts:", int(ver[grp == 1].sum()))
    scope.dis()


if __name__ == "__main__":
    main()
