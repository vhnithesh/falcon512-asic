#!/usr/bin/env python3
"""cw305_verify.py -- run Falcon-512 NIST KAT verification on the CW305-A100.

  D:/eda/cw_venv/Scripts/python.exe scripts/board/cw305_verify.py \
      --bit build/vivado/cw305_verify/cw305_falcon_verify.bit --first 0 --last 99

Per KAT entry: accept the official (pk, sm) pair, reject a 1-bit-tampered message and
a 1-bit-tampered signature. Vectors: sim/kat/vNN_{pk,sig,msg}.mem (first 2 bytes of
sig/msg = big-endian length). Register map: src/board/cw305_falcon_verify_top.v.
"""
import argparse, sys, time

CHUNK = int(__import__("os").environ.get("CW_CHUNK", "32"))
R_ID, R_CTRL, R_PAGE, R_LEN, R_PK, R_SIG, R_MSG, R_STATUS = range(8)


def mem(path):
    return bytes(int(t, 16) for t in open(path).read().split())


class Board:
    def __init__(self, bit):
        import chipwhisperer as cw
        if bit:
            self.t = cw.target(None, cw.targets.CW305, bsfile=bit, force=True, fpga_id="100t")
        else:                                       # already programmed
            self.t = cw.target(None, cw.targets.CW305, force=False, fpga_id="100t")
        self.t.clkusbautooff = False
        assert self.t.bytecount_size == 7, self.t.bytecount_size
        ident = self.rd(R_ID, 4)
        assert ident == b"FV51", f"unexpected ID {ident!r}"
        self.wr(R_CTRL, [1]); self.wr(R_CTRL, [0])

    def wr(self, reg, data):
        self.t.fpga_write(reg, list(data))   # CW 7.x shifts by bytecount_size itself

    def rd(self, reg, n):
        return bytes(self.t.fpga_read(reg, n))

    def load(self, reg, data, old=None):
        for p in range(0, len(data), 128):
            chunk = data[p:p + 128]
            if old is not None and old[p:p + 128] == chunk:
                continue
            self.wr(R_PAGE, [p // 128])
            # 128-byte bursts corrupt on the board: write CHUNK bytes at explicit byte offsets
            for o in range(0, len(chunk), CHUNK):
                self.t._naeusb.cmdWriteMem((reg << 7) | o, list(chunk[o:o + CHUNK]))

    def run(self, pk, sig, msg, timeout=5.0):
        self.wr(R_LEN, len(pk).to_bytes(2, "little") + len(sig).to_bytes(2, "little")
                + len(msg).to_bytes(2, "little"))
        self.load(R_PK, pk, getattr(self, "_pk", None)); self._pk = pk
        self.load(R_SIG, sig, getattr(self, "_sig", None)); self._sig = sig
        self.load(R_MSG, msg, getattr(self, "_msg", None)); self._msg = msg
        self.wr(R_CTRL, [0, 1])                     # byte1 write = GO (byte0 keeps reset off)
        t0 = time.time()
        while True:
            s = self.rd(R_STATUS, 9)
            if s[0] & 1:
                break
            if time.time() - t0 > timeout:
                raise TimeoutError(f"status {s.hex()}")
        return dict(verdict=s[0] >> 3 & 1, pk_ok=s[0] >> 2 & 1, tmo=s[0] >> 4 & 1,
                    cyc=int.from_bytes(s[1:5], "little"), cyc_all=int.from_bytes(s[5:9], "little"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bit", default="build/vivado/cw305_verify/cw305_falcon_verify.bit")
    ap.add_argument("--first", type=int, default=0)
    ap.add_argument("--last", type=int, default=99)
    ap.add_argument("--out", default="results/board/cw305_verify_kat.csv")
    a = ap.parse_args()
    b = Board(a.bit)
    print("usb_clk freq (Hz):", getattr(b.t, "clkusb_freq", "n/a") if hasattr(b.t, "clkusb_freq") else "n/a")
    import os
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    fails = 0; rows = ["entry,case,expect,verdict,pk_ok,timeout,cycles_run,cycles_total"]
    for v in range(a.first, a.last + 1):
        pk = mem(f"sim/kat/v{v:02d}_pk.mem")
        s = mem(f"sim/kat/v{v:02d}_sig.mem"); sig = s[2:2 + (s[0] << 8 | s[1])]
        m = mem(f"sim/kat/v{v:02d}_msg.mem"); msg = m[2:2 + (m[0] << 8 | m[1])]
        i = 41 + (v * 37) % (len(sig) - 41)
        bad_sig = sig[:i] + bytes([sig[i] ^ (1 << (v % 8))]) + sig[i + 1:]
        j = (v * 13) % len(msg)
        bad_msg = msg[:j] + bytes([msg[j] ^ 4]) + msg[j + 1:]
        for case, (pp, ss, mm, exp) in {"ok": (pk, sig, msg, 1), "bad_sig": (pk, bad_sig, msg, 0),
                                          "bad_msg": (pk, sig, bad_msg, 0)}.items():
            r = b.run(pp, ss, mm)
            ok = r["verdict"] == exp and not r["tmo"]
            fails += not ok
            rows.append(f"{v},{case},{exp},{r['verdict']},{r['pk_ok']},{r['tmo']},{r['cyc']},{r['cyc_all']}")
            if not ok:
                print("FAIL", rows[-1])
        print(f"entry {v}: {rows[-3].split(',')[6]} cycles (accept), fails so far {fails}", flush=True)
    open(a.out, "w").write("\n".join(rows) + "\n")
    n = 3 * (a.last - a.first + 1)
    print(f"BOARD_RESULT {n - fails}/{n} cases correct -> {a.out}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
