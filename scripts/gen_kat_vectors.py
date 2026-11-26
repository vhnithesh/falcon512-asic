#!/usr/bin/env python3
"""Convert the official NIST Round-3 falcon512-KAT.rsp into per-vector .mem
files for the RTL testbenches.

For every KAT entry i (0..99) this writes into sim/kat/:
  vNN_pk.mem   897 public-key bytes exactly as in the KAT (0x09 header + 14-bit packed h)
  vNN_h.mem    512 decoded h coefficients (hex, one per line) -- used only by the
               testbench's independent reference product, never by the DUT
  vNN_sig.mem  stand-alone Falcon signature (spec v1.2 section 3.11.3):
               0x39 || nonce(40) || compressed s2.  The first two lines hold the
               byte length (big-endian) so the testbench knows how much to stream.
  vNN_msg.mem  message bytes; the first two lines hold the length.
  vNN_sk.mem   1281 secret-key bytes (0x59 header, f,g 6-bit, F 8-bit)
  vNN_seed.mem 48-byte DRBG seed of the entry (for documentation)
and kat_index.txt with "i mlen siglen".

The NIST "sm" layout is: siglen(2, BE) || nonce(40) || msg || 0x29 || comp(s2).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RSP = os.path.join(ROOT, "sim", "verify", "falcon512-KAT.rsp")
OUT = os.path.join(ROOT, "sim", "kat")
Q = 12289
N = 512


def parse_rsp(path):
    entries, cur = [], {}
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
            if "=" not in line:
                continue
            k, v = (s.strip() for s in line.split("=", 1))
            if k == "count" and cur:
                entries.append(cur)
                cur = {}
            cur[k] = v
    if cur:
        entries.append(cur)
    return entries


def decode_pk(pk):
    assert len(pk) == 897 and pk[0] == 0x09
    h, acc, acc_len, idx = [], 0, 0, 1
    while len(h) < N:
        acc = (acc << 8) | pk[idx]
        idx += 1
        acc_len += 8
        if acc_len >= 14:
            acc_len -= 14
            h.append((acc >> acc_len) & 0x3FFF)
    assert all(c < Q for c in h)
    return h


def write_bytes(path, data, with_len):
    with open(path, "w", newline="\n") as fh:
        if with_len:
            fh.write("%02x\n%02x\n" % ((len(data) >> 8) & 0xFF, len(data) & 0xFF))
        for b in data:
            fh.write("%02x\n" % b)


def main():
    entries = parse_rsp(RSP)
    if len(entries) != 100:
        sys.exit("expected 100 KAT entries, got %d" % len(entries))
    os.makedirs(OUT, exist_ok=True)
    # nonce || sign-seed (the two randombytes() calls of crypto_sign) and the
    # keygen SHAKE seed, recovered by scripts/ref/kat_dump.c into golden.txt
    golden = {}
    gpath = os.path.join(OUT, "golden.txt")
    if os.path.exists(gpath):
        for blk in open(gpath).read().split("count = ")[1:]:
            lines = blk.strip().split("\n")
            d = dict(l.split(" = ", 1) for l in lines[1:])
            golden[int(lines[0])] = d
    index = []
    for e in entries:
        i = int(e["count"])
        msg = bytes.fromhex(e["msg"]) if int(e["mlen"]) else b""
        pk = bytes.fromhex(e["pk"])
        sk = bytes.fromhex(e["sk"])
        sm = bytes.fromhex(e["sm"])
        assert len(msg) == int(e["mlen"]) and len(sm) == int(e["smlen"])
        siglen = (sm[0] << 8) | sm[1]
        nonce = sm[2:42]
        assert sm[42:42 + len(msg)] == msg
        esig = sm[42 + len(msg):]
        assert len(esig) == siglen and esig[0] == 0x29, "bad NIST framing at %d" % i
        sig = bytes([0x39]) + nonce + esig[1:]
        h = decode_pk(pk)
        assert sk[0] == 0x59 and len(sk) == 1281
        tag = "v%02d" % i
        write_bytes(os.path.join(OUT, tag + "_pk.mem"), pk, False)
        write_bytes(os.path.join(OUT, tag + "_sk.mem"), sk, False)
        write_bytes(os.path.join(OUT, tag + "_sig.mem"), sig, True)
        write_bytes(os.path.join(OUT, tag + "_msg.mem"), msg, True)
        write_bytes(os.path.join(OUT, tag + "_seed.mem"), bytes.fromhex(e["seed"]), False)
        with open(os.path.join(OUT, tag + "_h.mem"), "w", newline="\n") as fh:
            fh.writelines("%04x\n" % c for c in h)
        if i in golden:
            g = golden[i]
            assert g["sm"] == e["sm"] and g["pk"] == e["pk"] and g["sk"] == e["sk"]
            write_bytes(os.path.join(OUT, tag + "_rnd.mem"),
                        bytes.fromhex(g["nonce"]) + bytes.fromhex(g["sign_seed"]), False)
            assert bytes.fromhex(g["nonce"]) == nonce
            write_bytes(os.path.join(OUT, tag + "_kgseed.mem"), bytes.fromhex(g["kg_seed"]), False)
        index.append("%d %d %d" % (i, len(msg), len(sig)))
    with open(os.path.join(OUT, "kat_index.txt"), "w", newline="\n") as fh:
        fh.write("\n".join(index) + "\n")
    print("wrote %d KAT vectors to %s (max msg %d bytes, max sig %d bytes)" % (
        len(entries), OUT, max(int(x.split()[1]) for x in index),
        max(int(x.split()[2]) for x in index)))


if __name__ == "__main__":
    main()
