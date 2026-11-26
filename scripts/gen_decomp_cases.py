#!/usr/bin/env python3
"""Generate sig_decompress unit-test streams with expected results from a
line-by-line port of the reference comp_decode() (falcon round-3 codec.c).

Output sim/verify/decomp_cases.mem, per case:
  len_hi, len_lo, expect_valid, then len bytes, then 512 x 16-bit coefficient
  words (two's complement, only checked when expect_valid=1).
"""
import os
import random

N = 512
PADLEN = 666 - 41
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "sim", "verify", "decomp_cases.mem")


def comp_decode(buf):
    """Return list of N coefficients if buf decodes to exactly len(buf) bytes."""
    x, acc, acc_len, v = [], 0, 0, 0
    for _ in range(N):
        if v >= len(buf):
            return None
        acc = ((acc << 8) | buf[v]) & 0xFFFFFFFF
        v += 1
        b = acc >> acc_len
        s = b & 128
        m = b & 127
        while True:
            if acc_len == 0:
                if v >= len(buf):
                    return None
                acc = ((acc << 8) | buf[v]) & 0xFFFFFFFF
                v += 1
                acc_len = 8
            acc_len -= 1
            if (acc >> acc_len) & 1:
                break
            m += 128
            if m > 2047:
                return None
        if s and m == 0:
            return None
        x.append(-m if s else m)
    if acc & ((1 << acc_len) - 1):
        return None
    if v == len(buf):                      # unpadded: must consume all bytes
        return x
    # padded format (spec v1.2 3.11.3, falcon.c FALCON_SIG_PADDED): the rest
    # must be zero bytes and the total length exactly sbytelen - 41 = 625
    if len(buf) == PADLEN and not any(buf[v:]):
        return x
    return None


def comp_bits(x):
    """Unpadded bit string of the compressed encoding."""
    out = []
    for t in x:
        sg, m = (1, -t) if t < 0 else (0, t)
        out.append(str(sg) + format(m & 127, "07b") + "0" * (m >> 7) + "1")
    return "".join(out)


def pack(bitstr):
    bitstr += "0" * (-len(bitstr) % 8)
    return bytes(int(bitstr[i:i + 8], 2) for i in range(0, len(bitstr), 8))


def comp_encode(x):
    bits = []
    for t in x:
        s, m = (1, -t) if t < 0 else (0, t)
        bits.append(s)
        bits += [(m >> i) & 1 for i in range(6, -1, -1)]
        bits += [0] * (m >> 7) + [1]
    bits += [0] * (-len(bits) % 8)
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))


def main():
    rnd = random.Random(2061)
    cases = []
    def gauss_vec(scale):
        return [max(-2047, min(2047, int(rnd.gauss(0, scale)))) for _ in range(N)]
    good = comp_encode(gauss_vec(165))
    cases.append(good)                                    # typical signature
    big = [rnd.choice([2047, -2047, 1920, -1921, 0, 127, -128]) for _ in range(N)]
    cases.append(comp_encode(big))                        # extreme magnitudes
    cases.append(good[:-1])                               # truncated
    cases.append(good + b"\x00")                          # trailing zero byte
    # -0 in coefficient 0: sign=1, low7=0, terminator
    neg0 = comp_encode([0] + gauss_vec(100)[1:])
    neg0 = bytes([neg0[0] | 0x80]) + neg0[1:]
    cases.append(neg0)
    # magnitude 2048 (16 unary zeros) in coefficient 0, rest valid
    tail = comp_bits(gauss_vec(100)[1:])
    cases.append(pack("0" + "0000000" + "0" * 16 + "1" + tail))
    # 64 unary zeros: wraps the old 6-bit counter back to magnitude 0
    cases.append(pack("0" + "0000000" + "0" * 64 + "1" + tail))
    # control: same framing with a legal magnitude (15 zeros -> 1920)
    cases.append(pack("0" + "0000000" + "0" * 15 + "1" + tail))
    # non-zero padding bits in the last byte
    v = gauss_vec(165)
    enc = comp_encode(v)
    nbits = sum(8 + (abs(t) >> 7) + 1 for t in v)
    if nbits % 8:
        enc = enc[:-1] + bytes([enc[-1] | 1])
        cases.append(enc)
    # random corruptions of a valid stream
    for k in range(12):
        b = bytearray(comp_encode(gauss_vec(165)))
        b[rnd.randrange(len(b))] ^= 1 << rnd.randrange(8)
        cases.append(bytes(b))
    for k in range(4):
        cases.append(comp_encode(gauss_vec(rnd.choice([20, 165, 400]))))
    # padded format
    assert len(good) < PADLEN - 1
    cases.append(good + bytes(PADLEN - len(good)))                     # valid, padded
    cases.append(good + bytes(PADLEN - len(good) - 1) + b"\x01")      # non-zero pad byte
    cases.append(good + bytes(PADLEN - len(good) + 1))                 # one byte too long
    cases.append(good + bytes(PADLEN - len(good) - 1))                 # partial padding
    small = comp_encode(gauss_vec(20))
    cases.append(small + bytes(PADLEN - len(small)))                   # valid, long padding
    with open(OUT, "w", newline="\n") as fh:
        nvalid = 0
        for c in cases:
            exp = comp_decode(c)
            nvalid += exp is not None
            fh.write("%02x\n%02x\n%02x\n" % (len(c) >> 8, len(c) & 255, 1 if exp else 0))
            fh.writelines("%02x\n" % b for b in c)
            fh.writelines("%04x\n" % (t & 0xFFFF) for t in (exp or [0] * N))
    print("wrote %d cases (%d valid) to %s" % (len(cases), nvalid, OUT))


if __name__ == "__main__":
    main()
