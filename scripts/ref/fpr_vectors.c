/*
 * fpr_vectors.c -- test vectors for fpr_alu.v, computed with the unmodified
 * Falcon Round-3 reference fpr.c (falcon512int). Output lines:
 *   <op> <a> <b> <expected>        (all hex, 16 digits; op decimal)
 * op 14 = full fpr_expm_p63(a=x, b=ccs) (TB composes it from ALU ops).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "inner.h"

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd64(void) {
    rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs;
}
static double rndd(void) {
    /* random magnitude 2^-40 .. 2^40, random sign, random mantissa */
    int e = (int)(rnd64() % 81) - 40;
    double m = 1.0 + (double)(rnd64() >> 11) / 9007199254740992.0;
    double v = ldexp(m, e);
    return (rnd64() & 1) ? -v : v;
}
static uint64_t d2u(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }

static const uint64_t C[] = {
    0x00000004741183A3u, 0x00000036548CFC06u, 0x0000024FDCBF140Au,
    0x0000171D939DE045u, 0x0000D00CF58F6F84u, 0x000680681CF796E3u,
    0x002D82D8305B0FEAu, 0x011111110E066FD0u, 0x0555555555070F00u,
    0x155555555581FF00u, 0x400000000002B400u, 0x7FFFFFFFFFFF4800u,
    0x8000000000000000u };
static uint64_t mulhi(uint64_t z, uint64_t y) {
    uint32_t z0 = (uint32_t)z, z1 = (uint32_t)(z >> 32);
    uint32_t y0 = (uint32_t)y, y1 = (uint32_t)(y >> 32);
    uint64_t a = ((uint64_t)z0 * y1) + (((uint64_t)z0 * y0) >> 32);
    uint64_t b = ((uint64_t)z1 * y0);
    uint64_t c = (a >> 32) + (b >> 32);
    c += (((uint64_t)(uint32_t)a + (uint64_t)(uint32_t)b) >> 32);
    c += (uint64_t)z1 * y1;
    return c;
}
static uint64_t poly(uint64_t z) {
    uint64_t y = C[0];
    for (int u = 1; u < 13; u++) y = C[u] - mulhi(z, y);
    return y;
}
static void out(int op, uint64_t a, uint64_t b, uint64_t r) {
    printf("%d %016llx %016llx %016llx\n", op,
        (unsigned long long)a, (unsigned long long)b, (unsigned long long)r);
}

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 2000;
    uint64_t edge[] = { 0, 0x8000000000000000ull, d2u(1.0), d2u(-1.0), d2u(0.5),
        d2u(-0.5), d2u(1.5), d2u(2.5), d2u(-2.5), d2u(3.5), d2u(12289.0),
        d2u(1e-300), d2u(1e300), d2u(4503599627370496.0), d2u(-4503599627370497.0),
        d2u(0.49999999999999994), d2u(-0.49999999999999994), d2u(9.2e18), d2u(-9.2e18) };
    int ne = sizeof edge / sizeof edge[0];
    for (int i = 0; i < ne; i++)
        for (int j = 0; j < ne; j++) {
            uint64_t a = edge[i], b = edge[j];
            out(0, a, b, fpr_add(a, b));
            out(1, a, b, fpr_sub(a, b));
            out(2, a, b, fpr_mul(a, b));
            if ((b & 0x7FF0000000000000ull) != 0 && (b & 0x7FFFFFFFFFFFFFFFull) < d2u(1e200)
                && (a & 0x7FFFFFFFFFFFFFFFull) < d2u(1e200))
                out(3, a, b, fpr_div(a, b));
        }
    for (int i = 0; i < ne; i++) {
        uint64_t a = edge[i];
        if (!(a >> 63)) out(4, a, 0, fpr_sqrt(a));
        if ((a & 0x7FFFFFFFFFFFFFFFull) < d2u(9e18)) {
            out(6, a, 0, (uint64_t)fpr_rint(a));
            out(7, a, 0, (uint64_t)fpr_floor(a));
            out(8, a, 0, (uint64_t)fpr_trunc(a));
        }
        out(9, a, 0, fpr_half(a));
        out(10, a, 0, fpr_double(a));
        out(11, a, 0, fpr_neg(a));
    }
    int64_t ints[] = { 0, 1, -1, 2, -2, 12289, -12289, 127, -128, 4096, (int64_t)1 << 52,
        ((int64_t)1 << 53) + 1, -(((int64_t)1 << 53) + 1), INT64_MAX, INT64_MIN + 1, 0x123456789ABCDEFll };
    for (unsigned i = 0; i < sizeof ints / sizeof ints[0]; i++)
        out(5, (uint64_t)ints[i], 0, fpr_of(ints[i]));
    for (int k = 0; k < n; k++) {
        uint64_t a = d2u(rndd()), b = d2u(rndd());
        /* bias some pairs to nearly cancel / large exponent gaps */
        if (k % 7 == 0) b = a ^ 0x8000000000000000ull ^ (rnd64() & 0xFF);
        if (k % 11 == 0) b = d2u(ldexp(1.0 + (double)(rnd64() >> 12) / 4503599627370496.0, -60 + (int)(rnd64() % 20)));
        out(0, a, b, fpr_add(a, b));
        out(1, a, b, fpr_sub(a, b));
        out(2, a, b, fpr_mul(a, b));
        out(3, a, b, fpr_div(a, b));
        uint64_t p = a & 0x7FFFFFFFFFFFFFFFull;
        out(4, p, 0, fpr_sqrt(p));
        int64_t iv = (int64_t)(rnd64() >> (rnd64() % 64));
        if (k & 1) iv = -iv;
        out(5, (uint64_t)iv, 0, fpr_of(iv));
        /* rounding: values with fractional .5 ties and near-ties */
        double r = (double)((int64_t)(rnd64() % 100000) - 50000) + ((k % 3) ? 0.5 : rndd() * 1e-3);
        if (k % 5 == 0) r = rndd();
        out(6, d2u(r), 0, (uint64_t)fpr_rint(d2u(r)));
        out(7, d2u(r), 0, (uint64_t)fpr_floor(d2u(r)));
        out(8, d2u(r), 0, (uint64_t)fpr_trunc(d2u(r)));
        out(9, a, 0, fpr_half(a));
        out(10, a, 0, fpr_double(a));
        uint64_t z = rnd64() & ~1ull, y = rnd64();
        out(12, z, 0, poly(z));
        out(13, z, y, mulhi(z, y));
        /* full expm_p63: x in [0, ln2), ccs in (0, 1] as in the sampler */
        double xx = (double)(rnd64() >> 11) / 9007199254740992.0 * 0.6931471805599453;
        double cc = 0.3 + (double)(rnd64() >> 11) / 9007199254740992.0 * 0.7;
        out(14, d2u(xx), d2u(cc), fpr_expm_p63(d2u(xx), d2u(cc)));
    }
    return 0;
}
