/*
 * keygen_prog.c -- static command program for the hardware NTRU solver.
 *
 * gen_program() emits the complete solve_NTRU of Falcon-512 as a fixed list
 * of kernel commands (everything that controls the reference algorithm --
 * slen/dlen/llen, FGlen, rlen, scale_k, dc/pdc -- depends only on the
 * depth, never on data). exec() is a C interpreter whose kernels have
 * exactly the semantics of the RTL kernels (zint_engine / fpoly_engine /
 * bridge). Validation: keygen with solve_NTRU := exec(program) must equal
 * the reference Zf(keygen) (f,g,F,G,h) on the KAT seeds.
 *
 *   keygen_prog check [n_random]   validate
 *   keygen_prog rom                print the program ROM (hex, one cmd/line)
 *   keygen_prog list               human-readable listing
 */
#include "keygen.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "katrng.h"

/* ------------------------------------------------------------------ ISA */
enum {
    /* fpoly_engine kernels (same ids as RTL) */
    F_ADD = 0, F_SUB, F_NEG, F_MULCONST, F_COPY, F_RINT, F_SMALL2FP, F_ZERO,
    F_MULFFT, F_MULADJ, F_MULSELFADJ, F_LDL, F_SPLIT, F_MERGE, F_FFT, F_IFFT, F_LEAF,
    F_INVNORM2 = 18, F_MULAUTOADJ = 19, F_DIVAUTOADJ = 20,
    /* zint_engine kernels */
    Z_FILL = 32, Z_COPY, Z_CONV, Z_LOADSMALL, Z_INV, Z_SUBU, Z_MULQ, Z_SUBSCALED,
    Z_SIGNEXT, Z_COMPACT, Z_ADJ, Z_MODP, Z_CMPQ, Z_RANGE, Z_POSODD,
    /* bridge kernels */
    B_BIG2FP = 48, B_FP2K, B_RINTOF63, B_FP2U32, B_BNORM,
    C_END = 63
};
typedef struct {
    int op, logn;
    uint32_t a, b, c;     /* addresses (zint words or fpr words) */
    uint64_t p0, p1;      /* packed parameters / constant */
} cmd_t;
static cmd_t prog[65536];
static int nprog = 0, solve_pc = 0;
static void E(int op, int logn, uint32_t a, uint32_t b, uint32_t c, uint64_t p0, uint64_t p1) {
    prog[nprog++] = (cmd_t){ op, logn, a, b, c, p0, p1 };
}
/* ZCONV parameter packing: p0 = dlen|ds<<10|alen<<20|as<<30|blen<<40|bs<<50 ; p1 = sgn<<1|sh */
static uint64_t PK6(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    return a | b << 10 | c << 20 | d << 30 | e << 40 | f << 50;
}
#define FIELD(x, i) ((unsigned)(((x) >> (10 * (i))) & 1023))

/* ------------------------------------------------------- memory map */
/* zint RAM (32-bit words) */
#define ZN_BASE   0          /* field norms f_d, g_d, d = 0..9 */
#define ZW_BASE   3648       /* solver work area (reference tmp layout); ZN ends at 3648 */
#define ZB_BASE   5568       /* F,G copy of the previous depth (ZW peak 1920 words at depth 2) */
#define ZR_WORDS  8192       /* zint RAM size (all addresses written must stay below) */
static uint32_t zn_addr[11][2];
/* fp RAM (64-bit words): reduction / depth-1 / depth-0 arrays */
#define FP_BASE 0

static void layout_norms(void) {
    uint32_t a = ZN_BASE;
    for (int d = 0; d <= 9; d++)
        for (int w = 0; w < 2; w++) { zn_addr[d][w] = a; a += (512u >> d) * MAX_BL_SMALL[d]; }
}

/* ------------------------------------------------------- generator */
static void gen_lift(uint32_t out, size_t llen, uint32_t Fp, size_t dlen, uint32_t g, size_t slen, size_t n) {
    size_t m = n >> 1;
    E(Z_FILL, 0, out, 0, 0, n * llen, 0);
    E(Z_CONV, 0, out, Fp, g, PK6(llen, 2 * llen, dlen, dlen, slen, 2 * slen), (uint64_t)m << 2 | 0 << 1 | 0);
    E(Z_CONV, 0, out + llen, Fp, g + slen, PK6(llen, 2 * llen, dlen, dlen, slen, 2 * slen), (uint64_t)m << 2 | 1 << 1 | 0);
}
static void gen_program(void) {
    const unsigned logn = 9;
    const size_t n = 512;
    nprog = 0;
    layout_norms();
    /* section 1: candidate check (keygen.c: B0 norm bound via FFT) */
    {
        uint32_t r1 = 0, r2 = 512, r3 = 1024;
        E(F_SMALL2FP, 9, r1, 0, 0, 0, 0); E(F_SMALL2FP, 9, r2, 0, 0, 1, 0);
        E(F_FFT, 9, r1, 0, 0, 0, 0); E(F_FFT, 9, r2, 0, 0, 0, 0);
        E(F_INVNORM2, 9, r3, r1, r2, 0, 0);
        E(F_NEG, 8, r1 + 256, 0, 0, 0, 0); E(F_NEG, 8, r2 + 256, 0, 0, 0, 0);
        E(F_MULCONST, 9, r1, 0, 0, fpr_q, 0); E(F_MULCONST, 9, r2, 0, 0, fpr_q, 0);
        E(F_MULAUTOADJ, 9, r1, r3, 0, 0, 0); E(F_MULAUTOADJ, 9, r2, r3, 0, 0, 0);
        E(F_IFFT, 9, r1, 0, 0, 0, 0); E(F_MULCONST, 9, r1, 0, 0, fpr_p2_tab[9], 0);
        E(F_IFFT, 9, r2, 0, 0, 0, 0); E(F_MULCONST, 9, r2, 0, 0, fpr_p2_tab[9], 0);
        E(B_BNORM, 9, r1, r2, 0, 0, 0);
        E(C_END, 0, 0, 0, 0, 0, 0);
    }
    solve_pc = nprog;
    /* f, g (int8) -> 1-limb zint at depth 0 */
    E(Z_LOADSMALL, 9, zn_addr[0][0], 0, 0, 0, 0);
    E(Z_LOADSMALL, 9, zn_addr[0][1], 0, 0, 0, 1);
    /* field norms N(f) = f0^2 - y f1^2 */
    for (unsigned d = 0; d < logn; d++) {
        size_t nd = n >> d, m = nd >> 1, sl = MAX_BL_SMALL[d], tl = MAX_BL_SMALL[d + 1];
        for (int w = 0; w < 2; w++) {
            uint32_t o = zn_addr[d + 1][w], f = zn_addr[d][w];
            E(Z_FILL, 0, o, 0, 0, m * tl, 0);
            E(Z_CONV, 0, o, f, f, PK6(tl, tl, sl, 2 * sl, sl, 2 * sl), (uint64_t)m << 2 | 0 << 1 | 0);
            E(Z_CONV, 0, o, f + sl, f + sl, PK6(tl, tl, sl, 2 * sl, sl, 2 * sl), (uint64_t)m << 2 | 1 << 1 | 1);
        }
    }
    /* deepest: x = Res f, y = Res g ; G' = x^-1 mod y ; F' = x - (y^-1 mod x) ; times q */
    {
        size_t len = MAX_BL_SMALL[logn];
        uint32_t Fp = ZW_BASE, Gp = Fp + len, xf = zn_addr[logn][0], yg = zn_addr[logn][1], inv = ZB_BASE;
        E(Z_POSODD, 0, xf, yg, 0, len, 0);
        /* BEZOUT (reference zint_bezout): x*u - y*v = 1 -> Gp = u = x^-1 mod y,
           Fp = v = x - (y^-1 mod x); p1 = address of v */
        E(Z_INV, 0, Gp, xf, yg, len, Fp);
        (void)inv;
        E(Z_MULQ, 0, Fp, 0, 0, len, 0);
        E(Z_MULQ, 0, Gp, 0, 0, len, 0);
    }
    /* intermediate depths 8..2 */
    for (unsigned depth = logn - 1; depth >= 2; depth--) {
        unsigned lg = logn - depth;
        size_t nn = (size_t)1 << lg, hn = nn >> 1;
        size_t slen = MAX_BL_SMALL[depth], dlen = MAX_BL_SMALL[depth + 1], llen = MAX_BL_LARGE[depth];
        uint32_t Fd = ZB_BASE, Gd = Fd + hn * dlen;
        uint32_t Ft = ZW_BASE, Gt = Ft + nn * llen, ft = Gt + nn * llen, gt = ft + nn * slen, kz = gt + nn * slen;
        E(Z_COPY, 0, Fd, ZW_BASE, 0, 2 * hn * dlen, 0);
        gen_lift(Ft, llen, Fd, dlen, zn_addr[depth][1], slen, nn);
        gen_lift(Gt, llen, Gd, dlen, zn_addr[depth][0], slen, nn);
        E(Z_COPY, 0, ft, zn_addr[depth][0], 0, nn * slen, 0);
        E(Z_COPY, 0, gt, zn_addr[depth][1], 0, nn * slen, 0);
        /* fp arrays (fp RAM): rt3, rt4, rt5, rt1, rt2 */
        uint32_t rt3 = FP_BASE, rt4 = rt3 + nn, rt5 = rt4 + nn, rt1 = rt5 + nn, rt2 = rt1 + nn;
        size_t rlen = (slen > 10) ? 10 : slen;
        E(B_BIG2FP, lg, rt3, ft + slen - rlen, 0, rlen, slen);
        E(B_BIG2FP, lg, rt4, gt + slen - rlen, 0, rlen, slen);
        int scale_fg = 31 * (int)(slen - rlen);
        int minbl_fg = BITLENGTH[depth].avg - 6 * BITLENGTH[depth].std;
        int maxbl_fg = BITLENGTH[depth].avg + 6 * BITLENGTH[depth].std;
        E(F_FFT, lg, rt3, 0, 0, 0, 0); E(F_FFT, lg, rt4, 0, 0, 0, 0);
        E(F_INVNORM2, lg, rt5, rt3, rt4, 0, 0);
        E(F_NEG, lg - 1, rt3 + hn, 0, 0, 0, 0);           /* poly_adj_fft */
        E(F_NEG, lg - 1, rt4 + hn, 0, 0, 0, 0);
        size_t FGlen = llen;
        int maxbl_FG = 31 * (int)llen, scale_k = maxbl_FG - minbl_fg;
        for (;;) {
            size_t rl = (FGlen > 10) ? 10 : FGlen;
            int scale_FG = 31 * (int)(FGlen - rl);
            E(B_BIG2FP, lg, rt1, Ft + FGlen - rl, 0, rl, llen);
            E(B_BIG2FP, lg, rt2, Gt + FGlen - rl, 0, rl, llen);
            E(F_FFT, lg, rt1, 0, 0, 0, 0); E(F_FFT, lg, rt2, 0, 0, 0, 0);
            E(F_MULFFT, lg, rt1, rt3, 0, 0, 0); E(F_MULFFT, lg, rt2, rt4, 0, 0, 0);
            E(F_ADD, lg, rt2, rt1, 0, 0, 0);
            E(F_MULAUTOADJ, lg, rt2, rt5, 0, 0, 0);
            E(F_IFFT, lg, rt2, 0, 0, 0, 0);
            E(F_MULCONST, lg, rt2, 0, 0, fpr_p2_tab[lg], 0);
            int dc = scale_k - scale_FG + scale_fg;
            fpr pt, pdc = fpr_one;
            if (dc < 0) { dc = -dc; pt = fpr_two; } else pt = fpr_onehalf;
            while (dc != 0) { if (dc & 1) pdc = fpr_mul(pdc, pt); dc >>= 1; pt = fpr_sqr(pt); }
            E(F_MULCONST, lg, rt2, 0, 0, pdc, 0);           /* xv = rt2[u] * pdc */
            E(B_FP2K, lg, kz, rt2, 0, 1, 1);                /* k = rint(xv), |xv| < 2^31-1 */
            uint32_t sch = (uint32_t)(scale_k / 31), scl = (uint32_t)(scale_k % 31);
            uint64_t ps = (uint64_t)FGlen | (uint64_t)llen << 10 | (uint64_t)slen << 20 |
                          (uint64_t)slen << 30 | (uint64_t)sch << 40 | (uint64_t)scl << 50;
            E(Z_SUBSCALED, lg, Ft, ft, kz, ps, 0);
            E(Z_SUBSCALED, lg, Gt, gt, kz, ps, 0);
            int new_maxbl_FG = scale_k + maxbl_fg + 10;
            if (new_maxbl_FG < maxbl_FG) {
                maxbl_FG = new_maxbl_FG;
                if ((int)FGlen * 31 >= maxbl_FG + 31) FGlen--;
            }
            if (scale_k <= 0) break;
            scale_k -= 25;
            if (scale_k < 0) scale_k = 0;
        }
        if (FGlen < slen) {
            E(Z_SIGNEXT, lg, Ft, 0, 0, FGlen | (uint64_t)slen << 10 | (uint64_t)llen << 20, 0);
            E(Z_SIGNEXT, lg, Gt, 0, 0, FGlen | (uint64_t)slen << 10 | (uint64_t)llen << 20, 0);
        }
        E(Z_COMPACT, 0, ZW_BASE, ZW_BASE, 0, (uint64_t)(nn << 1) | (uint64_t)slen << 10 | (uint64_t)llen << 20, 0);
    }
    /* depth 1 */
    {
        unsigned lg = logn - 1;
        size_t nn = (size_t)1 << lg, hn = nn >> 1;
        size_t slen = MAX_BL_SMALL[1], dlen = MAX_BL_SMALL[2], llen = MAX_BL_LARGE[1];
        uint32_t Fd = ZB_BASE, Gd = Fd + hn * dlen;
        uint32_t Ft = ZW_BASE, Gt = Ft + llen * nn;
        E(Z_COPY, 0, Fd, ZW_BASE, 0, 2 * hn * dlen, 0);
        gen_lift(Ft, llen, Fd, dlen, zn_addr[1][1], slen, nn);
        gen_lift(Gt, llen, Gd, dlen, zn_addr[1][0], slen, nn);
        uint32_t rt1 = FP_BASE, rt2 = rt1 + nn, rt3 = rt2 + nn, rt4 = rt3 + nn, rt5 = rt4 + nn, rt6 = rt5 + nn, rtx = rt6 + nn;
        E(B_BIG2FP, lg, rt1, Ft, 0, llen, llen);
        E(B_BIG2FP, lg, rt2, Gt, 0, llen, llen);
        E(B_BIG2FP, lg, rt3, zn_addr[1][0], 0, slen, slen);
        E(B_BIG2FP, lg, rt4, zn_addr[1][1], 0, slen, slen);
        E(F_FFT, lg, rt1, 0, 0, 0, 0); E(F_FFT, lg, rt2, 0, 0, 0, 0);
        E(F_FFT, lg, rt3, 0, 0, 0, 0); E(F_FFT, lg, rt4, 0, 0, 0, 0);
        /* rt5 = rt1*adj(rt3) + rt2*adj(rt4)   (poly_add_muladj_fft) */
        E(F_COPY, lg, rt5, rt1, 0, 0, 0); E(F_MULADJ, lg, rt5, rt3, 0, 0, 0);
        E(F_COPY, lg, rtx, rt2, 0, 0, 0); E(F_MULADJ, lg, rtx, rt4, 0, 0, 0);
        E(F_ADD, lg, rt5, rtx, 0, 0, 0);
        E(F_INVNORM2, lg, rt6, rt3, rt4, 0, 0);
        E(F_MULAUTOADJ, lg, rt5, rt6, 0, 0, 0);
        E(F_IFFT, lg, rt5, 0, 0, 0, 0); E(F_MULCONST, lg, rt5, 0, 0, fpr_p2_tab[lg], 0);
        E(B_RINTOF63, lg, rt5, 0, 0, 0, 0);
        E(F_FFT, lg, rt5, 0, 0, 0, 0);
        E(F_MULFFT, lg, rt3, rt5, 0, 0, 0); E(F_MULFFT, lg, rt4, rt5, 0, 0, 0);
        E(F_SUB, lg, rt1, rt3, 0, 0, 0); E(F_SUB, lg, rt2, rt4, 0, 0, 0);
        E(F_IFFT, lg, rt1, 0, 0, 0, 0); E(F_MULCONST, lg, rt1, 0, 0, fpr_p2_tab[lg], 0);
        E(F_IFFT, lg, rt2, 0, 0, 0, 0); E(F_MULCONST, lg, rt2, 0, 0, fpr_p2_tab[lg], 0);
        E(B_FP2U32, lg, ZW_BASE, rt1, 0, 0, 0);
        E(B_FP2U32, lg, ZW_BASE + nn, rt2, 0, 0, 0);
    }
    /* depth 0 (exact lift, mod-p centring, FP rounding)
       Liveness-packed into 0..8191: f0,g0 stay at ZN (0..1023); everything
       else of ZN/ZW is dead here and reused. Fa/Ga are computed in place on
       Fl/Gl, and t2 (then t1) use one 4n buffer. */
    {
        size_t hn = n >> 1;
        uint32_t Fd = ZB_BASE, Gd = Fd + hn;                      /* 1 limb each (5568..6079) */
        uint32_t Fl = 1024, Gl = Fl + 3 * n;                      /* 3 limbs (1024..4095) */
        uint32_t fa = 4096, ga = fa + n;                          /* adj(f), adj(g) (4096..5119) */
        uint32_t tt = 5120;                                       /* 4 limbs: t2, then t1 (5120..7167) */
        uint32_t t2m = 7168, t1m = 7680;                          /* 1 limb */
        uint32_t kz = 4096;                                       /* k: 2 limbs, over fa/ga (dead) */
        uint32_t Fa = Fl, Ga = Gl;                                /* in place */
        uint32_t Fo = 5120, Go = Fo + n;                          /* centred results, over tt (dead) */
        uint32_t chk = Go + n;                                    /* 2 limbs (6144..7167) */
        uint32_t f0 = zn_addr[0][0], g0 = zn_addr[0][1];
        E(Z_COPY, 0, Fd, ZW_BASE, 0, n, 0);
        gen_lift(Fl, 3, Fd, 1, g0, 1, n);
        gen_lift(Gl, 3, Gd, 1, f0, 1, n);
        E(Z_ADJ, 9, fa, f0, 0, 0, 0);
        E(Z_ADJ, 9, ga, g0, 0, 0, 0);
        E(Z_FILL, 0, tt, 0, 0, 4 * n, 0);
        E(Z_CONV, 0, tt, f0, fa, PK6(4, 4, 1, 1, 1, 1), (uint64_t)n << 2);
        E(Z_CONV, 0, tt, g0, ga, PK6(4, 4, 1, 1, 1, 1), (uint64_t)n << 2);
        E(Z_MODP, 9, t2m, tt, 0, 4, 0);
        E(Z_FILL, 0, tt, 0, 0, 4 * n, 0);
        E(Z_CONV, 0, tt, Fl, fa, PK6(4, 4, 3, 3, 1, 1), (uint64_t)n << 2);
        E(Z_CONV, 0, tt, Gl, ga, PK6(4, 4, 3, 3, 1, 1), (uint64_t)n << 2);
        E(Z_MODP, 9, t1m, tt, 0, 4, 0);
        uint32_t rt3 = FP_BASE, rt2 = rt3 + n, rt3b = rt2 + hn;
        E(B_BIG2FP, 9, rt3, t2m, 0, 1, 1);
        E(F_FFT, 9, rt3, 0, 0, 0, 0);
        E(F_COPY, 8, rt2, rt3, 0, 0, 0);                 /* memmove(rt2, rt3, hn) */
        E(B_BIG2FP, 9, rt3b, t1m, 0, 1, 1);
        E(F_FFT, 9, rt3b, 0, 0, 0, 0);
        E(F_DIVAUTOADJ, 9, rt3b, rt2, 0, 0, 0);
        E(F_IFFT, 9, rt3b, 0, 0, 0, 0); E(F_MULCONST, 9, rt3b, 0, 0, fpr_p2_tab[9], 0);
        E(B_FP2K, 9, kz, rt3b, 0, 2, 0);                 /* (int32)rint, no check, 2 limbs */
        E(Z_CONV, 0, Fa, kz, f0, PK6(3, 3, 2, 2, 1, 1), (uint64_t)n << 2 | 1 << 1);
        E(Z_CONV, 0, Ga, kz, g0, PK6(3, 3, 2, 2, 1, 1), (uint64_t)n << 2 | 1 << 1);
        E(Z_MODP, 9, Fo, Fa, 0, 3, 0);
        E(Z_MODP, 9, Go, Ga, 0, 3, 0);
        E(Z_RANGE, 9, Fo, 0, 0, 127, 0);                 /* poly_big_to_small(F), then G */
        E(Z_RANGE, 9, Go, 0, 0, 127, 1);
        /* f*G - g*F == q (exact; equivalent to the reference mod-p NTT check) */
        E(Z_FILL, 0, chk, 0, 0, 2 * n, 0);
        E(Z_CONV, 0, chk, f0, Go, PK6(2, 2, 1, 1, 1, 1), (uint64_t)n << 2);
        E(Z_CONV, 0, chk, g0, Fo, PK6(2, 2, 1, 1, 1, 1), (uint64_t)n << 2 | 1 << 1);
        E(Z_CMPQ, 9, chk, 0, 0, 2, 12289);
    }
    E(C_END, 0, 0, 0, 0, 0, 0);
}

/* ------------------------------------------------------- interpreter */
static uint32_t zr[1 << 16];          /* zint RAM */
static fpr fr[8192];                  /* fp RAM */
static size_t zr_hi = 0, fr_hi = 0;   /* write high-water marks */
static int8_t *cur_f, *cur_g, outF[512], outG[512];

/* big-int helpers (same as keygen_model.c) */
static int z_mag(uint32_t *m, const uint32_t *x, size_t len) {
    int s = (int)(x[len - 1] >> 30); uint32_t cc = 1;
    for (size_t i = 0; i < len; i++) {
        uint32_t w = s ? ((~x[i] & 0x7FFFFFFF) + cc) : x[i];
        if (s) { cc = w >> 31; w &= 0x7FFFFFFF; }
        m[i] = w;
    }
    return s;
}
static void z_addmag(uint32_t *acc, size_t alen, const uint32_t *m, size_t mlen, int s) {
    uint32_t cc = 0;
    for (size_t i = 0; i < alen; i++) {
        uint32_t w = (s > 0) ? acc[i] + (i < mlen ? m[i] : 0) + cc : acc[i] - (i < mlen ? m[i] : 0) - cc;
        acc[i] = w & 0x7FFFFFFF; cc = w >> 31;
    }
}
static void z_mulmag(uint32_t *p, const uint32_t *a, size_t alen, const uint32_t *b, size_t blen) {
    memset(p, 0, (alen + blen) * 4);
    for (size_t i = 0; i < alen; i++) {
        uint64_t cc = 0;
        for (size_t j = 0; j < blen; j++) {
            uint64_t z = (uint64_t)a[i] * b[j] + p[i + j] + cc;
            p[i + j] = (uint32_t)z & 0x7FFFFFFF; cc = z >> 31;
        }
        p[i + blen] = (uint32_t)cc;
    }
}
static int zcmp(const uint32_t *a, const uint32_t *b, size_t len) {
    for (size_t i = len; i-- > 0;) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
static void zsub_u(uint32_t *a, const uint32_t *b, size_t len) {
    uint32_t cc = 0;
    for (size_t i = 0; i < len; i++) { uint32_t w = a[i] - b[i] - cc; cc = w >> 31; a[i] = w & 0x7FFFFFFF; }
}
static uint32_t zadd_u(uint32_t *a, const uint32_t *b, size_t len) {
    uint32_t cc = 0;
    for (size_t i = 0; i < len; i++) { uint32_t w = a[i] + b[i] + cc; cc = w >> 31; a[i] = w & 0x7FFFFFFF; }
    return cc;
}
static void zhalf(uint32_t *a, size_t len, uint32_t top) {
    for (size_t i = 0; i < len; i++) {
        uint32_t hi = (i + 1 < len) ? a[i + 1] : top;
        a[i] = (a[i] >> 1) | ((hi & 1) << 30);
    }
}
static int zinv(uint32_t *r, const uint32_t *x, const uint32_t *y, size_t len) {
    static uint32_t a[512], b[512], u1[512], u2[512];
    memcpy(a, x, len * 4); memcpy(b, y, len * 4);
    memset(u1, 0, len * 4); u1[0] = 1; memset(u2, 0, len * 4);
    for (;;) {
        int az = 1; for (size_t i = 0; i < len; i++) if (a[i]) { az = 0; break; }
        if (az) break;
        while (!(a[0] & 1)) { zhalf(a, len, 0); if (u1[0] & 1) { uint32_t c = zadd_u(u1, y, len); zhalf(u1, len, c); } else zhalf(u1, len, 0); }
        while (!(b[0] & 1)) { zhalf(b, len, 0); if (u2[0] & 1) { uint32_t c = zadd_u(u2, y, len); zhalf(u2, len, c); } else zhalf(u2, len, 0); }
        if (zcmp(a, b, len) >= 0) { zsub_u(a, b, len); if (zcmp(u1, u2, len) >= 0) zsub_u(u1, u2, len); else { zadd_u(u1, y, len); zsub_u(u1, u2, len); } }
        else { zsub_u(b, a, len); if (zcmp(u2, u1, len) >= 0) zsub_u(u2, u1, len); else { zadd_u(u2, y, len); zsub_u(u2, u1, len); } }
    }
    if (b[0] != 1) return 0;
    for (size_t i = 1; i < len; i++) if (b[i]) return 0;
    memcpy(r, u2, len * 4);
    return 1;
}

static FILE *trace = NULL;
static uint64_t fnv32(const uint32_t *p, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ull; } return h; }
static uint64_t fnv64(const fpr *p, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ull; } return h; }

/* returns 1 on success (END), 0 on abort */
static int exec_prog(int pc0) {
    for (int pc = pc0; pc < nprog; pc++) {
        cmd_t *C = &prog[pc];
        size_t n = (size_t)1 << C->logn, u;
        uint32_t *za = zr + C->a, *zb = zr + C->b, *zc = zr + C->c;
        fpr *fa = fr + C->a, *fb = fr + C->b, *fc = fr + C->c;
        size_t r_lo = 0, r_len = 0; int r_fp = 0;
        switch (C->op) {
        case F_ADD: Zf(poly_add)(fa, fb, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_SUB: Zf(poly_sub)(fa, fb, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_NEG: Zf(poly_neg)(fa, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_MULCONST: Zf(poly_mulconst)(fa, C->p0, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_COPY: memmove(fa, fb, n * 8); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_SMALL2FP: { int8_t *sp = C->p0 ? cur_g : cur_f;
            for (u = 0; u < n; u++) fa[u] = fpr_of(sp[u]); r_fp = 1; r_lo = C->a; r_len = n; break; }
        case B_BNORM: { fpr bn = fpr_zero;
            for (u = 0; u < n; u++) { bn = fpr_add(bn, fpr_sqr(fa[u])); bn = fpr_add(bn, fpr_sqr(fb[u])); }
            if (!fpr_lt(bn, fpr_bnorm_max)) return 0; break; }
        case F_MULFFT: Zf(poly_mul_fft)(fa, fb, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_MULADJ: Zf(poly_muladj_fft)(fa, fb, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_FFT: Zf(FFT)(fa, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_IFFT: {     /* butterflies only (scaling is a separate MULCONST) */
            size_t t = 1, m = n, hn = n >> 1;
            for (unsigned uu = C->logn; uu > 1; uu--) {
                size_t hm = m >> 1, dt = t << 1;
                for (size_t i1 = 0, j1 = 0; j1 < hn; i1++, j1 += dt) {
                    fpr s_re = fpr_gm_tab[((hm + i1) << 1) + 0], s_im = fpr_neg(fpr_gm_tab[((hm + i1) << 1) + 1]);
                    for (size_t j = j1; j < j1 + t; j++) {
                        fpr x_re = fa[j], x_im = fa[j + hn], y_re = fa[j + t], y_im = fa[j + t + hn];
                        fa[j] = fpr_add(x_re, y_re); fa[j + hn] = fpr_add(x_im, y_im);
                        x_re = fpr_sub(x_re, y_re); x_im = fpr_sub(x_im, y_im);
                        fa[j + t] = fpr_sub(fpr_mul(x_re, s_re), fpr_mul(x_im, s_im));
                        fa[j + t + hn] = fpr_add(fpr_mul(x_re, s_im), fpr_mul(x_im, s_re));
                    }
                }
                t = dt; m = hm;
            }
            r_fp = 1; r_lo = C->a; r_len = n; break; }
        case F_INVNORM2: Zf(poly_invnorm2_fft)(fa, fb, fc, C->logn); r_fp = 1; r_lo = C->a; r_len = n >> 1; break;
        case F_MULAUTOADJ: Zf(poly_mul_autoadj_fft)(fa, fb, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case F_DIVAUTOADJ: Zf(poly_div_autoadj_fft)(fa, fb, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case Z_FILL: for (u = 0; u < C->p0; u++) za[u] = (uint32_t)C->p1; r_lo = C->a; r_len = C->p0; break;
        case Z_COPY: memmove(za, zb, C->p0 * 4); r_lo = C->a; r_len = C->p0; break;
        case Z_LOADSMALL: { int8_t *s = C->p1 ? cur_g : cur_f;
            for (u = 0; u < n; u++) za[u] = (uint32_t)(int32_t)s[u] & 0x7FFFFFFF; r_lo = C->a; r_len = n; break; }
        case Z_CONV: {
            size_t dlen = FIELD(C->p0, 0), ds = FIELD(C->p0, 1), alen = FIELD(C->p0, 2), as = FIELD(C->p0, 3),
                   blen = FIELD(C->p0, 4), bs = FIELD(C->p0, 5), m = (size_t)(C->p1 >> 2);
            int sgn = (C->p1 & 2) ? -1 : 1, sh = (int)(C->p1 & 1);
            static uint32_t ma[512], mb[512], pp[1024];
            for (size_t i = 0; i < m; i++) {
                int sa = z_mag(ma, za - C->a + C->b + i * as, alen);
                for (size_t j = 0; j < m; j++) {
                    int sb = z_mag(mb, zc + j * bs, blen);
                    size_t k = i + j + sh; int s = sgn * ((sa ^ sb) ? -1 : 1);
                    while (k >= m) { k -= m; s = -s; }
                    z_mulmag(pp, ma, alen, mb, blen);
                    z_addmag(za + k * ds, dlen, pp, alen + blen, s);
                }
            }
            r_lo = C->a; r_len = (m - 1) * ds + dlen; break; }
        case Z_POSODD: { size_t len = C->p0;
            if ((za[len - 1] >> 30) || (zb[len - 1] >> 30) || !(za[0] & 1) || !(zb[0] & 1)) return 0;
            break; }
        case Z_INV: {   /* BEZOUT */
            static uint32_t btmp[4 * 512];
            if (!zint_bezout(za, zr + C->p1, zb, zc, C->p0, btmp)) return 0;
            r_lo = (C->a < C->p1) ? C->a : (uint32_t)C->p1; r_len = 2 * C->p0; break; }
        case Z_SUBU: zsub_u(za, zb, C->p0); r_lo = C->a; r_len = C->p0; break;
        case Z_MULQ: if (zint_mul_small(za, C->p0, 12289) != 0) return 0; r_lo = C->a; r_len = C->p0; break;
        case Z_SUBSCALED: {
            size_t Flen = FIELD(C->p0, 0), Fs = FIELD(C->p0, 1), flen = FIELD(C->p0, 2), fs = FIELD(C->p0, 3);
            uint32_t sch = FIELD(C->p0, 4), scl = FIELD(C->p0, 5);
            poly_sub_scaled(za, Flen, Fs, zb, flen, fs, (int32_t *)zc, sch, scl, C->logn);
            r_lo = C->a; r_len = n * Fs; break; }
        case Z_SIGNEXT: { size_t FGlen = FIELD(C->p0, 0), slen = FIELD(C->p0, 1), llen = FIELD(C->p0, 2);
            uint32_t *x = za;
            for (u = 0; u < n; u++, x += llen) { uint32_t sw = -(x[FGlen - 1] >> 30) >> 1; for (size_t v = FGlen; v < slen; v++) x[v] = sw; }
            r_lo = C->a; r_len = n * llen; break; }
        case Z_COMPACT: { size_t cnt = FIELD(C->p0, 0), slen = FIELD(C->p0, 1), llen = FIELD(C->p0, 2);
            uint32_t *x = za, *y = zb;
            for (u = 0; u < cnt; u++, x += slen, y += llen) memmove(x, y, slen * 4);
            r_lo = C->a; r_len = cnt * slen; break; }
        case Z_ADJ: za[0] = zb[0]; for (u = 1; u < n; u++) za[n - u] = (uint32_t)(-(int32_t)((zb[u] & 0x40000000) ? (zb[u] | 0x80000000) : zb[u])) & 0x7FFFFFFF;
            r_lo = C->a; r_len = n; break;
        case Z_MODP: { size_t len = C->p0; const uint64_t p = PRIMES[0].p;
            for (u = 0; u < n; u++) {
                const uint32_t *x = zb + u * len;
                int s = (int)(x[len - 1] >> 30);
                /* value mod p, Horner from the top limb, two's complement */
                uint64_t r = 0;
                for (size_t v = len; v-- > 0;) r = ((r << 31) + x[v]) % p;
                if (s) { uint64_t t = 1; for (size_t v = 0; v < len; v++) t = (t << 31) % p; r = (r + p - t) % p; }
                int64_t c = (int64_t)r; if (c > (int64_t)(p / 2)) c -= (int64_t)p;
                za[u] = (uint32_t)(int32_t)c & 0x7FFFFFFF;
            }
            r_lo = C->a; r_len = n; break; }
        case Z_RANGE: { int8_t *o = C->p1 ? outG : outF;
            for (u = 0; u < n; u++) { int32_t z = zint_one_to_plain(za + u); if (z < -(int)C->p0 || z > (int)C->p0) return 0; o[u] = (int8_t)z; }
            break; }
        case Z_CMPQ: { size_t len = C->p0;
            for (u = 0; u < n; u++) {
                const uint32_t *x = za + u * len;
                for (size_t v = 0; v < len; v++) { uint32_t e = (u == 0 && v == 0) ? (uint32_t)C->p1 : 0; if (x[v] != e) return 0; }
            }
            break; }
        case B_BIG2FP: poly_big_to_fp(fa, zr + C->b, C->p0, C->p1, C->logn); r_fp = 1; r_lo = C->a; r_len = n; break;
        case B_FP2K: for (u = 0; u < n; u++) {
                fpr xv = fb[u];
                if (C->p1 && (!fpr_lt(fpr_mtwo31m1, xv) || !fpr_lt(xv, fpr_ptwo31m1))) return 0;
                int32_t kk = (int32_t)fpr_rint(xv);
                if (C->p0 == 1) za[u] = (uint32_t)kk;   /* raw int32, read by poly_sub_scaled */
                else { za[2 * u] = (uint32_t)kk & 0x7FFFFFFF; za[2 * u + 1] = (kk < 0) ? 0x7FFFFFFF : 0; }
            }
            r_lo = C->a; r_len = n * C->p0; break;
        case B_RINTOF63: for (u = 0; u < n; u++) {
                fpr z = fa[u];
                if (!fpr_lt(z, fpr_ptwo63m1) || !fpr_lt(fpr_mtwo63m1, z)) return 0;
                fa[u] = fpr_of(fpr_rint(z));
            }
            r_fp = 1; r_lo = C->a; r_len = n; break;
        case B_FP2U32: for (u = 0; u < n; u++) za[u] = (uint32_t)fpr_rint(fb[u]) & 0x7FFFFFFF;
            r_lo = C->a; r_len = n; break;
        case C_END: return 1;
        default: fprintf(stderr, "bad op %d\n", C->op); exit(2);
        }
        if (r_len && !r_fp && r_lo + r_len > ZR_WORDS) { fprintf(stderr, "zint write out of range: pc %d [%zu,%zu)\n", pc, r_lo, r_lo + r_len); exit(3); }
        if (r_len && !r_fp && r_lo + r_len > zr_hi) zr_hi = r_lo + r_len;
        if (r_len && r_fp && r_lo + r_len > fr_hi) fr_hi = r_lo + r_len;
        if (trace)
            fprintf(trace, "K %d %d %zu %zu %016llx\n", pc, r_fp, r_lo, r_len,
                (unsigned long long)(r_len ? (r_fp ? fnv64(fr + r_lo, r_len) : fnv32(zr + r_lo, r_len)) : 0));
    }
    return 0;
}

static int prog_solve(int8_t *F, int8_t *G, const int8_t *f, const int8_t *g) {
    cur_f = (int8_t *)f; cur_g = (int8_t *)g;
    if (!getenv("KG_GARBAGE")) { memset(zr, 0, sizeof zr); memset(fr, 0, sizeof fr); }
    if (!exec_prog(solve_pc)) return 0;
    memcpy(F, outF, 512); memcpy(G, outG, 512);
    return 1;
}

/* reference keygen front end with solve_NTRU := program */
static void prog_keygen(inner_shake256_context *rc, int8_t *f, int8_t *g, int8_t *F, int8_t *G,
                        uint16_t *h, uint8_t *tmp, int *att) {
    size_t n = 512, u; const unsigned logn = 9;
    *att = 0;
    for (;;) {
        fpr *rt1, *rt2, *rt3; fpr bnorm; uint32_t normf, normg, norm; int lim;
        (*att)++;
        poly_small_mkgauss(rc, f, logn); poly_small_mkgauss(rc, g, logn);
        lim = 1 << (Zf(max_fg_bits)[logn] - 1);
        for (u = 0; u < n; u++) if (f[u] >= lim || f[u] <= -lim || g[u] >= lim || g[u] <= -lim) { lim = -1; break; }
        if (lim < 0) continue;
        normf = poly_small_sqnorm(f, logn); normg = poly_small_sqnorm(g, logn);
        norm = (normf + normg) | -((normf | normg) >> 31);
        if (norm >= 16823) continue;
        (void)rt1; (void)rt2; (void)rt3; (void)bnorm;
        cur_f = f; cur_g = g;
        if (!exec_prog(0)) continue;
        if (!Zf(compute_public)(h, f, g, logn, tmp)) continue;
        if (!prog_solve(F, G, f, g)) continue;
        break;
    }
}

static const char *opname(int op) {
    static char b[16]; sprintf(b, "op%d", op); return b;
}

int main(int argc, char **argv) {
    gen_program();
    if (argc > 1 && !strcmp(argv[1], "rom")) {
        /* 216-bit command: op(6) logn(4) a(16) b(16) c(16) p0(64) p1(64) -> printed as fields */
        for (int i = 0; i < nprog; i++)
            printf("%02x %x %04x %04x %04x %016llx %016llx\n", prog[i].op, prog[i].logn, prog[i].a, prog[i].b,
                   prog[i].c, (unsigned long long)prog[i].p0, (unsigned long long)prog[i].p1);
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "trace")) {
        /* final (successful) candidate of KAT entry i: f, g, then the trace */
        int e = atoi(argv[2]);
        static union { uint8_t b[FALCON_KEYGEN_TEMP_9 * 4]; uint64_t d; fpr f; } tt;
        static unsigned char seeds[100][48], msg[3300];
        unsigned char entropy[48], kgs[48];
        for (int i = 0; i < 48; i++) entropy[i] = (unsigned char)i;
        randombytes_init(entropy, NULL, 256);
        for (int i = 0; i < 100; i++) { randombytes(seeds[i], 48); randombytes(msg, 33 * (i + 1)); }
        randombytes_init(seeds[e], NULL, 256); randombytes(kgs, 48);
        int8_t f[512], g[512], F[512], G[512], F2[512], G2[512]; uint16_t h[512];
        inner_shake256_context r1;
        inner_shake256_init(&r1); inner_shake256_inject(&r1, kgs, 48); inner_shake256_flip(&r1);
        Zf(keygen)(&r1, f, g, F, G, h, 9, tt.b);
        for (int u = 0; u < 512; u++) printf("I %d %d %d %d\n", f[u], g[u], F[u], G[u]);
        trace = stdout;
        int ok = prog_solve(F2, G2, f, g);
        fprintf(stderr, "trace %d: solve=%d match=%d\n", e, ok, ok && !memcmp(F, F2, 512) && !memcmp(G, G2, 512));
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "romhex")) {
        for (int i = 0; i < nprog; i++)
            printf("%02x%01x%04x%04x%04x%016llx%016llx\n", prog[i].op, prog[i].logn, prog[i].a & 0xFFFF, prog[i].b & 0xFFFF,
                   prog[i].c & 0xFFFF, (unsigned long long)prog[i].p0, (unsigned long long)prog[i].p1);
        fprintf(stderr, "%d commands, solve section at %d\n", nprog, solve_pc);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "list")) {
        for (int i = 0; i < nprog; i++)
            printf("%4d %-6s logn=%u a=%u b=%u c=%u p0=%llx p1=%llx\n", i, opname(prog[i].op), prog[i].logn,
                   prog[i].a, prog[i].b, prog[i].c, (unsigned long long)prog[i].p0, (unsigned long long)prog[i].p1);
        fprintf(stderr, "%d commands\n", nprog);
        return 0;
    }
    int nrand = argc > 2 ? atoi(argv[2]) : 0;
    static union { uint8_t b[FALCON_KEYGEN_TEMP_9 * 4]; uint64_t d; fpr f; } t1, t2;
    static unsigned char seeds[100][48], msg[3300];
    unsigned char entropy[48], kgs[48];
    int ok = 0, tot = 0;
    for (int i = 0; i < 48; i++) entropy[i] = (unsigned char)i;
    randombytes_init(entropy, NULL, 256);
    for (int i = 0; i < 100; i++) { randombytes(seeds[i], 48); randombytes(msg, 33 * (i + 1)); }
    uint64_t lcg = 0xA5A5F00D12345678ull;
    if (getenv("KG_GARBAGE")) { for (size_t z = 0; z < sizeof zr / 4; z++) zr[z] = 0x5A5A5A5Au ^ (uint32_t)(z * 2654435761u);
                                for (size_t z = 0; z < sizeof fr / 8; z++) fr[z] = 0x7FF0DEADBEEF0000ull ^ z; }
    fprintf(stderr, "program: %d commands\n", nprog);
    for (int i = 0; i < 100 + nrand; i++) {
        if (i < 100) { randombytes_init(seeds[i], NULL, 256); randombytes(kgs, 48); }
        else for (int k = 0; k < 48; k++) { lcg = lcg * 6364136223846793005ull + 1442695040888963407ull; kgs[k] = (unsigned char)(lcg >> 56); }
        int8_t f1[512], g1[512], F1[512], G1[512], f2[512], g2[512], F2[512], G2[512];
        uint16_t h1[512], h2[512];
        inner_shake256_context r1, r2;
        inner_shake256_init(&r1); inner_shake256_inject(&r1, kgs, 48); inner_shake256_flip(&r1);
        r2 = r1;
        Zf(keygen)(&r1, f1, g1, F1, G1, h1, 9, t1.b);
        int att;
        prog_keygen(&r2, f2, g2, F2, G2, h2, t2.b, &att);
        int same = !memcmp(f1, f2, 512) && !memcmp(g1, g2, 512) && !memcmp(F1, F2, 512) && !memcmp(G1, G2, 512) && !memcmp(h1, h2, 1024);
        ok += same; tot++;
        printf("seed %d: %s (candidates=%d)\n", i, same ? "match" : "MISMATCH", att);
        fflush(stdout);
    }
    printf("KEYGEN_PROG_RESULT %d/%d match the reference keygen (program %d commands, zint words used %zu, fp words used %zu)\n", ok, tot, nprog, zr_hi, fr_hi);
    return ok == tot ? 0 : 1;
}
