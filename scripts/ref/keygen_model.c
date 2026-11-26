/*
 * keygen_model.c -- hardware-oriented model of Falcon-512 key generation.
 *
 * Front end (f,g sampling, rejection tests, h) is the reference code.
 * solve_NTRU is re-expressed WITHOUT the RNS/NTT/CRT machinery of the
 * reference: every quantity the reference computes exactly (field norms,
 * lifted F,G, resultants, Bezout coefficients) is computed with exact
 * schoolbook big-integer arithmetic on the same 31-bit-limb two's-complement
 * representation, and every approximate step (the FP Babai reductions,
 * poly_sub_scaled, depth-1/depth-0 FFT rounding, mod-p centring at depth 0)
 * runs the reference code on identical inputs and memory layouts.
 * The model must reproduce the reference F, G (and therefore sk) exactly.
 *
 *   keygen_model check [n_random]   compare with Zf(keygen) on the 100 KAT
 *                                   seeds plus n_random extra seeds
 */
#include "keygen.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "katrng.h"

/* ---------- exact big-integer helpers (31-bit limbs, two's complement) ---------- */
static int zsgn(const uint32_t *x, size_t len) { return (int)(x[len - 1] >> 30); }

/* acc (alen limbs, two's complement) += s * m (mlen limbs, magnitude), s = +-1 */
static void z_addmag(uint32_t *acc, size_t alen, const uint32_t *m, size_t mlen, int s) {
    uint32_t cc = 0;
    if (s > 0) {
        for (size_t i = 0; i < alen; i++) {
            uint32_t w = acc[i] + (i < mlen ? m[i] : 0) + cc;
            acc[i] = w & 0x7FFFFFFF; cc = w >> 31;
        }
    } else {
        for (size_t i = 0; i < alen; i++) {
            uint32_t w = acc[i] - (i < mlen ? m[i] : 0) - cc;
            acc[i] = w & 0x7FFFFFFF; cc = w >> 31;
        }
    }
}
/* magnitude of x (len limbs) into m; returns sign */
static int z_mag(uint32_t *m, const uint32_t *x, size_t len) {
    int s = zsgn(x, len);
    uint32_t cc = 1;
    for (size_t i = 0; i < len; i++) {
        uint32_t w = s ? ((~x[i] & 0x7FFFFFFF) + cc) : x[i];
        if (s) { cc = w >> 31; w &= 0x7FFFFFFF; }
        m[i] = w;
    }
    return s;
}
/* p = a*b magnitudes (alen, blen limbs) -> p has alen+blen limbs */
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
/*
 * Negacyclic convolution accumulate (ring Z[y]/(y^m+1)):
 *   d[k] += sgn * (y^sh * (a (*) b))[k],  sh in {0,1}
 * a: m coeffs (alen limbs, stride as), b: m coeffs (blen, stride bs),
 * d: m coeffs (dlen limbs, stride ds). Exact (mod 2^(31*dlen)).
 */
static void zconv_acc(uint32_t *d, size_t dlen, size_t ds,
                      const uint32_t *a, size_t alen, size_t as,
                      const uint32_t *b, size_t blen, size_t bs,
                      size_t m, int sgn, int sh) {
    static uint32_t ma[512], mb[512], p[1024];
    for (size_t i = 0; i < m; i++) {
        int sa = z_mag(ma, a + i * as, alen);
        for (size_t j = 0; j < m; j++) {
            int sb = z_mag(mb, b + j * bs, blen);
            size_t k = i + j + sh;
            int s = sgn * ((sa ^ sb) ? -1 : 1);
            while (k >= m) { k -= m; s = -s; }
            z_mulmag(p, ma, alen, mb, blen);
            z_addmag(d + k * ds, dlen, p, alen + blen, s);
        }
    }
}
/* field norm: N(f) = f0^2 - y f1^2 ; f: n coeffs (slen), out: n/2 coeffs (tlen) */
static void field_norm(uint32_t *out, size_t tlen, const uint32_t *f, size_t slen, size_t n) {
    size_t m = n >> 1;
    memset(out, 0, m * tlen * 4);
    zconv_acc(out, tlen, tlen, f, slen, 2 * slen, f, slen, 2 * slen, m, +1, 0);
    zconv_acc(out, tlen, tlen, f + slen, slen, 2 * slen, f + slen, slen, 2 * slen, m, -1, 1);
}
/* lift: F = F'(x^2) g(-x): F_even = F' (*) g0, F_odd = -(F' (*) g1); out n coeffs (llen) */
static void lift(uint32_t *out, size_t llen, const uint32_t *Fp, size_t dlen,
                 const uint32_t *g, size_t slen, size_t n) {
    size_t m = n >> 1;
    memset(out, 0, n * llen * 4);
    zconv_acc(out, llen, 2 * llen, Fp, dlen, dlen, g, slen, 2 * slen, m, +1, 0);
    zconv_acc(out + llen, llen, 2 * llen, Fp, dlen, dlen, g + slen, slen, 2 * slen, m, -1, 0);
}

/* ---------- binary modular inverse for big odd modulus (HW-friendly) ---------- */
static int zcmp(const uint32_t *a, const uint32_t *b, size_t len) {
    for (size_t i = len; i-- > 0;) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
static int ziszero(const uint32_t *a, size_t len) { for (size_t i = 0; i < len; i++) if (a[i]) return 0; return 1; }
static void zsub_u(uint32_t *a, const uint32_t *b, size_t len) { /* a -= b (unsigned, a>=b) */
    uint32_t cc = 0;
    for (size_t i = 0; i < len; i++) { uint32_t w = a[i] - b[i] - cc; cc = w >> 31; a[i] = w & 0x7FFFFFFF; }
}
static uint32_t zadd_u(uint32_t *a, const uint32_t *b, size_t len) {
    uint32_t cc = 0;
    for (size_t i = 0; i < len; i++) { uint32_t w = a[i] + b[i] + cc; cc = w >> 31; a[i] = w & 0x7FFFFFFF; }
    return cc;
}
static void zhalf(uint32_t *a, size_t len, uint32_t top) {  /* a = (top:a) >> 1 */
    for (size_t i = 0; i < len; i++) {
        uint32_t hi = (i + 1 < len) ? a[i + 1] : top;
        a[i] = (a[i] >> 1) | ((hi & 1) << 30);
    }
}
/* r = x^-1 mod y (x,y positive, y odd, len limbs). returns 0 if gcd != 1 */
static int zinv(uint32_t *r, const uint32_t *x, const uint32_t *y, size_t len) {
    static uint32_t a[512], b[512], u1[512], u2[512];
    memcpy(a, x, len * 4); memcpy(b, y, len * 4);
    memset(u1, 0, len * 4); u1[0] = 1; memset(u2, 0, len * 4);
    /* reduce a mod y is not needed: the loop handles a > b */
    while (!ziszero(a, len)) {
        while (!(a[0] & 1)) {
            zhalf(a, len, 0);
            if (u1[0] & 1) { uint32_t c = zadd_u(u1, y, len); zhalf(u1, len, c); } else zhalf(u1, len, 0);
        }
        while (!(b[0] & 1)) {
            zhalf(b, len, 0);
            if (u2[0] & 1) { uint32_t c = zadd_u(u2, y, len); zhalf(u2, len, c); } else zhalf(u2, len, 0);
        }
        if (zcmp(a, b, len) >= 0) {
            zsub_u(a, b, len);
            if (zcmp(u1, u2, len) >= 0) zsub_u(u1, u2, len);
            else { zadd_u(u1, y, len); zsub_u(u1, u2, len); }
        } else {
            zsub_u(b, a, len);
            if (zcmp(u2, u1, len) >= 0) zsub_u(u2, u1, len);
            else { zadd_u(u2, y, len); zsub_u(u2, u1, len); }
        }
    }
    /* b = gcd */
    static uint32_t one[512];
    memset(one, 0, len * 4); one[0] = 1;
    if (zcmp(b, one, len) != 0) return 0;
    memcpy(r, u2, len * 4);
    return 1;
}

/* ---------- model solver ---------- */
static uint32_t fgl[11][2][4096];   /* field norms f_d, g_d at every depth */

static int model_solve_NTRU(unsigned logn, int8_t *F, int8_t *G,
                            const int8_t *f, const int8_t *g, int lim, uint32_t *tmp) {
    size_t n = MKN(logn), u;
    /* depth 0: f, g as 1-limb values */
    for (u = 0; u < n; u++) {
        fgl[0][0][u] = (uint32_t)(int32_t)f[u] & 0x7FFFFFFF;
        fgl[0][1][u] = (uint32_t)(int32_t)g[u] & 0x7FFFFFFF;
    }
    for (unsigned d = 0; d < logn; d++) {
        size_t nd = n >> d;
        field_norm(fgl[d + 1][0], MAX_BL_SMALL[d + 1], fgl[d][0], MAX_BL_SMALL[d], nd);
        field_norm(fgl[d + 1][1], MAX_BL_SMALL[d + 1], fgl[d][1], MAX_BL_SMALL[d], nd);
    }
    /* deepest: Bezout on the resultants */
    {
        size_t len = MAX_BL_SMALL[logn];
        uint32_t *Fp = tmp, *Gp = Fp + len, *xf = fgl[logn][0], *yg = fgl[logn][1];
        static uint32_t inv[512];
        if (zsgn(xf, len) || zsgn(yg, len) || !(xf[0] & 1) || !(yg[0] & 1)) return 0;
        /* u = x^-1 mod y (G'), v = x - (y^-1 mod x) (F') : x*u - y*v = 1 */
        if (!zinv(Gp, xf, yg, len)) return 0;
        if (!zinv(inv, yg, xf, len)) return 0;
        memcpy(Fp, xf, len * 4); zsub_u(Fp, inv, len);
        if (zint_mul_small(Fp, len, 12289) != 0 || zint_mul_small(Gp, len, 12289) != 0) return 0;
    }
    /* intermediate depths: reference reduction on exact lifted values */
    for (unsigned depth = logn - 1; depth >= 2; depth--) {
        unsigned lg = logn - depth;
        size_t nn = (size_t)1 << lg, hn = nn >> 1;
        size_t slen = MAX_BL_SMALL[depth], dlen = MAX_BL_SMALL[depth + 1], llen = MAX_BL_LARGE[depth];
        static uint32_t Fd[1 << 14], Gd[1 << 14];
        memcpy(Fd, tmp, hn * dlen * 4);
        memcpy(Gd, tmp + hn * dlen, hn * dlen * 4);
        uint32_t *Ft = tmp, *Gt = Ft + nn * llen, *ft = Gt + nn * llen, *gt = ft + nn * slen, *t1 = gt + nn * slen;
        lift(Ft, llen, Fd, dlen, fgl[depth][1], slen, nn);   /* F = F'(x^2) g(-x) */
        lift(Gt, llen, Gd, dlen, fgl[depth][0], slen, nn);   /* G = G'(x^2) f(-x) */
        memcpy(ft, fgl[depth][0], nn * slen * 4);
        memcpy(gt, fgl[depth][1], nn * slen * 4);
        /* ---- verbatim reference reduction (solve_NTRU_intermediate) ---- */
        fpr *rt1, *rt2, *rt3, *rt4, *rt5;
        int scale_fg, minbl_fg, maxbl_fg, maxbl_FG, scale_k;
        size_t rlen, FGlen;
        int32_t *k;
        rt3 = align_fpr(tmp, t1);
        rt4 = rt3 + nn; rt5 = rt4 + nn; rt1 = rt5 + (nn >> 1);
        k = (int32_t *)align_u32(tmp, rt1);
        rt2 = align_fpr(tmp, k + nn);
        if (rt2 < (rt1 + nn)) rt2 = rt1 + nn;
        t1 = (uint32_t *)k + nn;
        rlen = (slen > 10) ? 10 : slen;
        poly_big_to_fp(rt3, ft + slen - rlen, rlen, slen, lg);
        poly_big_to_fp(rt4, gt + slen - rlen, rlen, slen, lg);
        scale_fg = 31 * (int)(slen - rlen);
        minbl_fg = BITLENGTH[depth].avg - 6 * BITLENGTH[depth].std;
        maxbl_fg = BITLENGTH[depth].avg + 6 * BITLENGTH[depth].std;
        Zf(FFT)(rt3, lg); Zf(FFT)(rt4, lg);
        Zf(poly_invnorm2_fft)(rt5, rt3, rt4, lg);
        Zf(poly_adj_fft)(rt3, lg); Zf(poly_adj_fft)(rt4, lg);
        FGlen = llen; maxbl_FG = 31 * (int)llen; scale_k = maxbl_FG - minbl_fg;
        for (;;) {
            int scale_FG, dc, new_maxbl_FG;
            uint32_t scl, sch;
            fpr pdc, pt;
            rlen = (FGlen > 10) ? 10 : FGlen;
            scale_FG = 31 * (int)(FGlen - rlen);
            poly_big_to_fp(rt1, Ft + FGlen - rlen, rlen, llen, lg);
            poly_big_to_fp(rt2, Gt + FGlen - rlen, rlen, llen, lg);
            Zf(FFT)(rt1, lg); Zf(FFT)(rt2, lg);
            Zf(poly_mul_fft)(rt1, rt3, lg); Zf(poly_mul_fft)(rt2, rt4, lg);
            Zf(poly_add)(rt2, rt1, lg);
            Zf(poly_mul_autoadj_fft)(rt2, rt5, lg);
            Zf(iFFT)(rt2, lg);
            dc = scale_k - scale_FG + scale_fg;
            if (dc < 0) { dc = -dc; pt = fpr_two; } else pt = fpr_onehalf;
            pdc = fpr_one;
            while (dc != 0) { if (dc & 1) pdc = fpr_mul(pdc, pt); dc >>= 1; pt = fpr_sqr(pt); }
            for (u = 0; u < nn; u++) {
                fpr xv = fpr_mul(rt2[u], pdc);
                if (!fpr_lt(fpr_mtwo31m1, xv) || !fpr_lt(xv, fpr_ptwo31m1)) return 0;
                k[u] = (int32_t)fpr_rint(xv);
            }
            sch = (uint32_t)(scale_k / 31); scl = (uint32_t)(scale_k % 31);
            poly_sub_scaled(Ft, FGlen, llen, ft, slen, slen, k, sch, scl, lg);
            poly_sub_scaled(Gt, FGlen, llen, gt, slen, slen, k, sch, scl, lg);
            new_maxbl_FG = scale_k + maxbl_fg + 10;
            if (new_maxbl_FG < maxbl_FG) {
                maxbl_FG = new_maxbl_FG;
                if ((int)FGlen * 31 >= maxbl_FG + 31) FGlen--;
            }
            if (scale_k <= 0) break;
            scale_k -= 25;
            if (scale_k < 0) scale_k = 0;
        }
        if (FGlen < slen) {
            uint32_t *Fx = Ft, *Gx = Gt;
            for (u = 0; u < nn; u++, Fx += llen, Gx += llen) {
                uint32_t sw = -(Fx[FGlen - 1] >> 30) >> 1;
                for (size_t v = FGlen; v < slen; v++) Fx[v] = sw;
                sw = -(Gx[FGlen - 1] >> 30) >> 1;
                for (size_t v = FGlen; v < slen; v++) Gx[v] = sw;
            }
        }
        { uint32_t *x = tmp, *y = tmp;
          for (u = 0; u < (nn << 1); u++, x += slen, y += llen) memmove(x, y, slen * 4); }
        if (depth == 2) break;
    }
    /* depth 1 */
    {
        unsigned lg = logn - 1;
        size_t nn = (size_t)1 << lg, hn = nn >> 1;
        size_t slen = MAX_BL_SMALL[1], dlen = MAX_BL_SMALL[2], llen = MAX_BL_LARGE[1];
        static uint32_t Fd[1 << 12], Gd[1 << 12];
        memcpy(Fd, tmp, hn * dlen * 4);
        memcpy(Gd, tmp + hn * dlen, hn * dlen * 4);
        uint32_t *Ft = tmp, *Gt = Ft + llen * nn, *ft = Gt + llen * nn, *gt = ft + slen * nn;
        lift(Ft, llen, Fd, dlen, fgl[1][1], slen, nn);
        lift(Gt, llen, Gd, dlen, fgl[1][0], slen, nn);
        memcpy(ft, fgl[1][0], nn * slen * 4);
        memcpy(gt, fgl[1][1], nn * slen * 4);
        /* ---- verbatim reference tail of solve_NTRU_binary_depth1 ---- */
        fpr *rt1, *rt2, *rt3, *rt4, *rt5, *rt6;
        rt1 = align_fpr(tmp, gt + slen * nn);
        rt2 = rt1 + nn;
        poly_big_to_fp(rt1, Ft, llen, llen, lg);
        poly_big_to_fp(rt2, Gt, llen, llen, lg);
        memmove(tmp, ft, 2 * slen * nn * sizeof *ft);
        ft = tmp; gt = ft + slen * nn;
        rt3 = align_fpr(tmp, gt + slen * nn);
        memmove(rt3, rt1, 2 * nn * sizeof *rt1);
        rt1 = rt3; rt2 = rt1 + nn; rt3 = rt2 + nn; rt4 = rt3 + nn;
        poly_big_to_fp(rt3, ft, slen, slen, lg);
        poly_big_to_fp(rt4, gt, slen, slen, lg);
        memmove(tmp, rt1, 4 * nn * sizeof *rt1);
        rt1 = (fpr *)tmp; rt2 = rt1 + nn; rt3 = rt2 + nn; rt4 = rt3 + nn;
        Zf(FFT)(rt1, lg); Zf(FFT)(rt2, lg); Zf(FFT)(rt3, lg); Zf(FFT)(rt4, lg);
        rt5 = rt4 + nn; rt6 = rt5 + nn;
        Zf(poly_add_muladj_fft)(rt5, rt1, rt2, rt3, rt4, lg);
        Zf(poly_invnorm2_fft)(rt6, rt3, rt4, lg);
        Zf(poly_mul_autoadj_fft)(rt5, rt6, lg);
        Zf(iFFT)(rt5, lg);
        for (u = 0; u < nn; u++) {
            fpr z = rt5[u];
            if (!fpr_lt(z, fpr_ptwo63m1) || !fpr_lt(fpr_mtwo63m1, z)) return 0;
            rt5[u] = fpr_of(fpr_rint(z));
        }
        Zf(FFT)(rt5, lg);
        Zf(poly_mul_fft)(rt3, rt5, lg); Zf(poly_mul_fft)(rt4, rt5, lg);
        Zf(poly_sub)(rt1, rt3, lg); Zf(poly_sub)(rt2, rt4, lg);
        Zf(iFFT)(rt1, lg); Zf(iFFT)(rt2, lg);
        Ft = tmp; Gt = Ft + nn;
        rt3 = align_fpr(tmp, Gt + nn);
        memmove(rt3, rt1, 2 * nn * sizeof *rt1);
        rt1 = rt3; rt2 = rt1 + nn;
        for (u = 0; u < nn; u++) {
            Ft[u] = (uint32_t)fpr_rint(rt1[u]);
            Gt[u] = (uint32_t)fpr_rint(rt2[u]);
        }
    }
    /* depth 0: exact lift, then mod-p centring and FP rounding as reference */
    {
        size_t hn = n >> 1;
        const int64_t p = PRIMES[0].p;
        static int64_t Fl[512], Gl[512], Fp1[256], Gp1[256];
        static int32_t t1v[512], t2v[512];
        for (u = 0; u < hn; u++) { Fp1[u] = zint_one_to_plain(tmp + u); Gp1[u] = zint_one_to_plain(tmp + hn + u); }
        /* F = F'(x^2) g(-x), G = G'(x^2) f(-x) (exact, then reduced mod p) */
        for (u = 0; u < n; u++) { Fl[u] = 0; Gl[u] = 0; }
        for (size_t i = 0; i < hn; i++)
            for (size_t j = 0; j < n; j++) {
                size_t kk = 2 * i + j; int64_t s = (j & 1) ? -1 : 1;
                if (kk >= n) { kk -= n; s = -s; }
                Fl[kk] += s * Fp1[i] * g[j];
                Gl[kk] += s * Gp1[i] * f[j];
            }
#define CMOD(x) ({ int64_t r_ = (x) % p; if (r_ < 0) r_ += p; if (r_ > p / 2) r_ -= p; r_; })
        /* t1 = F adj(f) + G adj(g), t2 = f adj(f) + g adj(g)   (mod p, centred) */
        for (size_t kk = 0; kk < n; kk++) {
            __int128 a = 0, b = 0;
            for (size_t j = 0; j < n; j++) {
                /* adj(f)_j' : adj(f)(x) = f0 - sum f_j x^(n-j) ; (F*adjf)_k = sum_j F_{k+j} f_j (negacyclic) */
                size_t i = kk + j; int64_t s = 1;
                if (i >= n) { i -= n; s = -1; }
                a += (__int128)s * ((__int128)CMOD(Fl[i]) * f[j] + (__int128)CMOD(Gl[i]) * g[j]);
                b += (__int128)s * ((__int128)f[i] * f[j] + (__int128)g[i] * g[j]);
            }
            int64_t am = (int64_t)(a % p), bm = (int64_t)(b % p);
            t1v[kk] = (int32_t)CMOD(am); t2v[kk] = (int32_t)CMOD(bm);
        }
        /* reference FP part */
        static fpr rt2b[512], rt3b[1024];
        fpr *rt3 = rt3b, *rt2;
        for (u = 0; u < n; u++) rt3[u] = fpr_of(t2v[u]);
        Zf(FFT)(rt3, logn);
        rt2 = rt2b; memmove(rt2, rt3, hn * sizeof *rt3);
        rt3 = rt3b + hn;
        for (u = 0; u < n; u++) rt3[u] = fpr_of(t1v[u]);
        Zf(FFT)(rt3, logn);
        Zf(poly_div_autoadj_fft)(rt3, rt2, logn);
        Zf(iFFT)(rt3, logn);
        static int64_t kv[512];
        for (u = 0; u < n; u++) kv[u] = (int32_t)fpr_rint(rt3[u]);
        for (size_t kk = 0; kk < n; kk++) {
            __int128 a = CMOD(Fl[kk]), b = CMOD(Gl[kk]);
            for (size_t i = 0; i < n; i++) {
                size_t j = (kk + n - i) % n; int64_t s = (i > kk) ? -1 : 1;
                a -= (__int128)s * kv[i] * f[j];
                b -= (__int128)s * kv[i] * g[j];
            }
            int64_t am = (int64_t)(a % p), bm = (int64_t)(b % p);
            tmp[kk] = (uint32_t)(int32_t)CMOD(am);
            tmp[n + kk] = (uint32_t)(int32_t)CMOD(bm);
        }
    }
    if (!poly_big_to_small(F, tmp, lim, logn) || !poly_big_to_small(G, tmp + n, lim, logn)) return 0;
    /* final check f*G - g*F == q (mod p) as in the reference */
    {
        const int64_t p = PRIMES[0].p;
        for (size_t kk = 0; kk < n; kk++) {
            int64_t a = 0;
            for (size_t i = 0; i < n; i++) {
                size_t j = (kk + n - i) % n; int64_t s = (i > kk) ? -1 : 1;
                a += s * ((int64_t)f[i] * G[j] - (int64_t)g[i] * F[j]);
            }
            a = CMOD(a - (kk == 0 ? 12289 : 0));
            if (a != 0) return 0;
        }
    }
    return 1;
}

/* reference Zf(keygen) with solve_NTRU replaced by the model */
static void model_keygen(inner_shake256_context *rc, int8_t *f, int8_t *g, int8_t *F, int8_t *G,
                         uint16_t *h, unsigned logn, uint8_t *tmp, int *attempts) {
    size_t n = MKN(logn), u;
    *attempts = 0;
    for (;;) {
        fpr *rt1, *rt2, *rt3; fpr bnorm; uint32_t normf, normg, norm; int lim;
        (*attempts)++;
        poly_small_mkgauss(rc, f, logn);
        poly_small_mkgauss(rc, g, logn);
        lim = 1 << (Zf(max_fg_bits)[logn] - 1);
        for (u = 0; u < n; u++)
            if (f[u] >= lim || f[u] <= -lim || g[u] >= lim || g[u] <= -lim) { lim = -1; break; }
        if (lim < 0) continue;
        normf = poly_small_sqnorm(f, logn); normg = poly_small_sqnorm(g, logn);
        norm = (normf + normg) | -((normf | normg) >> 31);
        if (norm >= 16823) continue;
        rt1 = (fpr *)tmp; rt2 = rt1 + n; rt3 = rt2 + n;
        poly_small_to_fp(rt1, f, logn); poly_small_to_fp(rt2, g, logn);
        Zf(FFT)(rt1, logn); Zf(FFT)(rt2, logn);
        Zf(poly_invnorm2_fft)(rt3, rt1, rt2, logn);
        Zf(poly_adj_fft)(rt1, logn); Zf(poly_adj_fft)(rt2, logn);
        Zf(poly_mulconst)(rt1, fpr_q, logn); Zf(poly_mulconst)(rt2, fpr_q, logn);
        Zf(poly_mul_autoadj_fft)(rt1, rt3, logn); Zf(poly_mul_autoadj_fft)(rt2, rt3, logn);
        Zf(iFFT)(rt1, logn); Zf(iFFT)(rt2, logn);
        bnorm = fpr_zero;
        for (u = 0; u < n; u++) { bnorm = fpr_add(bnorm, fpr_sqr(rt1[u])); bnorm = fpr_add(bnorm, fpr_sqr(rt2[u])); }
        if (!fpr_lt(bnorm, fpr_bnorm_max)) continue;
        if (!Zf(compute_public)(h, f, g, logn, tmp)) continue;
        lim = (1 << (Zf(max_FG_bits)[logn] - 1)) - 1;
        if (!model_solve_NTRU(logn, F, G, f, g, lim, (uint32_t *)tmp)) continue;
        break;
    }
}

int main(int argc, char **argv) {
    int nrand = argc > 2 ? atoi(argv[2]) : 0;
    static union { uint8_t b[FALCON_KEYGEN_TEMP_9 * 4]; uint64_t d; fpr f; } t1, t2;
    static unsigned char seeds[100][48], msg[3300];
    unsigned char entropy[48], kgs[48];
    int ok = 0, tot = 0;
    for (int i = 0; i < 48; i++) entropy[i] = (unsigned char)i;
    randombytes_init(entropy, NULL, 256);
    for (int i = 0; i < 100; i++) { randombytes(seeds[i], 48); randombytes(msg, 33 * (i + 1)); }
    uint64_t lcg = 0x5EED5EED12345678ull;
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
        model_keygen(&r2, f2, g2, F2, G2, h2, 9, t2.b, &att);
        int same = !memcmp(f1, f2, 512) && !memcmp(g1, g2, 512) && !memcmp(F1, F2, 512)
                && !memcmp(G1, G2, 512) && !memcmp(h1, h2, 1024);
        ok += same; tot++;
        printf("seed %d: %s (candidates=%d)\n", i, same ? "match" : "MISMATCH", att);
        fflush(stdout);
    }
    printf("KEYGEN_MODEL_RESULT %d/%d match the reference keygen\n", ok, tot);
    return ok == tot ? 0 : 1;
}
