/*
 * sign_model.c -- command-level model of the hardware signer.
 *
 * Executes do_sign_dyn() (NIST Round-3 reference sign.c) as a sequence of the
 * exact kernel commands that fpoly_engine.v implements, using the reference
 * fft.c functions on a flat fpr scratch array laid out like the reference
 * `tmp` buffer, with ffSampling_fft_dyntree as an explicit stack machine
 * (the same structure as the RTL controller).
 *
 * Modes:
 *   sign_model check            -> for all 100 KAT entries compare the model's
 *                                  s2 with the reference sign_dyn s2
 *   sign_model trace <i>        -> print the command trace of KAT entry i:
 *                                  "C kern logn a b c k rev h1lo h1len h1 h2lo h2len h2"
 *   sign_model gm               -> print fpr_gm_tab[0..1023] (hex) for the ROM
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "inner.h"
#include "katrng.h"

#define N 512
#define LOGN 9
#define MEMW 8192

static fpr mem[MEMW];
static int8_t kf[N], kg[N], kF[N], kG[N];
static uint16_t khm[N];
static FILE *trace = NULL;
static unsigned long ncmd = 0;
static sampler_context *gspc;

static uint64_t hash_rng(size_t lo, size_t len) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < len; i++) { h ^= mem[lo + i]; h *= 1099511628211ull; }
    return h;
}

enum { K_ADD, K_SUB, K_NEG, K_MULCONST, K_COPY, K_RINT, K_SMALL2FP, K_ZERO,
       K_MULFFT, K_MULADJ, K_MULSELFADJ, K_LDL, K_SPLIT, K_MERGE, K_FFT, K_IFFT, K_LEAF };

static void cmd(int kern, unsigned logn, size_t a, size_t b, size_t c, fpr k, int rev) {
    size_t n = (size_t)1 << logn, hn = n >> 1, u;
    size_t r1lo = a, r1len = n, r2lo = 0, r2len = 0;
    switch (kern) {
    case K_ADD: Zf(poly_add)(mem + a, mem + b, logn); break;
    case K_SUB: Zf(poly_sub)(mem + a, mem + b, logn); break;
    case K_NEG: Zf(poly_neg)(mem + a, logn); break;
    case K_MULCONST: Zf(poly_mulconst)(mem + a, k, logn); break;
    case K_COPY: memmove(mem + a, mem + b, n * sizeof(fpr)); break;
    case K_RINT: for (u = 0; u < n; u++) mem[a + u] = (fpr)fpr_rint(mem[a + u]); break;
    case K_SMALL2FP: {
        for (u = 0; u < n; u++) {
            int64_t v;
            switch (k & 7) {
            case 0: v = kf[u]; break; case 1: v = kg[u]; break;
            case 2: v = kF[u]; break; case 3: v = kG[u]; break;
            default: v = khm[u]; break;
            }
            mem[a + u] = fpr_of(v);
        }
        break; }
    case K_ZERO: for (u = 0; u < n; u++) mem[a + u] = fpr_zero; break;
    case K_MULFFT: Zf(poly_mul_fft)(mem + a, mem + b, logn); break;
    case K_MULADJ: Zf(poly_muladj_fft)(mem + a, mem + b, logn); break;
    case K_MULSELFADJ: Zf(poly_mulselfadj_fft)(mem + a, logn); break;
    case K_LDL: Zf(poly_LDL_fft)(mem + a, mem + b, mem + c, logn);
        r1lo = b; r2lo = c; r2len = n; break;
    case K_SPLIT: Zf(poly_split_fft)(mem + a, mem + b, mem + c, logn);
        r1len = hn; r2lo = b; r2len = hn; break;
    case K_MERGE: Zf(poly_merge_fft)(mem + a, mem + b, mem + c, logn); break;
    case K_FFT: Zf(FFT)(mem + a, logn); break;
    case K_IFFT: {   /* butterflies only: undo the final scaling of Zf(iFFT) */
        /* run the reference iFFT then divide back is not exact; instead
           replicate the butterfly loop verbatim from fft.c */
        fpr *f = mem + a;
        size_t t, m, hm, dt, i1, j1, j, j2;
        unsigned uu;
        t = 1; m = n;
        for (uu = logn; uu > 1; uu--) {
            hm = m >> 1; dt = t << 1;
            for (i1 = 0, j1 = 0; j1 < hn; i1++, j1 += dt) {
                fpr s_re = fpr_gm_tab[((hm + i1) << 1) + 0];
                fpr s_im = fpr_neg(fpr_gm_tab[((hm + i1) << 1) + 1]);
                j2 = j1 + t;
                for (j = j1; j < j2; j++) {
                    fpr x_re = f[j], x_im = f[j + hn], y_re = f[j + t], y_im = f[j + t + hn];
                    f[j] = fpr_add(x_re, y_re); f[j + hn] = fpr_add(x_im, y_im);
                    x_re = fpr_sub(x_re, y_re); x_im = fpr_sub(x_im, y_im);
                    f[j + t]      = fpr_sub(fpr_mul(x_re, s_re), fpr_mul(x_im, s_im));
                    f[j + t + hn] = fpr_add(fpr_mul(x_re, s_im), fpr_mul(x_im, s_re));
                }
            }
            t = dt; m = hm;
        }
        break; }
    case K_LEAF: {
        fpr leaf = fpr_mul(fpr_sqrt(mem[c]), fpr_inv_sigma[LOGN]);
        mem[a] = fpr_of(Zf(sampler)(gspc, mem[a], leaf));
        mem[b] = fpr_of(Zf(sampler)(gspc, mem[b], leaf));
        r1len = 1; r2lo = b; r2len = 1; break; }
    }
    if (kern == K_COPY && 0) {}
    ncmd++;
    if (trace)
        fprintf(trace, "C %d %u %zu %zu %zu %016llx %d %zu %zu %016llx %zu %zu %016llx\n",
            kern, logn, a, b, c, (unsigned long long)k, rev,
            r1lo, r1len, (unsigned long long)hash_rng(r1lo, r1len),
            r2lo, r2len, (unsigned long long)(r2len ? hash_rng(r2lo, r2len) : 0));
}

/* ffSampling_fft_dyntree as an explicit stack machine (mirrors RTL) */
typedef struct { size_t t0, t1, g00, g01, g11, tmp; unsigned logn; int pc; } frame;

static void ffsampling(size_t t0, size_t t1, size_t g00, size_t g01, size_t g11,
                       unsigned logn, size_t tmp) {
    frame st[12];
    int sp = 0;
    st[0] = (frame){ t0, t1, g00, g01, g11, tmp, logn, 0 };
    while (sp >= 0) {
        frame *F = &st[sp];
        size_t n = (size_t)1 << F->logn, hn = n >> 1;
        if (F->logn == 0) {
            cmd(K_LEAF, 0, F->t0, F->t1, F->g00, 0, 0);
            sp--; continue;
        }
        switch (F->pc) {
        case 0:
            cmd(K_LDL, F->logn, F->g00, F->g01, F->g11, 0, 0);
            cmd(K_SPLIT, F->logn, F->tmp, F->tmp + hn, F->g00, 0, 0);
            cmd(K_COPY, F->logn, F->g00, F->tmp, 0, 0, 0);
            cmd(K_SPLIT, F->logn, F->tmp, F->tmp + hn, F->g11, 0, 0);
            cmd(K_COPY, F->logn, F->g11, F->tmp, 0, 0, 0);
            cmd(K_COPY, F->logn, F->tmp, F->g01, 0, 0, 0);
            cmd(K_COPY, F->logn - 1, F->g01, F->g00, 0, 0, 0);
            cmd(K_COPY, F->logn - 1, F->g01 + hn, F->g11, 0, 0, 0);
            cmd(K_SPLIT, F->logn, F->tmp + n, F->tmp + n + hn, F->t1, 0, 0);
            F->pc = 1;
            st[sp + 1] = (frame){ F->tmp + n, F->tmp + n + hn, F->g11, F->g11 + hn,
                                  F->g01 + hn, F->tmp + 2 * n, F->logn - 1, 0 };
            sp++;
            break;
        case 1: {
            size_t z1 = F->tmp + n;
            cmd(K_MERGE, F->logn, F->tmp + 2 * n, z1, z1 + hn, 0, 0);
            cmd(K_COPY, F->logn, z1, F->t1, 0, 0, 0);
            cmd(K_SUB, F->logn, z1, F->tmp + 2 * n, 0, 0, 0);
            cmd(K_COPY, F->logn, F->t1, F->tmp + 2 * n, 0, 0, 0);
            cmd(K_MULFFT, F->logn, F->tmp, z1, 0, 0, 0);
            cmd(K_ADD, F->logn, F->t0, F->tmp, 0, 0, 0);
            cmd(K_SPLIT, F->logn, F->tmp, F->tmp + hn, F->t0, 0, 0);
            F->pc = 2;
            st[sp + 1] = (frame){ F->tmp, F->tmp + hn, F->g00, F->g00 + hn,
                                  F->g01, F->tmp + n, F->logn - 1, 0 };
            sp++;
            break; }
        case 2:
            cmd(K_MERGE, F->logn, F->t0, F->tmp, F->tmp + hn, 0, 0);
            sp--;
            break;
        }
    }
}

/* returns 1 and fills s2 if the attempt produced a short signature */
static int model_attempt(int16_t *s2) {
    size_t n = N;
    size_t b00 = 0, b01 = n, b10 = 2 * n, b11 = 3 * n;
    cmd(K_SMALL2FP, LOGN, b01, 0, 0, 0, 0);
    cmd(K_SMALL2FP, LOGN, b00, 0, 0, 1, 0);
    cmd(K_SMALL2FP, LOGN, b11, 0, 0, 2, 0);
    cmd(K_SMALL2FP, LOGN, b10, 0, 0, 3, 0);
    cmd(K_FFT, LOGN, b01, 0, 0, 0, 0);
    cmd(K_FFT, LOGN, b00, 0, 0, 0, 0);
    cmd(K_FFT, LOGN, b11, 0, 0, 0, 0);
    cmd(K_FFT, LOGN, b10, 0, 0, 0, 0);
    cmd(K_NEG, LOGN, b01, 0, 0, 0, 0);
    cmd(K_NEG, LOGN, b11, 0, 0, 0, 0);
    size_t t0 = 4 * n, t1 = 5 * n;
    cmd(K_COPY, LOGN, t0, b01, 0, 0, 0);
    cmd(K_MULSELFADJ, LOGN, t0, 0, 0, 0, 0);
    cmd(K_COPY, LOGN, t1, b00, 0, 0, 0);
    cmd(K_MULADJ, LOGN, t1, b10, 0, 0, 0);
    cmd(K_MULSELFADJ, LOGN, b00, 0, 0, 0, 0);
    cmd(K_ADD, LOGN, b00, t0, 0, 0, 0);
    cmd(K_COPY, LOGN, t0, b01, 0, 0, 0);
    cmd(K_MULADJ, LOGN, b01, b11, 0, 0, 0);
    cmd(K_ADD, LOGN, b01, t1, 0, 0, 0);
    cmd(K_MULSELFADJ, LOGN, b10, 0, 0, 0, 0);
    cmd(K_COPY, LOGN, t1, b11, 0, 0, 0);
    cmd(K_MULSELFADJ, LOGN, t1, 0, 0, 0, 0);
    cmd(K_ADD, LOGN, b10, t1, 0, 0, 0);
    /* g00 = 0, g01 = n, g11 = 2n ; b01 = t0 = 4n ; t0 = 5n ; t1 = 6n */
    size_t g00 = b00, g01 = b01, g11 = b10;
    b01 = 4 * n; t0 = 5 * n; t1 = 6 * n;
    cmd(K_SMALL2FP, LOGN, t0, 0, 0, 4, 0);
    cmd(K_ZERO, LOGN, t1, 0, 0, 0, 0);
    cmd(K_FFT, LOGN, t0, 0, 0, 0, 0);
    cmd(K_COPY, LOGN, t1, t0, 0, 0, 0);
    cmd(K_MULFFT, LOGN, t1, b01, 0, 0, 0);
    cmd(K_MULCONST, LOGN, t1, 0, 0, fpr_neg(fpr_inverse_of_q), 0);
    cmd(K_MULFFT, LOGN, t0, b11, 0, 0, 0);
    cmd(K_MULCONST, LOGN, t0, 0, 0, fpr_inverse_of_q, 0);
    cmd(K_COPY, LOGN + 1, b11, t0, 0, 0, 0);          /* memcpy(b11, t0, 2n) */
    t0 = g11 + n; t1 = t0 + n;                        /* 3n, 4n */
    ffsampling(t0, t1, g00, g01, g11, LOGN, t1 + n);
    b00 = 0; b01 = n; b10 = 2 * n; b11 = 3 * n;
    cmd(K_COPY, LOGN + 1, b11 + n, t0, 0, 0, 1);      /* memmove(b11+n, t0, 2n) */
    t0 = b11 + n; t1 = t0 + n;                        /* 4n, 5n */
    cmd(K_SMALL2FP, LOGN, b01, 0, 0, 0, 0);
    cmd(K_SMALL2FP, LOGN, b00, 0, 0, 1, 0);
    cmd(K_SMALL2FP, LOGN, b11, 0, 0, 2, 0);
    cmd(K_SMALL2FP, LOGN, b10, 0, 0, 3, 0);
    cmd(K_FFT, LOGN, b01, 0, 0, 0, 0);
    cmd(K_FFT, LOGN, b00, 0, 0, 0, 0);
    cmd(K_FFT, LOGN, b11, 0, 0, 0, 0);
    cmd(K_FFT, LOGN, b10, 0, 0, 0, 0);
    cmd(K_NEG, LOGN, b01, 0, 0, 0, 0);
    cmd(K_NEG, LOGN, b11, 0, 0, 0, 0);
    size_t tx = t1 + n, ty = tx + n;                  /* 6n, 7n */
    cmd(K_COPY, LOGN, tx, t0, 0, 0, 0);
    cmd(K_COPY, LOGN, ty, t1, 0, 0, 0);
    cmd(K_MULFFT, LOGN, tx, b00, 0, 0, 0);
    cmd(K_MULFFT, LOGN, ty, b10, 0, 0, 0);
    cmd(K_ADD, LOGN, tx, ty, 0, 0, 0);
    cmd(K_COPY, LOGN, ty, t0, 0, 0, 0);
    cmd(K_MULFFT, LOGN, ty, b01, 0, 0, 0);
    cmd(K_COPY, LOGN, t0, tx, 0, 0, 0);
    cmd(K_MULFFT, LOGN, t1, b11, 0, 0, 0);
    cmd(K_ADD, LOGN, t1, ty, 0, 0, 0);
    cmd(K_IFFT, LOGN, t0, 0, 0, 0, 0);
    cmd(K_MULCONST, LOGN, t0, 0, 0, fpr_p2_tab[LOGN], 0);
    cmd(K_IFFT, LOGN, t1, 0, 0, 0, 0);
    cmd(K_MULCONST, LOGN, t1, 0, 0, fpr_p2_tab[LOGN], 0);
    cmd(K_RINT, LOGN, t0, 0, 0, 0, 0);
    cmd(K_RINT, LOGN, t1, 0, 0, 0, 0);
    /* integer post-processing (done by the RTL controller) */
    uint32_t sqn = 0, ng = 0;
    int16_t s1tmp[N], s2tmp[N];
    for (size_t u = 0; u < n; u++) {
        int32_t z = (int32_t)khm[u] - (int32_t)(int64_t)mem[t0 + u];
        sqn += (uint32_t)(z * z); ng |= sqn; s1tmp[u] = (int16_t)z;
    }
    sqn |= -(ng >> 31);
    for (size_t u = 0; u < n; u++) s2tmp[u] = (int16_t)-(int64_t)mem[t1 + u];
    if (Zf(is_short_half)(sqn, s2tmp, LOGN)) { memcpy(s2, s2tmp, sizeof s2tmp); return 1; }
    return 0;
}

static void model_sign(int16_t *s2, inner_shake256_context *rng) {
    for (;;) {
        sampler_context spc;
        spc.sigma_min = fpr_sigma_min[LOGN];
        Zf(prng_init)(&spc.p, rng);
        gspc = &spc;
        if (trace) fprintf(trace, "A attempt\n");
        if (model_attempt(s2)) break;
    }
}

/* parse golden.txt-like data by regenerating from the DRBG */
static void load_entry(int i, unsigned char *nonce, unsigned char *sseed) {
    unsigned char entropy[48], seed[48], msg[3300], kgs[48];
    randombytes_init((unsigned char[48]){0}, NULL, 256);
    for (int k = 0; k < 48; k++) entropy[k] = (unsigned char)k;
    randombytes_init(entropy, NULL, 256);
    for (int k = 0; k <= i; k++) { randombytes(seed, 48); randombytes(msg, 33 * (k + 1)); }
    randombytes_init(seed, NULL, 256);
    randombytes(kgs, 48);
    static union { uint8_t b[FALCON_KEYGEN_TEMP_9]; uint64_t d; fpr f; } tmp;
    inner_shake256_context rng;
    inner_shake256_init(&rng); inner_shake256_inject(&rng, kgs, 48); inner_shake256_flip(&rng);
    Zf(keygen)(&rng, kf, kg, kF, kG, NULL, LOGN, tmp.b);
    randombytes(nonce, 40);
    randombytes(sseed, 48);
    inner_shake256_init(&rng);
    inner_shake256_inject(&rng, nonce, 40);
    inner_shake256_inject(&rng, msg, 33 * (i + 1));
    inner_shake256_flip(&rng);
    Zf(hash_to_point_vartime)(&rng, khm, LOGN);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "gm")) {
        for (int i = 0; i < 1024; i++) printf("%016llx\n", (unsigned long long)fpr_gm_tab[i]);
        return 0;
    }
    int tr = (argc > 2 && !strcmp(argv[1], "trace"));
    int first = tr ? atoi(argv[2]) : 0, last = tr ? first : 99;
    int ok = 0, attempts_total = 0;
    static union { uint8_t b[72 * 512]; uint64_t d; fpr f; } stmp;
    for (int i = first; i <= last; i++) {
        unsigned char nonce[40], sseed[48];
        int16_t s2m[N], s2r[N];
        load_entry(i, nonce, sseed);
        inner_shake256_context rng;
        inner_shake256_init(&rng); inner_shake256_inject(&rng, sseed, 48); inner_shake256_flip(&rng);
        Zf(sign_dyn)(s2r, &rng, kf, kg, kF, kG, khm, LOGN, stmp.b);
        if (tr) {
            trace = stdout;
            printf("S ");
            for (int k = 0; k < 48; k++) printf("%02x", sseed[k]);
            printf("\n");
            for (int k = 0; k < N; k++)
                printf("I %d %d %d %d %u\n", kf[k], kg[k], kF[k], kG[k], khm[k]);
            for (int k = 0; k < N; k++) printf("Z %d\n", s2r[k]);
        }
        memset(mem, 0, sizeof mem);
        ncmd = 0;
        inner_shake256_init(&rng); inner_shake256_inject(&rng, sseed, 48); inner_shake256_flip(&rng);
        model_sign(s2m, &rng);
        int same = !memcmp(s2m, s2r, sizeof s2m);
        ok += same;
        if (!tr) printf("entry %d: model %s reference (%lu engine commands)\n", i, same ? "==" : "!=", ncmd);
        else fprintf(stderr, "entry %d: %lu commands, match=%d\n", i, ncmd, same);
        (void)attempts_total;
    }
    if (!tr) printf("MODEL_RESULT %d/%d entries match reference sign_dyn\n", ok, last - first + 1);
    return 0;
}
