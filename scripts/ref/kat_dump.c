/*
 * kat_dump.c -- replay the official Falcon-512 KAT generation (PQCgenKAT_sign)
 * and dump the hardware-facing inputs and intermediate golden values for
 * every KAT entry.  Links against the unmodified NIST Round-3 reference
 * implementation (Reference_Implementation/falcon512/falcon512int) and its
 * AES-CTR DRBG (KAT/generator/katrng.c).
 *
 * Output (one line per item, hex, to stdout), per entry:
 *   count, kg_seed (48 B fed to SHAKE256 for keygen), f, g, F, G (int8 x512),
 *   h (u16 x512), nonce (40 B), sign_seed (48 B), hm (u16 x512),
 *   s2 (int16 x512), pk, sk, sm (must equal the .rsp)
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "api.h"
#include "inner.h"
#include "katrng.h"

static void hexline(const char *name, const unsigned char *p, size_t n) {
    printf("%s = ", name);
    for (size_t i = 0; i < n; i++) printf("%02X", p[i]);
    printf("\n");
}
static void i8line(const char *name, const int8_t *p, size_t n) {
    printf("%s =", name);
    for (size_t i = 0; i < n; i++) printf(" %d", p[i]);
    printf("\n");
}
static void i16line(const char *name, const int16_t *p, size_t n) {
    printf("%s =", name);
    for (size_t i = 0; i < n; i++) printf(" %d", p[i]);
    printf("\n");
}
static void u16line(const char *name, const uint16_t *p, size_t n) {
    printf("%s =", name);
    for (size_t i = 0; i < n; i++) printf(" %u", p[i]);
    printf("\n");
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return c - 'A' + 10;
}

int main(int argc, char **argv) {
    /* Re-derive the per-entry seeds exactly like PQCgenKAT_sign.c. */
    unsigned char entropy[48], seeds[100][48], msgs[100][3300];
    int first = 0, last = 99;
    if (argc >= 3) { first = atoi(argv[1]); last = atoi(argv[2]); }
    for (int i = 0; i < 48; i++) entropy[i] = (unsigned char)i;
    randombytes_init(entropy, NULL, 256);
    for (int i = 0; i < 100; i++) {
        size_t mlen = 33 * (i + 1);
        randombytes(seeds[i], 48);
        randombytes(msgs[i], mlen);
    }
    static union { uint8_t b[FALCON_KEYGEN_TEMP_9]; uint64_t d; fpr f; } tmp;
    static union { uint8_t b[72 * 512]; uint64_t d; fpr f; } stmp;
    for (int i = first; i <= last; i++) {
        size_t mlen = 33 * (i + 1);
        unsigned char kg_seed[48], nonce[40], sseed[48];
        int8_t f[512], g[512], F[512], G[512];
        uint16_t h[512], hm[512];
        int16_t s2[512];
        inner_shake256_context rng;
        unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
        static unsigned char sm[3300 + CRYPTO_BYTES];
        unsigned long long smlen;

        printf("count = %d\n", i);
        hexline("seed", seeds[i], 48);
        /* keygen, mirrored from nist.c, while capturing the SHAKE seed */
        randombytes_init(seeds[i], NULL, 256);
        randombytes(kg_seed, 48);
        inner_shake256_init(&rng);
        inner_shake256_inject(&rng, kg_seed, 48);
        inner_shake256_flip(&rng);
        Zf(keygen)(&rng, f, g, F, G, h, 9, tmp.b);
        hexline("kg_seed", kg_seed, 48);
        i8line("f", f, 512); i8line("g", g, 512);
        i8line("F", F, 512); i8line("G", G, 512);
        u16line("h", h, 512);
        randombytes(nonce, 40);
        randombytes(sseed, 48);
        hexline("nonce", nonce, 40);
        hexline("sign_seed", sseed, 48);
        inner_shake256_init(&rng);
        inner_shake256_inject(&rng, nonce, 40);
        inner_shake256_inject(&rng, msgs[i], mlen);
        inner_shake256_flip(&rng);
        Zf(hash_to_point_vartime)(&rng, hm, 9);
        u16line("hm", hm, 512);
        inner_shake256_init(&rng);
        inner_shake256_inject(&rng, sseed, 48);
        inner_shake256_flip(&rng);
        Zf(sign_dyn)(s2, &rng, f, g, F, G, hm, 9, stmp.b);
        i16line("s2", s2, 512);

        /* Cross-check with the official API path (must reproduce the .rsp). */
        randombytes_init(seeds[i], NULL, 256);
        crypto_sign_keypair(pk, sk);
        crypto_sign(sm, &smlen, msgs[i], mlen, sk);
        hexline("pk", pk, sizeof pk);
        hexline("sk", sk, sizeof sk);
        hexline("sm", sm, (size_t)smlen);
        fflush(stdout);
    }
    (void)hexval;
    return 0;
}
