/*
 * prng_vectors.c -- golden stream for prng_chacha.v using the reference
 * rng.c / shake.c.  Output:
 *   line 1: 48 seed bytes (hex string)
 *   then "<kind> <value>" lines: kind 0 = get_u8, 1 = get_u64, 2 = re-init
 *   (a second prng_init from the same SHAKE context, as sign_dyn retries do)
 */
#include <stdio.h>
#include <stdlib.h>
#include "inner.h"

int main(int argc, char **argv) {
    int nops = argc > 1 ? atoi(argv[1]) : 3000;
    unsigned char seed[48];
    uint64_t r = 0x0123456789ABCDEFull;
    for (int i = 0; i < 48; i++) { r = r * 6364136223846793005ull + 1442695040888963407ull; seed[i] = (unsigned char)(r >> 56); }
    for (int i = 0; i < 48; i++) printf("%02x", seed[i]);
    printf("\n");
    inner_shake256_context sc;
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, seed, 48);
    inner_shake256_flip(&sc);
    prng p;
    Zf(prng_init)(&p, &sc);
    for (int k = 0; k < nops; k++) {
        r = r * 6364136223846793005ull + 1442695040888963407ull;
        if (k == nops / 2) { Zf(prng_init)(&p, &sc); printf("2 0\n"); continue; }
        /* sampler-like mix: u64 then u8, plus runs of u8 (BerExp) */
        int kind = ((r >> 60) < 6) ? 1 : 0;
        if (kind) printf("1 %016llx\n", (unsigned long long)prng_get_u64(&p));
        else      printf("0 %02x\n", prng_get_u8(&p));
    }
    return 0;
}
