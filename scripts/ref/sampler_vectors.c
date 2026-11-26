/*
 * sampler_vectors.c -- golden SamplerZ outputs from the reference sign.c
 * (Zf(sampler) with sigma_min = fpr_sigma_min[9]) driven by the reference
 * ChaCha20 PRNG seeded from SHAKE256(seed).
 * Output: line 1 seed hex; then "<mu> <isigma> <z>" (hex, hex, decimal).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "inner.h"


static uint64_t d2u(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 2000;
    unsigned char seed[48];
    uint64_t r = 0xC0FFEE1234ull;
    for (int i = 0; i < 48; i++) { r = r * 6364136223846793005ull + 1442695040888963407ull; seed[i] = (unsigned char)(r >> 56); }
    for (int i = 0; i < 48; i++) printf("%02x", seed[i]);
    printf("\n");
    inner_shake256_context sc;
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, seed, 48);
    inner_shake256_flip(&sc);
    sampler_context spc;
    spc.sigma_min = fpr_sigma_min[9];
    Zf(prng_init)(&spc.p, &sc);
    for (int k = 0; k < n; k++) {
        r = r * 6364136223846793005ull + 1442695040888963407ull;
        double mu = ((double)(int64_t)(r >> 40) - 8388608.0) / 1024.0;   /* +-8192 */
        if (k % 9 == 0) mu = (double)((int)(r >> 50) - 8192);            /* integers */
        r = r * 6364136223846793005ull + 1442695040888963407ull;
        double isig = 1.0 / (1.2778 + 0.5427 * (double)(r >> 11) / 9007199254740992.0);
        int z = Zf(sampler)(&spc, d2u(mu), d2u(isig));
        printf("%016llx %016llx %d\n", (unsigned long long)d2u(mu),
            (unsigned long long)d2u(isig), z);
    }
    return 0;
}
