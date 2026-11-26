/*
 * bezout_vectors.c -- test vectors for the RTL zint_bezout unit, computed by
 * the unmodified reference zint_bezout() (falcon round-3 keygen.c).
 * Output (hex words, one record per vector):
 *   V <len> <ok>
 *   x[0..len) y[0..len) u[0..len) v[0..len)      (one word per line)
 * u, v are only compared when ok = 1.
 */
#include "keygen.c"
#include <stdio.h>
#include <stdlib.h>

static uint64_t st = 0x9E3779B97F4A7C15ull;
static uint32_t rnd31(void) {
    st ^= st << 13; st ^= st >> 7; st ^= st << 17;
    return (uint32_t)(st >> 20) & 0x7FFFFFFF;
}
static void rand_odd_pos(uint32_t *x, size_t len, int topbits) {
    for (size_t i = 0; i < len; i++) x[i] = rnd31();
    /* positive, top limb limited to topbits bits (>= 1) */
    x[len - 1] &= (topbits >= 31) ? 0x3FFFFFFF : ((1u << topbits) - 1);
    if (x[len - 1] == 0 && len > 1) x[len - 1] = 1;
    x[0] |= 1;
}
/* x *= 3 (small multiply, keeps it odd) */
static void mul3(uint32_t *x, size_t len) { zint_mul_small(x, len, 3); }

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 60;
    static uint32_t x[512], y[512], u[512], v[512], tmp[4 * 512];
    static const size_t lens[] = { 1, 2, 3, 7, 14, 27, 53, 106 };
    int nok = 0;
    for (int t = 0; t < n; t++) {
        size_t len = lens[t % 8];
        int top = 1 + (int)(rnd31() % 30);
        rand_odd_pos(x, len, top);
        rand_odd_pos(y, len, 1 + (int)(rnd31() % 30));
        if (t % 7 == 6) { mul3(x, len); mul3(y, len); }        /* gcd >= 3 -> fail  */
        if (t % 11 == 10) { memset(x, 0, len * 4); x[0] = 1; } /* x = 1             */
        if (t % 13 == 12) memcpy(y, x, len * 4);               /* x = y (gcd = x)   */
        /* keep x, y < 2^(31 len - 1) (positive) */
        x[len - 1] &= 0x3FFFFFFF; y[len - 1] &= 0x3FFFFFFF;
        x[0] |= 1; y[0] |= 1;
        int ok = zint_bezout(u, v, x, y, len, tmp);
        nok += ok;
        printf("V %zu %d\n", len, ok);
        for (size_t i = 0; i < len; i++) printf("%08x\n", x[i]);
        for (size_t i = 0; i < len; i++) printf("%08x\n", y[i]);
        for (size_t i = 0; i < len; i++) printf("%08x\n", ok ? u[i] : 0);
        for (size_t i = 0; i < len; i++) printf("%08x\n", ok ? v[i] : 0);
    }
    fprintf(stderr, "%d vectors, %d with ok=1\n", n, nok);
    return 0;
}
