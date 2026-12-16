#include <stdint.h>
#include <stdio.h>
#include <time.h>

static uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }

__attribute__((noinline))
static uint32_t spn_block_encrypt(uint32_t pt, const uint32_t rk[8]) {
    static const uint8_t sbox[16] = {0xE, 4, 0xD, 1, 2, 0xF, 0xB, 8, 3, 0xA, 6, 0xC, 5, 9, 0, 7};
    uint32_t st = pt;
    for (int r = 0; r < 8; r++) {
        st ^= rk[r];
        uint32_t sub = 0;
        for (int n = 0; n < 8; n++) {
            sub |= ((uint32_t)sbox[(st >> (n * 4)) & 0xFu]) << (n * 4);
        }
        st = rotl32(sub, 7) ^ rotl32(sub, 19) ^ (sub * 0x45d9f3bu);
    }
    return st ^ rk[7];
}

int main(void) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    uint32_t rk[8];
    for (int i = 0; i < 8; i++) rk[i] = 0x243f6a88u ^ ((uint32_t)i * 0x85ebca6bu);

    uint32_t digest = 0;
    for (uint32_t i = 0; i < 220000u; i++) {
        uint32_t ct = spn_block_encrypt(i ^ digest, rk);
        digest ^= ct + 0x9e3779b9u;
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = ((t1.tv_sec - t0.tv_sec) * 1000.0) + ((t1.tv_nsec - t0.tv_nsec) / 1e6);
    printf("stream=%08x internal_ms=%.3f\n", digest, ms);
    return 0;
}
