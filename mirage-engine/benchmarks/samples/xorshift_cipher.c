#include <stdint.h>
#include <stdio.h>
#include <time.h>

__attribute__((noinline))
static uint32_t xorshift_mix(uint32_t s, uint32_t k) {
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    return (s + k) ^ (k - 0x45d9f3bu);
}

int main(void) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    uint32_t state = 0x243F6A88u;
    for (uint32_t i = 1; i <= 4000000u; i++) {
        state = xorshift_mix(state, i ^ 0xA5A55A5Au);
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = ((t1.tv_sec - t0.tv_sec) * 1000.0) + ((t1.tv_nsec - t0.tv_nsec) / 1e6);
    printf("cipher=%08x internal_ms=%.3f\n", state, ms);
    return 0;
}
