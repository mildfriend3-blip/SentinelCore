#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t uid, uint32_t token, uint32_t salt) {
    uint32_t fold = ((uid ^ salt) + (uid << 4)) ^ ((salt >> 2) - (uid & 0x7fu));
    return (fold ^ token) == 0u;
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 0; i < 5000u; i++) {
        uint32_t s = 0x556677u;
        uint32_t f = ((i ^ s) + (i << 4)) ^ ((s >> 2) - (i & 0x7fu));
        ok += (uint32_t)kernel(i, f ^ (i & 1u), s);
    }
    printf("out=%u\n", ok);
    return 0;
}
