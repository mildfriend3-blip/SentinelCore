#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t pin, uint32_t mask, uint32_t target) {
    uint32_t folded = ((pin ^ mask) + (pin & 0xffu)) - (mask >> 4);
    return (folded & 0xffffu) == (target & 0xffffu);
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 0; i < 5000u; i++) {
        uint32_t m = 0x1357u;
        uint32_t t = ((i ^ m) + (i & 0xffu)) - (m >> 4);
        ok += (uint32_t)kernel(i, m, t ^ (i & 1u));
    }
    printf("out=%u\n", ok);
    return 0;
}
