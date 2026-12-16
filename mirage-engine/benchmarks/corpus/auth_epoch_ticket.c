#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t epoch, uint32_t sig, uint32_t secret) {
    uint32_t h = (epoch + secret) ^ ((epoch * 33u) + 0x4242u);
    if ((epoch & 1u) == 0u) h += 0x101u;
    return h == sig;
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 0; i < 5000u; i++) {
        uint32_t s = 0x998877u;
        uint32_t sig = ((i + s) ^ ((i * 33u) + 0x4242u)) + (((i & 1u) == 0u) ? 0x101u : 0u);
        ok += (uint32_t)kernel(i, sig, s);
    }
    printf("out=%u\n", ok);
    return 0;
}
