#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    a += b; d ^= a; d = (d << 16) | (d >> 16);
    c += d; b ^= c; b = (b << 12) | (b >> 20);
    a += b; d ^= a; d = (d << 8) | (d >> 24);
    c += d; b ^= c; b = (b << 7) | (b >> 25);
    return a ^ b ^ c ^ d;
}
int main(void) {
    uint32_t r = 1u;
    for (uint32_t i = 0; i < 5000u; i++) r ^= kernel(r, i, i + 1u, i ^ 0x5au);
    printf("out=%08x\n", r);
    return 0;
}
