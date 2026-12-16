#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t x, uint32_t y, uint32_t k) {
    for (int i = 0; i < 8; i++) {
        x = ((x >> 8) | (x << 24)) + y;
        x ^= k + (uint32_t)i;
        y = ((y << 3) | (y >> 29)) ^ x;
    }
    return x ^ y;
}
int main(void) {
    uint32_t r = 0x11223344u;
    for (uint32_t i = 0; i < 5000u; i++) r = kernel(r, i, 0x9e3779b9u);
    printf("out=%08x\n", r);
    return 0;
}
