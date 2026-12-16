#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t y, uint32_t z, uint32_t sum) {
    uint32_t mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((sum ^ y) + (0x12345678u ^ z));
    return y + mx;
}
int main(void) {
    uint32_t a = 0x11111111u, b = 0x22222222u;
    for (uint32_t i = 0; i < 10000u; i++) {
        uint32_t na = kernel(a, b, i * 0x9e3779b9u);
        a = b; b = na;
    }
    printf("out=%08x%08x\n", a, b);
    return 0;
}
