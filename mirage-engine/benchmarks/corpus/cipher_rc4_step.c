#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t a, uint32_t b) {
    uint32_t x = a ^ 0x55aa55aau, y = b + 0x13579bdfu;
    for (int i = 0; i < 8; i++) {
        x = (x + y) ^ (x >> 3);
        y = (y - x) + (y << 2);
    }
    return x ^ y;
}
int main(void) {
    uint32_t r = 0;
    for (uint32_t i = 0; i < 5000u; i++) r ^= kernel(i, r);
    printf("out=%08x\n", r);
    return 0;
}
