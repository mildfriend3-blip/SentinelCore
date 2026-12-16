#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t x) {
    uint32_t h = 0, g = 0;
    for (int i = 0; i < 4; i++) {
        h = (h << 4) + ((x >> (i * 8)) & 0xffu);
        g = h & 0xf0000000u;
        if (g != 0) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}
int main(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < 10000u; i++) s += kernel(i * 31u + 7u);
    printf("out=%08x\n", s);
    return 0;
}
