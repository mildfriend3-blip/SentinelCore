#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t x) {
    uint32_t h1 = 0x811c9dc5u, h2 = 0x9e3779b9u;
    h1 = (h1 ^ x) * 0x01000193u;
    h2 = (h2 + (x >> 3)) ^ (h1 << 5);
    return h1 ^ h2;
}
int main(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < 10000u; i++) s += kernel(i * 23u + 1u);
    printf("out=%08x\n", s);
    return 0;
}
