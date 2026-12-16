#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t x) {
    uint32_t h = 0;
    for (int i = 0; i < 4; i++) { h += (x >> (i * 8)) & 0xffu; h += h << 10; h ^= h >> 6; }
    h += h << 3; h ^= h >> 11; h += h << 15;
    return h;
}
int main(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < 10000u; i++) s += kernel(i ^ 0x9e37u);
    printf("out=%08x\n", s);
    return 0;
}
