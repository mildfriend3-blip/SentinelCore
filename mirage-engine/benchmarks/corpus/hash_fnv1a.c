#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t x) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 4; i++) { h ^= (x >> (i * 8)) & 0xffu; h *= 16777619u; }
    return h;
}
int main(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < 10000u; i++) s ^= kernel(i + 17u);
    printf("out=%08x\n", s);
    return 0;
}
