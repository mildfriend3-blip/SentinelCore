#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t x) {
    uint32_t h = 5381u;
    for (int i = 0; i < 4; i++) { h = ((h << 5) + h) + ((x >> (i * 8)) & 0xffu); }
    return h;
}
int main(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < 10000u; i++) s += kernel(i * 13u);
    printf("out=%08x\n", s);
    return 0;
}
