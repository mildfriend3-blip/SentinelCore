#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t x) {
    uint32_t a = 1u, b = 0u;
    for (int i = 0; i < 4; i++) { a = (a + ((x >> (i * 8)) & 0xffu)) % 65521u; b = (b + a) % 65521u; }
    return (b << 16) | a;
}
int main(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < 5000u; i++) s ^= kernel(i * 29u);
    printf("out=%08x\n", s);
    return 0;
}
