#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t v0, uint32_t v1) {
    uint32_t sum = 0x9e3779b9u;
    v0 += ((v1 << 4) + 0x1111u) ^ (v1 + sum) ^ ((v1 >> 5) + 0x2222u);
    v1 += ((v0 << 4) + 0x3333u) ^ (v0 + sum) ^ ((v0 >> 5) + 0x4444u);
    return v0 ^ v1;
}
int main(void) {
    uint32_t r = 7u;
    for (uint32_t i = 0; i < 10000u; i++) r = kernel(r, i);
    printf("out=%08x\n", r);
    return 0;
}
