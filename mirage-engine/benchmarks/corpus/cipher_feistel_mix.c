#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t l, uint32_t r) {
    for (int i = 0; i < 6; i++) {
        uint32_t f = ((r ^ 0x3c6ef372u) + (r >> 4)) ^ (uint32_t)(i * 0x1111u);
        uint32_t nl = r;
        r = l ^ f;
        l = nl;
    }
    return (l << 16) ^ r;
}
int main(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < 5000u; i++) s += kernel(i, s);
    printf("out=%08x\n", s);
    return 0;
}
