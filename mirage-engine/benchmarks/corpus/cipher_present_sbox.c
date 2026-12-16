#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t x) {
    static const uint8_t sbox[16] = {12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2};
    uint32_t out = 0;
    for (int i = 0; i < 8; i++) {
        uint32_t nib = (x >> (i * 4)) & 0xfu;
        out |= ((uint32_t)sbox[nib]) << (i * 4);
    }
    return out ^ (out >> 7);
}
int main(void) {
    uint32_t s = 0xCAFEu;
    for (uint32_t i = 0; i < 5000u; i++) s = kernel(s + i);
    printf("out=%08x\n", s);
    return 0;
}
