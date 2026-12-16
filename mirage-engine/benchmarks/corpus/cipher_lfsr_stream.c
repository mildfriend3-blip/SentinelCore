#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t state) {
    for (int i = 0; i < 8; i++) {
        uint32_t bit = ((state >> 0) ^ (state >> 2) ^ (state >> 3) ^ (state >> 5)) & 1u;
        state = (state >> 1) | (bit << 31);
    }
    return state ^ 0x5a5a5a5au;
}
int main(void) {
    uint32_t s = 0x12345678u;
    for (int i = 0; i < 5000u; i++) s = kernel(s ^ (uint32_t)i);
    printf("out=%08x\n", s);
    return 0;
}
