#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t k) {
    k ^= k >> 16; k *= 0x85ebca6bu; k ^= k >> 13; k *= 0xc2b2ae35u; k ^= k >> 16;
    return k;
}
int main(void) {
    uint32_t s = 1u;
    for (uint32_t i = 0; i < 10000u; i++) s ^= kernel(i + s);
    printf("out=%08x\n", s);
    return 0;
}
