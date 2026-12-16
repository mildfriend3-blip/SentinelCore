#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t pin, uint32_t salt) {
    uint32_t h = (pin ^ salt) + (pin << 3) - (salt >> 2);
    return (h & 0xfffu) == 0x2a8u;
}
int main(void) {
    uint32_t hits = 0;
    for (uint32_t i = 0; i < 10000u; i++) hits += (uint32_t)kernel(i, 0x314159u);
    printf("out=%u\n", hits);
    return 0;
}
