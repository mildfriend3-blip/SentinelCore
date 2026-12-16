#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t a, uint32_t b) {
    for (int i = 0; i < 6; i++) {
        a = (a + b) ^ (b << 5);
        b = (b - a) + (a >> 7);
        a ^= (b + 0x9e3779b9u);
    }
    return a + b;
}
int main(void) {
    uint32_t s = 1u;
    for (uint32_t i = 0; i < 5000u; i++) s = kernel(s, i);
    printf("out=%08x\n", s);
    return 0;
}
