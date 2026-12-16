#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t a, uint32_t b) {
    while (b != 0) { uint32_t t = a % b; a = b; b = t; }
    return a;
}
int main(void) {
    uint32_t acc = 0;
    for (uint32_t i = 1; i <= 500u; i++) acc += kernel(i * 12u + 7u, i * 5u + 3u);
    printf("out=%u\n", acc);
    return 0;
}
