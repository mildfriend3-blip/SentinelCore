#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t serial, uint32_t sig) {
    uint32_t c = (serial + 0xCAFEu) ^ (serial >> 4);
    if ((c & 0xffu) == 0u) return 0;
    return (c - 17u) == sig;
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 1; i <= 5000u; i++) ok += (uint32_t)kernel(i, ((i + 0xCAFEu) ^ (i >> 4)) - 17u);
    printf("out=%u\n", ok);
    return 0;
}
