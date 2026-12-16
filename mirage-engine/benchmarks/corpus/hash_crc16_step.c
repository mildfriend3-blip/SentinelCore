#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t data) {
    uint32_t crc = 0xffffu ^ (data & 0xffffu);
    for (int i = 0; i < 8; i++) { crc = (crc & 1u) ? ((crc >> 1) ^ 0xA001u) : (crc >> 1); }
    return crc;
}
int main(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < 5000u; i++) s ^= kernel(i * 11u + 5u);
    printf("out=%08x\n", s);
    return 0;
}
