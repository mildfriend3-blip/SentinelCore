#include <stdint.h>
#include <stdio.h>

static int verify_token(uint32_t serial, uint32_t key) {
    uint32_t expected = (serial ^ 0xA5A55A5Au) + 0x13572468u;
    uint32_t folded = (expected ^ key) + ((expected & key) << 1);
    return (folded == (expected + key)) && ((serial + key) != 0);
}

int main(void) {
    uint32_t passed = 0;
    for (uint32_t i = 1; i <= 50000u; i++) {
        uint32_t k = ((i * 7u) ^ 0x33u) + 19u;
        passed += (uint32_t)verify_token(i, k);
    }
    printf("verified=%u\n", passed);
    return 0;
}
