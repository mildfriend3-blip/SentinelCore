#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static void kernel(const int32_t *a, int na, const int32_t *b, int nb, int32_t *out) {
    int i = 0, j = 0, k = 0;
    while (i < na && j < nb) { out[k++] = (a[i] <= b[j]) ? a[i++] : b[j++]; }
    while (i < na) out[k++] = a[i++];
    while (j < nb) out[k++] = b[j++];
}
int main(void) {
    int32_t a[16], b[16], out[32];
    for (int i = 0; i < 16; i++) { a[i] = i * 2; b[i] = i * 2 + 1; }
    kernel(a, 16, b, 16, out);
    int32_t sum = 0;
    for (int i = 0; i < 32; i++) sum += out[i] * (i + 1);
    printf("out=%d\n", sum);
    return 0;
}
