#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static void kernel(int32_t *h, int n, int idx) {
    while (1) {
        int largest = idx, l = 2 * idx + 1, r = 2 * idx + 2;
        if (l < n && h[l] > h[largest]) largest = l;
        if (r < n && h[r] > h[largest]) largest = r;
        if (largest == idx) break;
        int32_t t = h[idx]; h[idx] = h[largest]; h[largest] = t;
        idx = largest;
    }
}
int main(void) {
    int32_t h[31];
    for (int i = 0; i < 31; i++) h[i] = i * 3 + 1;
    for (int i = 14; i >= 0; i--) kernel(h, 31, i);
    printf("out=%d:%d\n", h[0], h[30]);
    return 0;
}
