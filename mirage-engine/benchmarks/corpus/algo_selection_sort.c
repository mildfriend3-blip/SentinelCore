#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static void kernel(int32_t *a, int n) {
    for (int i = 0; i < n - 1; i++) {
        int min_idx = i;
        for (int j = i + 1; j < n; j++) { if (a[j] < a[min_idx]) min_idx = j; }
        int32_t t = a[i]; a[i] = a[min_idx]; a[min_idx] = t;
    }
}
int main(void) {
    int32_t arr[24];
    for (int i = 0; i < 24; i++) arr[i] = (23 - i) * 5 - 3;
    kernel(arr, 24);
    printf("out=%d:%d\n", arr[0], arr[23]);
    return 0;
}
