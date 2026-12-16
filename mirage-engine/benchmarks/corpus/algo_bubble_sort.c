#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static void kernel(int32_t *a, int n) {
    for (int i = 0; i < n - 1; i++) {
        for (int j = 0; j < n - 1 - i; j++) {
            if (a[j] > a[j + 1]) { int32_t t = a[j]; a[j] = a[j + 1]; a[j + 1] = t; }
        }
    }
}
int main(void) {
    int32_t arr[24];
    for (int i = 0; i < 24; i++) arr[i] = (23 - i) * 3 + 1;
    kernel(arr, 24);
    printf("out=%d:%d\n", arr[0], arr[23]);
    return 0;
}
