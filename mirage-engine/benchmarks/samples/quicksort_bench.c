#include <stdint.h>
#include <stdio.h>

static void swap_i32(int32_t *a, int32_t *b) {
    int32_t t = *a;
    *a = *b;
    *b = t;
}

static void quicksort(int32_t *arr, int lo, int hi) {
    if (lo >= hi) return;
    int32_t pivot = arr[(lo + hi) / 2];
    int i = lo, j = hi;
    while (i <= j) {
        while (arr[i] < pivot) i++;
        while (arr[j] > pivot) j--;
        if (i <= j) {
            swap_i32(&arr[i], &arr[j]);
            i++;
            j--;
        }
    }
    if (lo < j) quicksort(arr, lo, j);
    if (i < hi) quicksort(arr, i, hi);
}

int main(void) {
    enum { N = 2048 };
    int32_t arr[N];
    uint32_t seed = 0xCAFEBABEu;
    for (int i = 0; i < N; i++) {
        seed = seed * 1664525u + 1013904223u;
        arr[i] = (int32_t)(seed ^ (uint32_t)(i * 17));
    }
    quicksort(arr, 0, N - 1);
    uint32_t digest = 0;
    for (int i = 0; i < N; i++) {
        digest = (digest * 31u) + (uint32_t)arr[i];
    }
    printf("sorted_digest=%08x min=%d max=%d\n", digest, arr[0], arr[N - 1]);
    return 0;
}
