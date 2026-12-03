#include <stdint.h>

int pqvrf_metal_init(const char *source, char *name, int name_len, char *err, int err_len);
int pqvrf_metal_run(const uint32_t *lanes, int depth, int subtree_height, uint32_t *out, char *err, int err_len);
