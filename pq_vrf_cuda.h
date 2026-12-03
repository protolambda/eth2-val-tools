int pqvrf_cuda_init(const char *source, char *name, int name_len, char *err, int err_len);
int pqvrf_cuda_run(const unsigned long long *pre, int depth, int subtree_height, unsigned long long *out, char *err, int err_len);
