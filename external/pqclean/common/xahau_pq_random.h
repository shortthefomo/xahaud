#ifndef XAHAU_PQ_RANDOM_H
#define XAHAU_PQ_RANDOM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fill out with n bytes. Returns 0, or aborts the process if the generator
 * fails. The default generator is RAND_bytes. xahau_pq_set_random replaces
 * it on this thread only. xahau_pq_clear_random restores RAND_bytes.
 * The override is for tests. Production code leaves it unset. */
int xahau_pq_random(uint8_t* out, size_t n);
void xahau_pq_set_random(int (*impl)(uint8_t* out, size_t n));
void xahau_pq_clear_random(void);

#ifdef __cplusplus
}
#endif

#endif
