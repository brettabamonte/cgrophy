#ifndef _SHA256_H
#define _SHA256_H

#include "hash.h"

#include <stddef.h>

/* public api */
typedef struct Sha256Ctx Sha256Ctx;

extern CgrophyHashFunc *sha256_new(void);
extern void sha256_init(CgrophyHashFunc *ctx);
extern void sha256_update(CgrophyHashFunc *ctx, unsigned char *ptr, size_t len);
extern void sha256_final(CgrophyHashFunc *ctx, unsigned char *digest);
extern void sha256_destroy(CgrophyHashFunc *ctx);

#endif
