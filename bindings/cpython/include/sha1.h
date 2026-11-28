#ifndef _SHA1_H
#define _SHA1_H

#include "hash.h"

#include <stddef.h>

/* public api */
typedef struct Sha1Ctx Sha1Ctx;

extern CgrophyHashFunc *sha1_new(void);
extern void sha1_init(CgrophyHashFunc *ctx);
extern void sha1_update(CgrophyHashFunc *ctx, void *ptr, size_t len);
extern void sha1_final(CgrophyHashFunc *ctx, unsigned char *digest);
extern void sha1_destroy(CgrophyHashFunc *ctx);

#endif
