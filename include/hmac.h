#ifndef _HMAC_H
#define _HMAC_H

#include "hash.h"
#include "types.h"

#include <stddef.h>

typedef struct CgrophyHmac CgrophyHmac;

extern CgrophyHmac* hmac_new(void);
extern void hmac_init(CgrophyHmac *obj, u8 *key, size_t key_len, CgrophyHashFuncType type);
extern void hmac_update(CgrophyHmac *obj, unsigned char *ptr, size_t len);
extern u16 hmac_digest_size(CgrophyHmac *obj);
extern void hmac_final(CgrophyHmac *obj, unsigned char *digest);
extern void hmac_destroy(CgrophyHmac *obj);

#endif
