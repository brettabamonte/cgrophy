#ifndef _HMAC_H
#define _HMAC_H

#include "hash.h"

typedef struct CgrophyHmac CgrophyHmac;

extern CgrophyHmac* hmac_new(void);
extern void hmac_init(CgrophyHmac *obj, unsigned char *key, size_t key_len, CgrophyHashFuncType type);
extern void hmac_update(CgrophyHmac *obj, unsigned char *ptr, size_t len);
extern unsigned long hmac_digest_size(CgrophyHmac *obj);
extern void hmac_final(CgrophyHmac *obj, unsigned char *digest);
extern void hmac_destroy(CgrophyHmac *obj);

#endif
