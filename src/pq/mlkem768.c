/*
 * Copyright (c) 2026 The BearSSL TLS 1.3 fork contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * ML-KEM-768 from mlkem-native (src/pq/mlkem-native, unchanged), built
 * as one unit: portable C only, deterministic API only, the large
 * buffers taken from a work area that the caller gives (a stack in that
 * area: mlkem-native frees in the reverse order of allocation).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "inner.h"

typedef struct {
	unsigned char *base;
	size_t len, used, peak;
} br_mlk_work;

static void *
br_mlk_alloc(br_mlk_work *w, size_t n)
{
	void *p;

	n = (n + 63) & ~(size_t)63;
	if (w == NULL || n > w->len - w->used) {
		return NULL;
	}
	p = w->base + w->used;
	w->used += n;
	if (w->used > w->peak) {
		w->peak = w->used;
	}
	return p;
}

static void
br_mlk_free(br_mlk_work *w, void *p)
{
	if (w != NULL && p != NULL) {
		w->used = (size_t)((unsigned char *)p - w->base);
	}
}

static void
br_mlk_zeroize(void *p, size_t len)
{
	volatile unsigned char *q = (volatile unsigned char *)p;

	while (len -- > 0) {
		*q ++ = 0;
	}
}

/* the settings: mlkem_config.h, found from mlkem-native/src/common.h */
#define MLK_CONFIG_FILE "../../mlkem_config.h"
#include "mlkem-native/mlkem_native.c"

#define BR_MLK_ALIGN   64

/* a work area aligned to 64 bytes inside the caller's buffer */
static int
br_mlk_work_init(br_mlk_work *w, void *work, size_t work_len)
{
	size_t skip;

	skip = (size_t)(-(uintptr_t)work) & (BR_MLK_ALIGN - 1);
	if (work == NULL || work_len < skip) {
		return 0;
	}
	w->base = (unsigned char *)work + skip;
	w->len = work_len - skip;
	w->used = 0;
	w->peak = 0;
	return 1;
}

static int
br_mlk_work_done(br_mlk_work *w, void *work, size_t work_len, int rc)
{
	br_mlk_zeroize(work, work_len);
	(void)w;
	return rc == 0;
}

/* see bearssl_kem.h */
int
br_mlkem768_keygen(void *work, size_t work_len,
	void *pk, void *sk, const void *seed)
{
	br_mlk_work w;
	int rc;

	if (!br_mlk_work_init(&w, work, work_len)) {
		return 0;
	}
	rc = br_mlk_keypair_derand(pk, sk, seed, &w);
	if (rc != 0) {
		br_mlk_zeroize(pk, BR_MLKEM768_PUBLIC_LEN);
		br_mlk_zeroize(sk, BR_MLKEM768_SECRET_LEN);
	}
	return br_mlk_work_done(&w, work, work_len, rc);
}

/* see bearssl_kem.h */
int
br_mlkem768_encaps(void *work, size_t work_len,
	void *ct, void *ss, const void *pk, const void *coins)
{
	br_mlk_work w;
	int rc;

	if (!br_mlk_work_init(&w, work, work_len)) {
		return 0;
	}
	rc = br_mlk_enc_derand(ct, ss, pk, coins, &w);
	if (rc != 0) {
		br_mlk_zeroize(ss, BR_MLKEM768_SS_LEN);
	}
	return br_mlk_work_done(&w, work, work_len, rc);
}

/* see bearssl_kem.h */
int
br_mlkem768_decaps(void *work, size_t work_len,
	void *ss, const void *ct, const void *sk)
{
	br_mlk_work w;
	int rc;

	if (!br_mlk_work_init(&w, work, work_len)) {
		return 0;
	}
	rc = br_mlk_dec(ss, ct, sk, &w);
	if (rc != 0) {
		br_mlk_zeroize(ss, BR_MLKEM768_SS_LEN);
	}
	return br_mlk_work_done(&w, work, work_len, rc);
}

/* see bearssl_kem.h */
int
br_mlkem768_check_public(void *work, size_t work_len, const void *pk)
{
	br_mlk_work w;
	int rc;

	if (!br_mlk_work_init(&w, work, work_len)) {
		return 0;
	}
	rc = br_mlk_check_pk(pk, &w);
	return br_mlk_work_done(&w, work, work_len, rc);
}
