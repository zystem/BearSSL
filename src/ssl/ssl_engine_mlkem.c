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


#include "inner.h"

/*
 * The only place that names the ML-KEM functions in the TLS code: a
 * program that never calls br_ssl_engine_set_tls13_mlkem768() does not
 * link them.
 */
static const br_tls13_kem_class mlkem768_impl = {
	&br_mlkem768_keygen,
	&br_mlkem768_encaps,
	&br_mlkem768_decaps
};

/* see bearssl_ssl.h */
int
br_ssl_engine_set_tls13_mlkem768(br_ssl_engine_context *cc,
	void *work, size_t work_len)
{
	br_ssl_engine_tls13_hy_wipe(cc);
	if (work == NULL || work_len < BR_SSL_TLS13_MLKEM768_WORK_LEN) {
		cc->tls13_kem = NULL;
		cc->tls13_hy_buf = NULL;
		return 0;
	}
	cc->tls13_kem = &mlkem768_impl;
	cc->tls13_hy_buf = work;
	br_ssl_engine_tls13_hy_wipe(cc);
	return 1;
}
