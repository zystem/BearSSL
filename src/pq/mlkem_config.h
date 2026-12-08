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
 * The settings of mlkem-native for BearSSL (src/pq/mlkem768.c). The
 * copy of mlkem-native is not changed; its own default settings
 * (mlkem-native/mlkem_native_config.h) apply to what is not set here.
 */

#ifndef BR_MLKEM_CONFIG_H__
#define BR_MLKEM_CONFIG_H__

#define MLK_CONFIG_PARAMETER_SET          768
#define MLK_CONFIG_NAMESPACE_PREFIX       br_mlk
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_NO_ASM
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_CONTEXT_PARAMETER
#define MLK_CONFIG_CONTEXT_PARAMETER_TYPE br_mlk_work *
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#define MLK_CUSTOM_ALLOC(v, T, N, ctx) \
	T *(v) = (T *)br_mlk_alloc(ctx, sizeof(T) * (N))
#define MLK_CUSTOM_FREE(v, T, N, ctx) br_mlk_free(ctx, v)
#define MLK_CONFIG_CUSTOM_ZEROIZE
#define mlk_zeroize br_mlk_zeroize


#include "mlkem-native/mlkem_native_config.h"

#endif
