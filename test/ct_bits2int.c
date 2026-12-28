/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
 */

/*
 * The nonce of an ECDSA signature goes through br_ecdsa_i*_bits2int(). This
 * program marks the input as uninitialized for MemorySanitizer, which then
 * stops at any branch or memory index that depends on it. Run it with
 * test/ct_check.sh. It checks what clang does before code generation: not
 * the machine code of a release build, and not the time taken. And it can
 * miss things: MemorySanitizer does not follow carries, so a secret that
 * only reaches a bit through a carry or a borrow (as in -x >> 31) is lost.
 *
 * "ct_bits2int leak" branches on the input on purpose: the run must fail,
 * which shows that the tool sees such a thing.
 */
#include <stdio.h>
#include <string.h>
#include <sanitizer/msan_interface.h>

#include "inner.h"

static volatile int sink;

int
main(int argc, char *argv[])
{
	static const br_ec_curve_def *curves[] = {
		&br_secp256r1, &br_secp384r1, &br_secp521r1
	};
	unsigned char k[66];
	uint32_t n31[24], x31[24];
	uint16_t n15[48], x15[48];
	size_t u, len, hlen;

	memset(k, 0x5A, sizeof k);
	if (argc > 1 && strcmp(argv[1], "leak") == 0) {
		__msan_poison(k, sizeof k);
		if (k[0] == 0) {
			sink = 1;
		}
		return 0;
	}
	for (u = 0; u < 3; u ++) {
		len = curves[u]->order_len;
		br_i31_decode(n31, curves[u]->order, len);
		br_i15_decode(n15, curves[u]->order, len);
		/* shorter than, as long as and longer than the order */
		for (hlen = 20; hlen <= sizeof k; hlen ++) {
			__msan_poison(k, sizeof k);
			br_ecdsa_i31_bits2int(x31, k, hlen, n31[0]);
			br_ecdsa_i15_bits2int(x15, k, hlen, n15[0]);
			__msan_unpoison(k, sizeof k);
		}
	}
	printf("ct_bits2int: ok\n");
	return 0;
}
