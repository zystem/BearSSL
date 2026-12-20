/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
 */

/*
 * Constant-time check of ML-KEM-768 under Valgrind (the method of ctgrind):
 * the secret inputs are marked as undefined, so memcheck reports a branch
 * or an address that depends on them; the public outputs are marked as
 * defined. mlkem-native has the same marks inside (built with
 * MLK_CONFIG_CT_TESTING_ENABLED). Built and run by test/mlkem_ct.py.
 *
 *   mlkem_ct keygen | encaps | decaps | decaps_bad | leak
 *
 * "leak" branches on a byte of the shared secret on purpose: Valgrind must
 * report it (the control that shows the check sees a leak).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <valgrind/memcheck.h>

#include "bearssl.h"

static unsigned char work[BR_MLKEM768_WORK_LEN];
static unsigned char pk[BR_MLKEM768_PUBLIC_LEN];
static unsigned char sk[BR_MLKEM768_SECRET_LEN];
static unsigned char ct[BR_MLKEM768_CT_LEN];
static unsigned char ss1[BR_MLKEM768_SS_LEN];
static unsigned char ss2[BR_MLKEM768_SS_LEN];

static void
fail(const char *what)
{
	fprintf(stderr, "mlkem_ct: %s\n", what);
	exit(2);
}

static void
fill(unsigned char *p, size_t n, unsigned char start)
{
	size_t u;

	for (u = 0; u < n; u ++) {
		p[u] = (unsigned char)(start + 7 * u);
	}
}

int
main(int argc, char **argv)
{
	unsigned char seed[BR_MLKEM768_SEED_LEN];
	unsigned char coins[BR_MLKEM768_COINS_LEN];
	const char *mode;

	if (argc != 2) {
		fail("usage: mlkem_ct keygen|encaps|decaps|decaps_bad|leak");
	}
	mode = argv[1];

	/* keygen: the seed is secret, pk is public, sk stays secret */
	fill(seed, sizeof seed, 3);
	VALGRIND_MAKE_MEM_UNDEFINED(seed, sizeof seed);
	if (!br_mlkem768_keygen(work, sizeof work, pk, sk, seed)) {
		fail("keygen failed");
	}
	VALGRIND_MAKE_MEM_DEFINED(pk, sizeof pk);
	if (strcmp(mode, "keygen") == 0) {
		/* nothing of the secrets is left in the work area */
		if (VALGRIND_CHECK_MEM_IS_DEFINED(work, sizeof work) != 0) {
			fail("the work area is still undefined");
		}
		puts("keygen ok");
		return 0;
	}

	/* encaps: the coins are secret, ct is public, ss stays secret */
	fill(coins, sizeof coins, 200);
	VALGRIND_MAKE_MEM_UNDEFINED(coins, sizeof coins);
	if (!br_mlkem768_encaps(work, sizeof work, ct, ss1, pk, coins)) {
		fail("encaps failed");
	}
	VALGRIND_MAKE_MEM_DEFINED(ct, sizeof ct);
	if (strcmp(mode, "encaps") == 0) {
		puts("encaps ok");
		return 0;
	}

	if (strcmp(mode, "decaps_bad") == 0) {
		ct[100] ^= 0x01;   /* implicit rejection: another secret */
	}
	/* decaps: sk is secret, ct is public */
	if (!br_mlkem768_decaps(work, sizeof work, ss2, ct, sk)) {
		fail("decaps failed");
	}
	if (strcmp(mode, "leak") == 0) {
		/* a branch on a secret byte: Valgrind must report it */
		if (ss2[0] == 0x55) {
			puts("leak branch taken");
		}
		puts("leak ok");
		return 0;
	}
	/* declassified only to compare the results */
	VALGRIND_MAKE_MEM_DEFINED(ss1, sizeof ss1);
	VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof ss2);
	if (strcmp(mode, "decaps") == 0) {
		if (memcmp(ss1, ss2, sizeof ss1) != 0) {
			fail("the shared secrets differ");
		}
		puts("decaps ok");
		return 0;
	}
	if (strcmp(mode, "decaps_bad") == 0) {
		if (memcmp(ss1, ss2, sizeof ss1) == 0) {
			fail("a changed ciphertext gave the same secret");
		}
		puts("decaps_bad ok");
		return 0;
	}
	fail("unknown mode");
	return 2;
}
