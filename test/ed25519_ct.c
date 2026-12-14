/*
 * Constant-time check of Ed25519 (src/ec/ed25519_i31.c) under Valgrind
 * (the method of ctgrind): the seed (the private key) is marked as
 * undefined, so memcheck reports a branch or an address that depends on
 * it; the public key and the signature are public and are marked as
 * defined. Built and run by test/ed25519_ct.py.
 *
 *   ed25519_ct pubkey | sign | leak
 *
 * "leak" branches on a byte of the secret on purpose: Valgrind must
 * report it (the control that shows the check sees a leak).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <valgrind/memcheck.h>

#include "bearssl.h"

static void
fail(const char *what)
{
	fprintf(stderr, "ed25519_ct: %s\n", what);
	exit(2);
}

int
main(int argc, char **argv)
{
	unsigned char seed[32], pub[32], sig[64], msg[100], pub2[32], sig2[64];
	size_t u;

	if (argc != 2) {
		fail("usage: ed25519_ct pubkey|sign|leak");
	}
	for (u = 0; u < sizeof seed; u ++) {
		seed[u] = (unsigned char)(3 + 7 * u);
	}
	for (u = 0; u < sizeof msg; u ++) {
		msg[u] = (unsigned char)(11 * u);
	}
	/* the same computation without marks, for the comparison */
	br_ed25519_i31_pubkey(pub2, seed);
	br_ed25519_i31_sign(sig2, seed, msg, sizeof msg);

	VALGRIND_MAKE_MEM_UNDEFINED(seed, sizeof seed);
	if (strcmp(argv[1], "leak") == 0) {
		/* a branch on a secret byte: Valgrind must report it */
		if (seed[0] == 0x03) {
			puts("leak branch taken");
		}
		puts("leak ok");
		return 0;
	}
	br_ed25519_i31_pubkey(pub, seed);
	VALGRIND_MAKE_MEM_DEFINED(pub, sizeof pub);
	if (strcmp(argv[1], "pubkey") == 0) {
		if (memcmp(pub, pub2, sizeof pub) != 0) {
			fail("the public key differs");
		}
		puts("pubkey ok");
		return 0;
	}
	if (strcmp(argv[1], "sign") == 0) {
		br_ed25519_i31_sign(sig, seed, msg, sizeof msg);
		VALGRIND_MAKE_MEM_DEFINED(sig, sizeof sig);
		if (memcmp(sig, sig2, sizeof sig) != 0) {
			fail("the signature differs");
		}
		if (br_ed25519_i31_verify(pub, msg, sizeof msg, sig) != 1) {
			fail("the signature is refused");
		}
		puts("sign ok");
		return 0;
	}
	fail("unknown mode");
	return 2;
}
