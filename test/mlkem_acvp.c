/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
 */

/*
 * ML-KEM-768 against the NIST ACVP vectors: the program for
 * test/mlkem_acvp.py. It reads lines on its standard input, each a word
 * and hex fields, and writes one line of hex (or FAIL) for each:
 *
 *   keygen D Z        ->  EK DK       (ML-KEM.KeyGen_internal(d, z))
 *   encaps EK M       ->  C K         (ML-KEM.Encaps_internal(ek, m))
 *   decaps DK C       ->  K
 *   ekcheck EK        ->  1 or 0      (the modulus check of FIPS 203, 7.2)
 *   dkcheck DK        ->  1 or 0      (the checks of FIPS 203, 7.3)
 *
 * "FAIL" is written when the library function returns 0.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bearssl.h"

#define LINE_MAX_LEN 40000

static unsigned char work[BR_MLKEM768_WORK_LEN];

static int
hexval(int c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

/* the next field of a line as bytes; exactly len bytes are wanted */
static unsigned char *
field(char **p, size_t len)
{
	unsigned char *b;
	char *s = *p;
	size_t u;

	while (*s == ' ') {
		s ++;
	}
	b = malloc(len ? len : 1);
	if (b == NULL) {
		exit(3);
	}
	for (u = 0; u < len; u ++) {
		int h = hexval(s[2 * u]), l = h < 0 ? -1 : hexval(s[2 * u + 1]);

		if (h < 0 || l < 0) {
			fprintf(stderr, "mlkem_acvp: bad hex (field of %zu bytes)\n",
				len);
			exit(2);
		}
		b[u] = (unsigned char)(h * 16 + l);
	}
	if (s[2 * len] != ' ' && s[2 * len] != '\n' && s[2 * len] != 0
		&& s[2 * len] != '\r')
	{
		fprintf(stderr, "mlkem_acvp: a field is longer than %zu bytes\n",
			len);
		exit(2);
	}
	*p = s + 2 * len;
	return b;
}

static void
out(const unsigned char *b, size_t len)
{
	size_t u;

	for (u = 0; u < len; u ++) {
		printf("%02X", b[u]);
	}
}

int
main(void)
{
	static char line[LINE_MAX_LEN];

	while (fgets(line, sizeof line, stdin) != NULL) {
		char *p = line;
		unsigned char seed[BR_MLKEM768_SEED_LEN];
		unsigned char pk[BR_MLKEM768_PUBLIC_LEN];
		unsigned char sk[BR_MLKEM768_SECRET_LEN];
		unsigned char ct[BR_MLKEM768_CT_LEN];
		unsigned char ss[BR_MLKEM768_SS_LEN];
		unsigned char *a = NULL, *b = NULL;

		if (strncmp(p, "keygen ", 7) == 0) {
			p += 7;
			a = field(&p, 32);
			b = field(&p, 32);
			memcpy(seed, a, 32);
			memcpy(seed + 32, b, 32);
			if (br_mlkem768_keygen(work, sizeof work, pk, sk, seed)) {
				out(pk, sizeof pk);
				printf(" ");
				out(sk, sizeof sk);
			} else {
				printf("FAIL");
			}
		} else if (strncmp(p, "encaps ", 7) == 0) {
			p += 7;
			a = field(&p, BR_MLKEM768_PUBLIC_LEN);
			b = field(&p, BR_MLKEM768_COINS_LEN);
			if (br_mlkem768_encaps(work, sizeof work, ct, ss, a, b)) {
				out(ct, sizeof ct);
				printf(" ");
				out(ss, sizeof ss);
			} else {
				printf("FAIL");
			}
		} else if (strncmp(p, "decaps ", 7) == 0) {
			p += 7;
			a = field(&p, BR_MLKEM768_SECRET_LEN);
			b = field(&p, BR_MLKEM768_CT_LEN);
			if (br_mlkem768_decaps(work, sizeof work, ss, b, a)) {
				out(ss, sizeof ss);
			} else {
				printf("FAIL");
			}
		} else if (strncmp(p, "ekcheck ", 8) == 0) {
			p += 8;
			a = field(&p, BR_MLKEM768_PUBLIC_LEN);
			printf("%d", br_mlkem768_check_public(work, sizeof work, a));
		} else if (strncmp(p, "dkcheck ", 8) == 0) {
			/* the secret key is checked inside decaps (FIPS 203, 7.3):
			   a bad key makes it return 0, whatever the ciphertext */
			p += 8;
			a = field(&p, BR_MLKEM768_SECRET_LEN);
			memset(ct, 0, sizeof ct);
			printf("%d", br_mlkem768_decaps(work, sizeof work, ss, ct, a));
		} else {
			fprintf(stderr, "mlkem_acvp: unknown line\n");
			return 2;
		}
		printf("\n");
		free(a);
		free(b);
	}
	return 0;
}
