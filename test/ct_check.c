/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
 */

/*
 * Constant-time check of the secret-dependent code of BearSSL under
 * Valgrind (the method of ctgrind, also called TIMECOP): the secret inputs
 * (keys, seeds, plaintext) are marked as undefined, so memcheck reports a
 * branch or a memory address that depends on them. Built and run by
 * test/ct_check.py, once for each mode.
 *
 *   ct_check list          the names of the modes, one on a line
 *   ct_check MODE          run one mode; exit 0 (the report is Valgrind's)
 *
 * The modes named leak_* are the controls: they use code that is not
 * constant-time on purpose (a branch on a secret byte, the table-based AES
 * and DES), and Valgrind must report them: without them a clean result
 * would mean nothing.
 *
 * The outputs are never branched on; where the code under test makes a
 * public decision (the result of a tag check, of a padding check) the value
 * is marked as defined first.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <valgrind/memcheck.h>

#include "bearssl.h"
#include "ct_rsa_key.h"

#define SECRET(p, n)   VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n)   VALGRIND_MAKE_MEM_DEFINED((p), (n))

static void
fill(unsigned char *p, size_t n, unsigned start)
{
	size_t u;

	for (u = 0; u < n; u ++) {
		p[u] = (unsigned char)(start + 7 * u);
	}
}

/* ---- block ciphers ---- */

static int
m_aes_ct_cbc(void)
{
	unsigned char key[32], iv[16], buf[64];
	br_aes_ct_cbcenc_keys e;
	br_aes_ct_cbcdec_keys d;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_aes_ct_cbcenc_init(&e, key, sizeof key);
	br_aes_ct_cbcenc_run(&e, iv, buf, sizeof buf);
	fill(iv, sizeof iv, 2);
	br_aes_ct_cbcdec_init(&d, key, sizeof key);
	br_aes_ct_cbcdec_run(&d, iv, buf, sizeof buf);
	return 0;
}

static int
m_aes_ct64_cbc(void)
{
	unsigned char key[32], iv[16], buf[64];
	br_aes_ct64_cbcenc_keys e;
	br_aes_ct64_cbcdec_keys d;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_aes_ct64_cbcenc_init(&e, key, sizeof key);
	br_aes_ct64_cbcenc_run(&e, iv, buf, sizeof buf);
	fill(iv, sizeof iv, 2);
	br_aes_ct64_cbcdec_init(&d, key, sizeof key);
	br_aes_ct64_cbcdec_run(&d, iv, buf, sizeof buf);
	return 0;
}

static int
m_aes_ct_ctr(void)
{
	unsigned char key[32], iv[12], buf[100];
	br_aes_ct_ctr_keys k;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_aes_ct_ctr_init(&k, key, sizeof key);
	br_aes_ct_ctr_run(&k, iv, 1, buf, sizeof buf);
	return 0;
}

static int
m_aes_ct64_ctr(void)
{
	unsigned char key[32], iv[12], buf[100];
	br_aes_ct64_ctr_keys k;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_aes_ct64_ctr_init(&k, key, sizeof key);
	br_aes_ct64_ctr_run(&k, iv, 1, buf, sizeof buf);
	return 0;
}

static int
m_des_ct_cbc(void)
{
	unsigned char key[24], iv[8], buf[64];
	br_des_ct_cbcenc_keys e;
	br_des_ct_cbcdec_keys d;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_des_ct_cbcenc_init(&e, key, sizeof key);
	br_des_ct_cbcenc_run(&e, iv, buf, sizeof buf);
	fill(iv, sizeof iv, 2);
	br_des_ct_cbcdec_init(&d, key, sizeof key);
	br_des_ct_cbcdec_run(&d, iv, buf, sizeof buf);
	return 0;
}

/* ---- stream cipher and MACs ---- */

static int
m_chacha20_ct(void)
{
	unsigned char key[32], iv[12], buf[130];

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_chacha20_ct_run(key, iv, 1, buf, sizeof buf);
	return 0;
}

static int
chapoly(br_poly1305_run p)
{
	unsigned char key[32], iv[12], aad[20], buf[130], tag[16];

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(aad, sizeof aad, 4);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	p(key, iv, buf, sizeof buf, aad, sizeof aad, tag,
		&br_chacha20_ct_run, 1);
	return 0;
}

static int m_poly1305_ctmul(void) { return chapoly(&br_poly1305_ctmul_run); }
static int m_poly1305_ctmul32(void) { return chapoly(&br_poly1305_ctmul32_run); }
static int m_poly1305_i15(void) { return chapoly(&br_poly1305_i15_run); }

static int
gcm(br_ghash gh)
{
	unsigned char key[32], iv[12], aad[20], buf[100], tag[16];
	br_aes_ct_ctr_keys bc;
	br_gcm_context gc;
	uint32_t ok;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(aad, sizeof aad, 4);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_aes_ct_ctr_init(&bc, key, sizeof key);
	br_gcm_init(&gc, &bc.vtable, gh);
	br_gcm_reset(&gc, iv, sizeof iv);
	br_gcm_aad_inject(&gc, aad, sizeof aad);
	br_gcm_flip(&gc);
	br_gcm_run(&gc, 1, buf, sizeof buf);
	br_gcm_get_tag(&gc, tag);
	br_gcm_reset(&gc, iv, sizeof iv);
	br_gcm_aad_inject(&gc, aad, sizeof aad);
	br_gcm_flip(&gc);
	br_gcm_run(&gc, 0, buf, sizeof buf);
	ok = br_gcm_check_tag(&gc, tag);
	PUBLIC(&ok, sizeof ok);
	return ok != 1;
}

static int m_gcm_ctmul(void) { return gcm(&br_ghash_ctmul); }
static int m_gcm_ctmul32(void) { return gcm(&br_ghash_ctmul32); }
static int m_gcm_ctmul64(void) { return gcm(&br_ghash_ctmul64); }

static int
m_ccm_ct(void)
{
	unsigned char key[32], nonce[12], aad[20], buf[100], tag[16];
	br_aes_ct_ctrcbc_keys bc;
	br_ccm_context cc;
	uint32_t ok;

	fill(key, sizeof key, 1);
	fill(nonce, sizeof nonce, 2);
	fill(aad, sizeof aad, 4);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_aes_ct_ctrcbc_init(&bc, key, sizeof key);
	br_ccm_init(&cc, &bc.vtable);
	br_ccm_reset(&cc, nonce, sizeof nonce, sizeof aad, sizeof buf, 16);
	br_ccm_aad_inject(&cc, aad, sizeof aad);
	br_ccm_flip(&cc);
	br_ccm_run(&cc, 1, buf, sizeof buf);
	br_ccm_get_tag(&cc, tag);
	br_ccm_reset(&cc, nonce, sizeof nonce, sizeof aad, sizeof buf, 16);
	br_ccm_aad_inject(&cc, aad, sizeof aad);
	br_ccm_flip(&cc);
	br_ccm_run(&cc, 0, buf, sizeof buf);
	ok = br_ccm_check_tag(&cc, tag);
	PUBLIC(&ok, sizeof ok);
	return ok != 1;
}

static int
hmac(const br_hash_class *hc)
{
	unsigned char key[40], msg[100], out[64];
	br_hmac_key_context kc;
	br_hmac_context ctx;

	fill(key, sizeof key, 1);
	fill(msg, sizeof msg, 2);
	SECRET(key, sizeof key);
	SECRET(msg, sizeof msg);
	br_hmac_key_init(&kc, hc, key, sizeof key);
	br_hmac_init(&ctx, &kc, 0);
	br_hmac_update(&ctx, msg, sizeof msg);
	br_hmac_out(&ctx, out);
	return 0;
}

static int m_hmac_sha1(void) { return hmac(&br_sha1_vtable); }
static int m_hmac_sha256(void) { return hmac(&br_sha256_vtable); }
static int m_hmac_sha384(void) { return hmac(&br_sha384_vtable); }
static int m_hmac_sha512(void) { return hmac(&br_sha512_vtable); }

static int
m_hmac_drbg(void)
{
	unsigned char seed[48], out[100];
	br_hmac_drbg_context rc;

	fill(seed, sizeof seed, 1);
	SECRET(seed, sizeof seed);
	br_hmac_drbg_init(&rc, &br_sha256_vtable, seed, sizeof seed);
	br_hmac_drbg_generate(&rc, out, sizeof out);
	br_hmac_drbg_generate(&rc, out, sizeof out);
	return 0;
}

/* ---- RSA (private operations; the key is secret, the modulus is not) ---- */

static void
rsa_key(br_rsa_private_key *sk, unsigned char *copy)
{
	/* the key components are copied: the arrays are const */
	size_t off = 0;

	memcpy(copy + off, CT_RSA_P, sizeof CT_RSA_P);
	sk->p = copy + off; sk->plen = sizeof CT_RSA_P; off += sizeof CT_RSA_P;
	memcpy(copy + off, CT_RSA_Q, sizeof CT_RSA_Q);
	sk->q = copy + off; sk->qlen = sizeof CT_RSA_Q; off += sizeof CT_RSA_Q;
	memcpy(copy + off, CT_RSA_DP, sizeof CT_RSA_DP);
	sk->dp = copy + off; sk->dplen = sizeof CT_RSA_DP; off += sizeof CT_RSA_DP;
	memcpy(copy + off, CT_RSA_DQ, sizeof CT_RSA_DQ);
	sk->dq = copy + off; sk->dqlen = sizeof CT_RSA_DQ; off += sizeof CT_RSA_DQ;
	memcpy(copy + off, CT_RSA_IQ, sizeof CT_RSA_IQ);
	sk->iq = copy + off; sk->iqlen = sizeof CT_RSA_IQ; off += sizeof CT_RSA_IQ;
	sk->n_bitlen = 2048;
	SECRET(copy, off);
	/*
	 * The length of each component is not secret by design (the code
	 * skips the leading zero bytes with a branch, and the i32 code takes
	 * the bit length of p and q from their value: rsa_i31_priv.c "These
	 * lengths are not considered secret"). So the first 4 bytes of p and
	 * q and the first byte of the other components are declassified. The
	 * test cannot see a branch on the value of those bytes.
	 */
	PUBLIC(sk->p, 4);
	PUBLIC(sk->q, 4);
	PUBLIC(sk->dp, 1);
	PUBLIC(sk->dq, 1);
	PUBLIC(sk->iq, 1);
}

static int
rsa_private(br_rsa_private fn)
{
	br_rsa_private_key sk;
	unsigned char kb[5 * 128], x[256];
	uint32_t r;

	if (fn == 0) {
		puts("not available on this build");
		return 0;
	}
	rsa_key(&sk, kb);
	fill(x, sizeof x, 5);
	x[0] = 0x01;
	r = fn(x, &sk);
	PUBLIC(&r, sizeof r);
	return r != 1;
}

static int m_rsa_i31_private(void) { return rsa_private(&br_rsa_i31_private); }
static int m_rsa_i15_private(void) { return rsa_private(&br_rsa_i15_private); }
static int m_rsa_i32_private(void) { return rsa_private(&br_rsa_i32_private); }
static int m_rsa_i62_private(void) { return rsa_private(br_rsa_i62_private_get()); }

static int
rsa_sign(br_rsa_pkcs1_sign fn)
{
	br_rsa_private_key sk;
	unsigned char kb[5 * 128], hash[32], sig[256];
	uint32_t r;

	if (fn == 0) {
		puts("not available on this build");
		return 0;
	}
	rsa_key(&sk, kb);
	fill(hash, sizeof hash, 6);
	r = fn(BR_HASH_OID_SHA256, hash, sizeof hash, &sk, sig);
	PUBLIC(&r, sizeof r);
	return r != 1;
}

static int m_rsa_i31_sign(void) { return rsa_sign(&br_rsa_i31_pkcs1_sign); }
static int m_rsa_i15_sign(void) { return rsa_sign(&br_rsa_i15_pkcs1_sign); }
static int m_rsa_i32_sign(void) { return rsa_sign(&br_rsa_i32_pkcs1_sign); }
static int m_rsa_i62_sign(void) { return rsa_sign(br_rsa_i62_pkcs1_sign_get()); }

/* the decryption of a pre-master secret (constant time whether the padding is valid) */
static int
m_rsa_ssl_decrypt(void)
{
	br_rsa_private_key sk;
	unsigned char kb[5 * 128], x[256];
	uint32_t r;

	rsa_key(&sk, kb);
	fill(x, sizeof x, 8);
	x[0] = 0x01;
	r = br_rsa_ssl_decrypt(&br_rsa_i31_private, &sk, x, sizeof x);
	PUBLIC(&r, sizeof r);
	return 0;
}

/* ---- elliptic curves: the scalar is secret ---- */

static int
ec_mul(const br_ec_impl *impl, int curve)
{
	unsigned char x[80], pt[140], r[140];
	const unsigned char *g;
	size_t glen, olen;
	uint32_t rc;

	if (impl == NULL) {
		puts("not available on this build");
		return 0;
	}
	g = impl->generator(curve, &glen);
	impl->order(curve, &olen);
	fill(x, sizeof x, 9);
	x[0] = 0x01;
	SECRET(x, olen);
	memcpy(pt, g, glen);
	rc = impl->mul(pt, glen, x, olen, curve);
	PUBLIC(&rc, sizeof rc);
	/* the key generation: the same scalar, the generator */
	rc = impl->mulgen(r, x, olen, curve);
	(void)rc;
	return 0;
}

#define EC(name, impl, curve) \
	static int m_ec_ ## name(void) { return ec_mul((impl), (curve)); }

EC(prime_i15_p256, &br_ec_prime_i15, BR_EC_secp256r1)
EC(prime_i15_p384, &br_ec_prime_i15, BR_EC_secp384r1)
EC(prime_i15_p521, &br_ec_prime_i15, BR_EC_secp521r1)
EC(prime_i31_p256, &br_ec_prime_i31, BR_EC_secp256r1)
EC(prime_i31_p384, &br_ec_prime_i31, BR_EC_secp384r1)
EC(prime_i31_p521, &br_ec_prime_i31, BR_EC_secp521r1)
EC(all_m15_p256, &br_ec_all_m15, BR_EC_secp256r1)
EC(all_m31_p384, &br_ec_all_m31, BR_EC_secp384r1)
EC(all_m31_p521, &br_ec_all_m31, BR_EC_secp521r1)
EC(p256_m15, &br_ec_p256_m15, BR_EC_secp256r1)
EC(p256_m31, &br_ec_p256_m31, BR_EC_secp256r1)
EC(p256_m62, br_ec_p256_m62_get(), BR_EC_secp256r1)
EC(p256_m64, br_ec_p256_m64_get(), BR_EC_secp256r1)
EC(c25519_i15, &br_ec_c25519_i15, BR_EC_curve25519)
EC(c25519_i31, &br_ec_c25519_i31, BR_EC_curve25519)
EC(c25519_m15, &br_ec_c25519_m15, BR_EC_curve25519)
EC(c25519_m31, &br_ec_c25519_m31, BR_EC_curve25519)
EC(c25519_m62, br_ec_c25519_m62_get(), BR_EC_curve25519)
EC(c25519_m64, br_ec_c25519_m64_get(), BR_EC_curve25519)

/* ---- the controls: code that is not constant-time on purpose ---- */

static int
m_leak_branch(void)
{
	unsigned char s[16];
	volatile int hit = 0;

	fill(s, sizeof s, 13);
	SECRET(s, sizeof s);
	if (s[0] == 0x55) {
		hit = 1;
	}
	return hit;
}

static int
m_leak_aes_big(void)
{
	unsigned char key[16], iv[16], buf[32];
	br_aes_big_cbcenc_keys e;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_aes_big_cbcenc_init(&e, key, sizeof key);
	br_aes_big_cbcenc_run(&e, iv, buf, sizeof buf);
	return 0;
}

static int
m_leak_aes_small(void)
{
	unsigned char key[16], iv[16], buf[32];
	br_aes_small_cbcenc_keys e;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_aes_small_cbcenc_init(&e, key, sizeof key);
	br_aes_small_cbcenc_run(&e, iv, buf, sizeof buf);
	return 0;
}

static int
m_leak_des_tab(void)
{
	unsigned char key[24], iv[8], buf[32];
	br_des_tab_cbcenc_keys e;

	fill(key, sizeof key, 1);
	fill(iv, sizeof iv, 2);
	fill(buf, sizeof buf, 3);
	SECRET(key, sizeof key);
	SECRET(buf, sizeof buf);
	br_des_tab_cbcenc_init(&e, key, sizeof key);
	br_des_tab_cbcenc_run(&e, iv, buf, sizeof buf);
	return 0;
}

#define M(n) { #n, m_ ## n }

static const struct {
	const char *name;
	int (*fn)(void);
} modes[] = {
	M(aes_ct_cbc), M(aes_ct64_cbc), M(aes_ct_ctr), M(aes_ct64_ctr),
	M(des_ct_cbc), M(chacha20_ct),
	M(poly1305_ctmul), M(poly1305_ctmul32), M(poly1305_i15),
	M(gcm_ctmul), M(gcm_ctmul32), M(gcm_ctmul64), M(ccm_ct),
	M(hmac_sha1), M(hmac_sha256), M(hmac_sha384), M(hmac_sha512),
	M(hmac_drbg),
	M(rsa_i31_private), M(rsa_i15_private), M(rsa_i32_private),
	M(rsa_i62_private), M(rsa_i31_sign), M(rsa_i15_sign), M(rsa_i32_sign),
	M(rsa_i62_sign), M(rsa_ssl_decrypt),
	M(ec_prime_i15_p256), M(ec_prime_i15_p384), M(ec_prime_i15_p521),
	M(ec_prime_i31_p256), M(ec_prime_i31_p384), M(ec_prime_i31_p521),
	M(ec_all_m15_p256), M(ec_all_m31_p384), M(ec_all_m31_p521),
	M(ec_p256_m15), M(ec_p256_m31), M(ec_p256_m62), M(ec_p256_m64),
	M(ec_c25519_i15), M(ec_c25519_i31), M(ec_c25519_m15),
	M(ec_c25519_m31), M(ec_c25519_m62), M(ec_c25519_m64),
	M(leak_branch), M(leak_aes_big), M(leak_aes_small), M(leak_des_tab)
};

int
main(int argc, char **argv)
{
	size_t u;

	if (argc != 2) {
		fprintf(stderr, "usage: ct_check list | MODE\n");
		return 2;
	}
	if (strcmp(argv[1], "list") == 0) {
		for (u = 0; u < sizeof modes / sizeof modes[0]; u ++) {
			puts(modes[u].name);
		}
		return 0;
	}
	for (u = 0; u < sizeof modes / sizeof modes[0]; u ++) {
		if (strcmp(argv[1], modes[u].name) == 0) {
			int r = modes[u].fn();

			printf("%s %s\n", modes[u].name, r == 0 ? "done" : "FAILED");
			return r != 0;
		}
	}
	fprintf(stderr, "ct_check: unknown mode\n");
	return 2;
}
