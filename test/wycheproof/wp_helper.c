/*
 * Helper of test/wycheproof/run.py: reads one test per line from standard
 * input and prints, for each implementation of the algorithm that this build
 * has, what the library did. It decides nothing: run.py compares the facts
 * with the expected result of the vector.
 *
 * Input line: COMMAND ARGUMENT... (hex strings; "-" is an empty string).
 * Output: one line "NAME key=value ..." for each implementation, then a
 * line with a single ".". A value "-" means that the implementation cannot
 * take the parameters of the vector (an API that has no way to express it).
 *
 *   gcm KEY IV AAD MSG CT TAG          enc dec pt
 *   cbc KEY IV MSG CT                  enc pt rt  (AES-CBC; MSG is padded here
 *                                      with PKCS#5: the library has no padding)
 *   ccm KEY IV AAD MSG CT TAG          reset enc dec pt
 *   chapoly KEY IV AAD MSG CT TAG      enc dec pt
 *   chactr KEY IV COUNTER MSG CT       ct cnt wrap  (raw ChaCha20, 32-bit
 *                                      counter, COUNTER is 4 bytes, little-endian)
 *   hmac HASH KEY MSG TAG              mac
 *   hkdf HASH IKM SALT INFO SIZE OKM   n eq
 *   x25519 PUBLIC PRIVATE SHARED       rc eq
 *   ecdh CURVE PUBLIC PRIVATE SHARED   rc eq
 *   ecdsa FORMAT CURVE DIGEST PUBLIC SIG   v     (FORMAT asn1 or raw)
 *   rsavrfy HASH N E DIGEST SIG        v eq      (PKCS#1 v1.5 signature)
 *   rsapss HASH MGFHASH SLEN N E DIGEST SIG   v   (RSASSA-PSS)
 *   rsaoaep HASH MGFHASH N P Q DP DQ IQ LABEL CT MSG   dec pt
 *   rsasign HASH N P Q DP DQ IQ DIGEST SIG   rc eq   (PKCS#1 v1.5 signing)
 *   mlkgen SEED EK DK                  rc ek dk   (ML-KEM-768 key pair)
 *   mlkenc M EK C K                    rc chk c k (encapsulation)
 *   mlkdec DK C K                      rc k       (decapsulation)
 *   mlkseed SEED EK C K                rc ek k    (key pair from a seed, then
 *                                      decapsulation with its secret key)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bearssl.h"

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

typedef struct {
	unsigned char *p;
	size_t n;
} bytes;

static bytes
unhex(const char *s)
{
	bytes b;
	size_t i, len;

	if (strcmp(s, "-") == 0) {
		b.p = malloc(1);
		b.n = 0;
		return b;
	}
	len = strlen(s);
	if (len % 2 != 0) {
		fprintf(stderr, "odd hex string\n");
		exit(2);
	}
	b.p = malloc(len / 2 + 1);
	b.n = len / 2;
	for (i = 0; i < b.n; i ++) {
		int h = hexval(s[2 * i]), l = hexval(s[2 * i + 1]);

		if (h < 0 || l < 0) {
			fprintf(stderr, "bad hex digit\n");
			exit(2);
		}
		b.p[i] = (unsigned char)(h * 16 + l);
	}
	return b;
}

static int
eq(const unsigned char *a, const unsigned char *b, size_t n)
{
	return n == 0 || memcmp(a, b, n) == 0;
}

/* ---- AES-GCM ---- */

typedef struct {
	const char *name;
	const br_block_ctr_class *ctr;
	br_ghash gh;
} gcm_impl;

static void
do_gcm(bytes *a)
{
	gcm_impl impls[16];
	size_t nimpl = 0, u;
	const br_block_ctr_class *xni = br_aes_x86ni_ctr_get_vtable();
	br_ghash pcl = br_ghash_pclmul_get();

	impls[nimpl ++] = (gcm_impl){ "ct+ctmul64", &br_aes_ct_ctr_vtable, &br_ghash_ctmul64 };
	impls[nimpl ++] = (gcm_impl){ "ct64+ctmul", &br_aes_ct64_ctr_vtable, &br_ghash_ctmul };
	impls[nimpl ++] = (gcm_impl){ "big+ctmul32", &br_aes_big_ctr_vtable, &br_ghash_ctmul32 };
	impls[nimpl ++] = (gcm_impl){ "small+ctmul64", &br_aes_small_ctr_vtable, &br_ghash_ctmul64 };
	if (xni != NULL && pcl != NULL) {
		impls[nimpl ++] = (gcm_impl){ "x86ni+pclmul", xni, pcl };
	}
	for (u = 0; u < nimpl; u ++) {
		union {
			const br_block_ctr_class *vt;
			br_aes_ct_ctr_keys ct;
			br_aes_ct64_ctr_keys ct64;
			br_aes_big_ctr_keys big;
			br_aes_small_ctr_keys small;
			br_aes_x86ni_ctr_keys xni;
		} k;
		br_gcm_context gc;
		bytes *key = &a[0], *iv = &a[1], *aad = &a[2], *msg = &a[3];
		bytes *ct = &a[4], *tag = &a[5];
		unsigned char *buf, t[16];
		int e = 0, d = 0, p = 0;

		if (key->n != 16 && key->n != 24 && key->n != 32) {
			printf("%s enc=- dec=- pt=-\n", impls[u].name);
			continue;
		}
		impls[u].ctr->init(&k.vt, key->p, key->n);
		br_gcm_init(&gc, &k.vt, impls[u].gh);
		buf = malloc(msg->n + 1);

		memcpy(buf, msg->p, msg->n);
		br_gcm_reset(&gc, iv->p, iv->n);
		br_gcm_aad_inject(&gc, aad->p, aad->n);
		br_gcm_flip(&gc);
		br_gcm_run(&gc, 1, buf, msg->n);
		br_gcm_get_tag(&gc, t);
		e = eq(buf, ct->p, ct->n) && tag->n <= 16 && eq(t, tag->p, tag->n);

		free(buf);
		buf = malloc(ct->n + 1);
		memcpy(buf, ct->p, ct->n);
		br_gcm_reset(&gc, iv->p, iv->n);
		br_gcm_aad_inject(&gc, aad->p, aad->n);
		br_gcm_flip(&gc);
		br_gcm_run(&gc, 0, buf, ct->n);
		d = tag->n <= 16 && tag->n > 0
			&& br_gcm_check_tag_trunc(&gc, tag->p, tag->n) == 1;
		p = eq(buf, msg->p, msg->n) && ct->n == msg->n;
		free(buf);
		printf("%s enc=%d dec=%d pt=%d\n", impls[u].name, e, d, p);
	}
}

/* ---- ChaCha20 with an initial counter (raw, IETF: 12-byte IV) ---- */

static void
do_chactr(bytes *a)
{
	br_chacha20_run chas[2];
	const char *cn[2];
	size_t nc = 0, j;
	bytes *key = &a[0], *iv = &a[1], *cnt = &a[2], *msg = &a[3], *ct = &a[4];

	chas[nc] = &br_chacha20_ct_run; cn[nc ++] = "ct";
	if (br_chacha20_sse2_get() != NULL) {
		chas[nc] = br_chacha20_sse2_get(); cn[nc ++] = "sse2";
	}
	for (j = 0; j < nc; j ++) {
		unsigned char *buf;
		uint32_t cc, r, blocks;
		int e, c, w;

		if (key->n != 32 || iv->n != 12 || cnt->n != 4) {
			printf("%s ct=- cnt=- wrap=-\n", cn[j]);
			continue;
		}
		cc = (uint32_t)cnt->p[0] | ((uint32_t)cnt->p[1] << 8)
			| ((uint32_t)cnt->p[2] << 16) | ((uint32_t)cnt->p[3] << 24);
		blocks = (uint32_t)((msg->n + 63) / 64);
		buf = malloc(msg->n + 1);
		memcpy(buf, msg->p, msg->n);
		r = chas[j](key->p, iv->p, cc, buf, msg->n);
		e = ct->n == msg->n && eq(buf, ct->p, ct->n);
		c = r == (uint32_t)(cc + blocks);
		w = blocks > 0 && r < cc;
		free(buf);
		printf("%s ct=%d cnt=%d wrap=%d\n", cn[j], e, c, w);
	}
}

/* ---- ML-KEM-768 ---- */

static void
do_mlkgen(bytes *a)
{
	bytes *seed = &a[0], *ek = &a[1], *dk = &a[2];
	unsigned char *w, *pk, *sk;
	int rc, e, d;

	if (seed->n != BR_MLKEM768_SEED_LEN) {
		printf("mlkem768 rc=- ek=- dk=-\n");
		return;
	}
	w = malloc(BR_MLKEM768_WORK_LEN);
	pk = malloc(BR_MLKEM768_PUBLIC_LEN);
	sk = malloc(BR_MLKEM768_SECRET_LEN);
	rc = br_mlkem768_keygen(w, BR_MLKEM768_WORK_LEN, pk, sk, seed->p);
	e = ek->n == BR_MLKEM768_PUBLIC_LEN && eq(pk, ek->p, ek->n);
	d = dk->n == BR_MLKEM768_SECRET_LEN && eq(sk, dk->p, dk->n);
	printf("mlkem768 rc=%d ek=%d dk=%d\n", rc, e, d);
	free(w);
	free(pk);
	free(sk);
}

static void
do_mlkenc(bytes *a)
{
	bytes *m = &a[0], *ek = &a[1], *c = &a[2], *k = &a[3];
	unsigned char *w, ct[BR_MLKEM768_CT_LEN], ss[BR_MLKEM768_SS_LEN];
	int rc, chk, ec, ek_;

	if (m->n != BR_MLKEM768_COINS_LEN || ek->n != BR_MLKEM768_PUBLIC_LEN) {
		printf("mlkem768 rc=- chk=- c=- k=-\n");
		return;
	}
	w = malloc(BR_MLKEM768_WORK_LEN);
	memset(ct, 0, sizeof ct);
	memset(ss, 0, sizeof ss);
	chk = br_mlkem768_check_public(w, BR_MLKEM768_WORK_LEN, ek->p);
	rc = br_mlkem768_encaps(w, BR_MLKEM768_WORK_LEN, ct, ss, ek->p, m->p);
	ec = c->n == sizeof ct && eq(ct, c->p, c->n);
	ek_ = k->n == sizeof ss && eq(ss, k->p, k->n);
	printf("mlkem768 rc=%d chk=%d c=%d k=%d\n", rc, chk, ec, ek_);
	free(w);
}

static void
do_mlkdec(bytes *a)
{
	bytes *dk = &a[0], *c = &a[1], *k = &a[2];
	unsigned char *w, ss[BR_MLKEM768_SS_LEN];
	int rc;

	if (dk->n != BR_MLKEM768_SECRET_LEN || c->n != BR_MLKEM768_CT_LEN) {
		printf("mlkem768 rc=- k=-\n");
		return;
	}
	w = malloc(BR_MLKEM768_WORK_LEN);
	memset(ss, 0, sizeof ss);
	rc = br_mlkem768_decaps(w, BR_MLKEM768_WORK_LEN, ss, c->p, dk->p);
	printf("mlkem768 rc=%d k=%d\n", rc, k->n == sizeof ss && eq(ss, k->p, k->n));
	free(w);
}

static void
do_mlkseed(bytes *a)
{
	bytes *seed = &a[0], *ek = &a[1], *c = &a[2], *k = &a[3];
	unsigned char *w, *pk, *sk, ss[BR_MLKEM768_SS_LEN];
	int rc, e;

	if (seed->n != BR_MLKEM768_SEED_LEN || c->n != BR_MLKEM768_CT_LEN) {
		printf("mlkem768 rc=- ek=- k=-\n");
		return;
	}
	w = malloc(BR_MLKEM768_WORK_LEN);
	pk = malloc(BR_MLKEM768_PUBLIC_LEN);
	sk = malloc(BR_MLKEM768_SECRET_LEN);
	memset(ss, 0, sizeof ss);
	rc = br_mlkem768_keygen(w, BR_MLKEM768_WORK_LEN, pk, sk, seed->p);
	e = ek->n == 0 || (ek->n == BR_MLKEM768_PUBLIC_LEN
		&& eq(pk, ek->p, ek->n));
	if (rc) {
		rc = br_mlkem768_decaps(w, BR_MLKEM768_WORK_LEN, ss, c->p, sk);
	}
	printf("mlkem768 rc=%d ek=%d k=%d\n", rc, e,
		k->n == sizeof ss && eq(ss, k->p, k->n));
	free(w);
	free(pk);
	free(sk);
}

/* ---- AES-CBC (raw: PKCS#5 padding is made here, the library has none) ---- */

static void
do_cbc(bytes *a)
{
	static const char *const names[] = { "ct", "ct64", "big", "small",
		"x86ni", "pwr8" };
	size_t u;

	for (u = 0; u < sizeof names / sizeof names[0]; u ++) {
		const br_block_cbcenc_class *ev = NULL;
		const br_block_cbcdec_class *dv = NULL;
		union {
			const br_block_cbcenc_class *vt;
			br_aes_ct_cbcenc_keys ct;
			br_aes_ct64_cbcenc_keys ct64;
			br_aes_big_cbcenc_keys big;
			br_aes_small_cbcenc_keys small;
			br_aes_x86ni_cbcenc_keys x86ni;
			br_aes_pwr8_cbcenc_keys pwr8;
		} ke;
		union {
			const br_block_cbcdec_class *vt;
			br_aes_ct_cbcdec_keys ct;
			br_aes_ct64_cbcdec_keys ct64;
			br_aes_big_cbcdec_keys big;
			br_aes_small_cbcdec_keys small;
			br_aes_x86ni_cbcdec_keys x86ni;
			br_aes_pwr8_cbcdec_keys pwr8;
		} kd;
		bytes *key = &a[0], *iv = &a[1], *msg = &a[2], *ct = &a[3];
		unsigned char *pad, *buf, ivb[16];
		size_t plen;
		int e = 0, p = 0, rt = 0;

		switch (u) {
		case 0: ev = &br_aes_ct_cbcenc_vtable;
			dv = &br_aes_ct_cbcdec_vtable; break;
		case 1: ev = &br_aes_ct64_cbcenc_vtable;
			dv = &br_aes_ct64_cbcdec_vtable; break;
		case 2: ev = &br_aes_big_cbcenc_vtable;
			dv = &br_aes_big_cbcdec_vtable; break;
		case 3: ev = &br_aes_small_cbcenc_vtable;
			dv = &br_aes_small_cbcdec_vtable; break;
		case 4: ev = br_aes_x86ni_cbcenc_get_vtable();
			dv = br_aes_x86ni_cbcdec_get_vtable(); break;
		case 5: ev = br_aes_pwr8_cbcenc_get_vtable();
			dv = br_aes_pwr8_cbcdec_get_vtable(); break;
		}
		if (ev == NULL || dv == NULL) {
			continue;
		}
		if ((key->n != 16 && key->n != 24 && key->n != 32)
			|| iv->n != 16 || ct->n == 0 || (ct->n & 15) != 0)
		{
			printf("%s enc=- pt=- rt=-\n", names[u]);
			continue;
		}
		plen = (msg->n | 15) + 1;
		pad = malloc(plen);
		memcpy(pad, msg->p, msg->n);
		memset(pad + msg->n, (int)(plen - msg->n), plen - msg->n);

		/* encrypt the padded message */
		ev->init(&ke.vt, key->p, key->n);
		memcpy(ivb, iv->p, 16);
		buf = malloc(plen);
		memcpy(buf, pad, plen);
		ev->run(&ke.vt, ivb, buf, plen);
		e = plen == ct->n && eq(buf, ct->p, ct->n);
		free(buf);

		/* decrypt the ciphertext of the vector, then encrypt that
		   again: the raw round trip must give the ciphertext back */
		dv->init(&kd.vt, key->p, key->n);
		memcpy(ivb, iv->p, 16);
		buf = malloc(ct->n);
		memcpy(buf, ct->p, ct->n);
		dv->run(&kd.vt, ivb, buf, ct->n);
		p = plen == ct->n && eq(buf, pad, plen);
		ev->init(&ke.vt, key->p, key->n);
		memcpy(ivb, iv->p, 16);
		ev->run(&ke.vt, ivb, buf, ct->n);
		rt = eq(buf, ct->p, ct->n);
		free(buf);
		free(pad);
		printf("%s enc=%d pt=%d rt=%d\n", names[u], e, p, rt);
	}
}

/* ---- AES-CCM ---- */

static void
do_ccm(bytes *a)
{
	static const struct {
		const char *name;
		const br_block_ctrcbc_class *vt;
	} impls[] = {
		{ "ct", &br_aes_ct_ctrcbc_vtable },
		{ "ct64", &br_aes_ct64_ctrcbc_vtable },
		{ "big", &br_aes_big_ctrcbc_vtable },
		{ "small", &br_aes_small_ctrcbc_vtable }
	};
	size_t u;

	for (u = 0; u < sizeof impls / sizeof impls[0]; u ++) {
		union {
			const br_block_ctrcbc_class *vt;
			br_aes_ct_ctrcbc_keys ct;
			br_aes_ct64_ctrcbc_keys ct64;
			br_aes_big_ctrcbc_keys big;
			br_aes_small_ctrcbc_keys small;
		} k;
		br_ccm_context cc;
		bytes *key = &a[0], *iv = &a[1], *aad = &a[2], *msg = &a[3];
		bytes *ct = &a[4], *tag = &a[5];
		unsigned char *buf, t[16];
		int r, e = 0, d = 0, p = 0;

		if (key->n != 16 && key->n != 24 && key->n != 32) {
			printf("%s reset=- enc=- dec=- pt=-\n", impls[u].name);
			continue;
		}
		impls[u].vt->init(&k.vt, key->p, key->n);
		br_ccm_init(&cc, &k.vt);
		buf = malloc(msg->n + 1);
		memcpy(buf, msg->p, msg->n);
		r = br_ccm_reset(&cc, iv->p, iv->n, aad->n, msg->n, tag->n);
		if (!r) {
			free(buf);
			printf("%s reset=0 enc=0 dec=0 pt=0\n", impls[u].name);
			continue;
		}
		br_ccm_aad_inject(&cc, aad->p, aad->n);
		br_ccm_flip(&cc);
		br_ccm_run(&cc, 1, buf, msg->n);
		if (br_ccm_get_tag(&cc, t) == tag->n) {
			e = eq(buf, ct->p, ct->n) && eq(t, tag->p, tag->n);
		}
		free(buf);
		buf = malloc(ct->n + 1);
		memcpy(buf, ct->p, ct->n);
		r = br_ccm_reset(&cc, iv->p, iv->n, aad->n, ct->n, tag->n);
		if (r) {
			br_ccm_aad_inject(&cc, aad->p, aad->n);
			br_ccm_flip(&cc);
			br_ccm_run(&cc, 0, buf, ct->n);
			d = br_ccm_check_tag(&cc, tag->p) == 1;
			p = eq(buf, msg->p, msg->n) && ct->n == msg->n;
		}
		free(buf);
		printf("%s reset=1 enc=%d dec=%d pt=%d\n", impls[u].name, e, d, p);
	}
}

/* ---- ChaCha20-Poly1305 ---- */

static void
do_chapoly(bytes *a)
{
	br_poly1305_run polys[4];
	const char *pn[4];
	br_chacha20_run chas[2];
	const char *cn[2];
	size_t np = 0, nc = 0, i, j;

	polys[np] = &br_poly1305_ctmul_run; pn[np ++] = "ctmul";
	polys[np] = &br_poly1305_ctmul32_run; pn[np ++] = "ctmul32";
	polys[np] = &br_poly1305_i15_run; pn[np ++] = "i15";
	if (br_poly1305_ctmulq_get() != NULL) {
		polys[np] = br_poly1305_ctmulq_get(); pn[np ++] = "ctmulq";
	}
	chas[nc] = &br_chacha20_ct_run; cn[nc ++] = "ct";
	if (br_chacha20_sse2_get() != NULL) {
		chas[nc] = br_chacha20_sse2_get(); cn[nc ++] = "sse2";
	}
	for (i = 0; i < np; i ++) {
		for (j = 0; j < nc; j ++) {
			bytes *key = &a[0], *iv = &a[1], *aad = &a[2], *msg = &a[3];
			bytes *ct = &a[4], *tag = &a[5];
			unsigned char *buf, t[16];
			int e, d, p;

			if (key->n != 32 || iv->n != 12 || tag->n != 16) {
				printf("%s+%s enc=- dec=- pt=-\n", pn[i], cn[j]);
				continue;
			}
			buf = malloc(msg->n + 1);
			memcpy(buf, msg->p, msg->n);
			polys[i](key->p, iv->p, buf, msg->n, aad->p, aad->n, t,
				chas[j], 1);
			e = eq(buf, ct->p, ct->n) && msg->n == ct->n
				&& eq(t, tag->p, 16);
			free(buf);
			buf = malloc(ct->n + 1);
			memcpy(buf, ct->p, ct->n);
			polys[i](key->p, iv->p, buf, ct->n, aad->p, aad->n, t,
				chas[j], 0);
			d = eq(t, tag->p, 16);
			p = eq(buf, msg->p, msg->n) && ct->n == msg->n;
			free(buf);
			printf("%s+%s enc=%d dec=%d pt=%d\n", pn[i], cn[j], e, d, p);
		}
	}
}

/* ---- hash by name ---- */

static const br_hash_class *
hash_by_name(const char *n)
{
	if (!strcmp(n, "SHA-1")) {
		return &br_sha1_vtable;
	}
	if (!strcmp(n, "SHA-224")) {
		return &br_sha224_vtable;
	}
	if (!strcmp(n, "SHA-256")) {
		return &br_sha256_vtable;
	}
	if (!strcmp(n, "SHA-384")) {
		return &br_sha384_vtable;
	}
	if (!strcmp(n, "SHA-512")) {
		return &br_sha512_vtable;
	}
	return NULL;
}

static void
do_hmac(const char *hn, bytes *a)
{
	const br_hash_class *h = hash_by_name(hn);
	br_hmac_key_context kc;
	br_hmac_context hc;
	unsigned char out[64];
	bytes *key = &a[0], *msg = &a[1], *tag = &a[2];
	int ok;

	if (h == NULL) {
		printf("hmac mac=-\n");
		return;
	}
	br_hmac_key_init(&kc, h, key->p, key->n);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, msg->p, msg->n);
	br_hmac_out(&hc, out);
	/* a tag longer than the hash output cannot match; a truncated one
	   is compared on the bytes it has */
	ok = tag->n <= (h->desc >> BR_HASHDESC_OUT_OFF & BR_HASHDESC_OUT_MASK)
		&& tag->n > 0 && eq(out, tag->p, tag->n);
	printf("hmac mac=%d\n", ok);
}

static void
do_hkdf(const char *hn, bytes *a, const char *size_s)
{
	const br_hash_class *h = hash_by_name(hn);
	br_hkdf_context hc;
	bytes *ikm = &a[0], *salt = &a[1], *info = &a[2], *okm = &a[3];
	size_t size = (size_t)strtoul(size_s, NULL, 10), n;
	unsigned char *out;

	if (h == NULL || size > (1 << 20)) {
		printf("hkdf n=- eq=-\n");
		return;
	}
	out = malloc(size + 1);
	br_hkdf_init(&hc, h, salt->p, salt->n);
	br_hkdf_inject(&hc, ikm->p, ikm->n);
	br_hkdf_flip(&hc);
	n = br_hkdf_produce(&hc, info->p, info->n, out, size);
	printf("hkdf n=%lu eq=%d\n", (unsigned long)n,
		n == okm->n && n == size && eq(out, okm->p, n));
	free(out);
}

/* ---- elliptic curves ---- */

static void
do_x25519(bytes *a)
{
	const br_ec_impl *impls[6];
	const char *names[6];
	size_t n = 0, u;

	impls[n] = &br_ec_c25519_i15; names[n ++] = "i15";
	impls[n] = &br_ec_c25519_i31; names[n ++] = "i31";
	impls[n] = &br_ec_c25519_m15; names[n ++] = "m15";
	impls[n] = &br_ec_c25519_m31; names[n ++] = "m31";
	if (br_ec_c25519_m62_get() != NULL) {
		impls[n] = br_ec_c25519_m62_get(); names[n ++] = "m62";
	}
	if (br_ec_c25519_m64_get() != NULL) {
		impls[n] = br_ec_c25519_m64_get(); names[n ++] = "m64";
	}
	for (u = 0; u < n; u ++) {
		unsigned char buf[32], k[32];
		uint32_t rc;
		size_t v;

		if (a[0].n != 32 || a[1].n != 32) {
			printf("%s rc=- eq=-\n", names[u]);
			continue;
		}
		/* u is little-endian as in RFC 7748; the multiplier of the
		   API is big-endian (the TLS code reverses it too) */
		memcpy(buf, a[0].p, 32);
		for (v = 0; v < 32; v ++) {
			k[v] = a[1].p[31 - v];
		}
		rc = impls[u]->mul(buf, 32, k, 32, BR_EC_curve25519);
		printf("%s rc=%u eq=%d\n", names[u], (unsigned)rc,
			a[2].n == 32 && eq(buf, a[2].p, 32));
	}
}

static int
curve_id(const char *n)
{
	if (!strcmp(n, "secp256r1")) {
		return BR_EC_secp256r1;
	}
	if (!strcmp(n, "secp384r1")) {
		return BR_EC_secp384r1;
	}
	if (!strcmp(n, "secp521r1")) {
		return BR_EC_secp521r1;
	}
	return -1;
}

static void
do_ecdh(const char *cn, bytes *a)
{
	const br_ec_impl *impls[8];
	const char *names[8];
	size_t n = 0, u;
	int curve = curve_id(cn);

	impls[n] = &br_ec_prime_i15; names[n ++] = "prime_i15";
	impls[n] = &br_ec_prime_i31; names[n ++] = "prime_i31";
	impls[n] = &br_ec_all_m15; names[n ++] = "all_m15";
	impls[n] = &br_ec_all_m31; names[n ++] = "all_m31";
	impls[n] = &br_ec_p256_m15; names[n ++] = "p256_m15";
	impls[n] = &br_ec_p256_m31; names[n ++] = "p256_m31";
	if (br_ec_p256_m62_get() != NULL) {
		impls[n] = br_ec_p256_m62_get(); names[n ++] = "p256_m62";
	}
	if (br_ec_p256_m64_get() != NULL) {
		impls[n] = br_ec_p256_m64_get(); names[n ++] = "p256_m64";
	}
	for (u = 0; u < n; u ++) {
		unsigned char buf[256];
		uint32_t rc;
		size_t flen;

		if (curve < 0 || ((impls[u]->supported_curves >> curve) & 1) == 0) {
			printf("%s rc=- eq=-\n", names[u]);
			continue;
		}
		if (a[0].n > sizeof buf) {
			printf("%s rc=0 eq=0\n", names[u]);
			continue;
		}
		memcpy(buf, a[0].p, a[0].n);
		rc = impls[u]->mul(buf, a[0].n, a[1].p, a[1].n, curve);
		flen = (a[0].n - 1) / 2;
		printf("%s rc=%u eq=%d\n", names[u], (unsigned)rc,
			rc == 1 && a[2].n == flen && buf[0] == 4
			&& eq(buf + 1, a[2].p, flen));
	}
}

static void
do_ecdsa(const char *format, const char *cn, bytes *a)
{
	const br_ec_impl *impls[2] = { &br_ec_all_m31, &br_ec_all_m15 };
	const char *names[4] = { "i31", "i15", "default", "" };
	int curve = curve_id(cn), raw = !strcmp(format, "raw"), u;
	br_ec_public_key pk;
	bytes *digest = &a[0], *pub = &a[1], *sig = &a[2];

	pk.curve = curve;
	pk.q = pub->p;
	pk.qlen = pub->n;
	for (u = 0; u < 3; u ++) {
		br_ecdsa_vrfy f;
		const br_ec_impl *impl = u == 2 ? br_ec_get_default() : impls[u];
		uint32_t v;

		if (curve < 0) {
			printf("%s v=-\n", names[u]);
			continue;
		}
		if (u == 0) {
			f = raw ? &br_ecdsa_i31_vrfy_raw : &br_ecdsa_i31_vrfy_asn1;
		} else if (u == 1) {
			f = raw ? &br_ecdsa_i15_vrfy_raw : &br_ecdsa_i15_vrfy_asn1;
		} else {
			f = raw ? br_ecdsa_vrfy_raw_get_default()
				: br_ecdsa_vrfy_asn1_get_default();
		}
		v = f(impl, digest->p, digest->n, &pk, sig->p, sig->n);
		printf("%s v=%u\n", names[u], (unsigned)v);
	}
}

/* ---- RSA ---- */

/* BR_MAX_RSA_SIZE of src/inner.h: a bigger modulus is refused by the API */
#define WP_MAX_RSA   4096

static const unsigned char *
oid_by_hash(const char *n)
{
	if (!strcmp(n, "SHA-1")) {
		return BR_HASH_OID_SHA1;
	}
	if (!strcmp(n, "SHA-224")) {
		return BR_HASH_OID_SHA224;
	}
	if (!strcmp(n, "SHA-256")) {
		return BR_HASH_OID_SHA256;
	}
	if (!strcmp(n, "SHA-384")) {
		return BR_HASH_OID_SHA384;
	}
	if (!strcmp(n, "SHA-512")) {
		return BR_HASH_OID_SHA512;
	}
	return NULL;
}

static size_t
hash_size(const br_hash_class *h)
{
	return (h->desc >> BR_HASHDESC_OUT_OFF) & BR_HASHDESC_OUT_MASK;
}

static uint32_t
bitlen_of(const bytes *n)
{
	size_t i = 0;
	uint32_t b;
	unsigned top;

	while (i < n->n && n->p[i] == 0) {
		i ++;
	}
	if (i == n->n) {
		return 0;
	}
	top = n->p[i];
	b = 0;
	while (top != 0) {
		b ++;
		top >>= 1;
	}
	return (uint32_t)((n->n - i - 1) * 8) + b;
}

static void
do_rsavrfy(const char *hn, bytes *a)
{
	const br_hash_class *h = hash_by_name(hn);
	const unsigned char *oid = oid_by_hash(hn);
	struct { const char *name; br_rsa_pkcs1_vrfy f; } impls[5];
	size_t nimpl = 0, u;
	br_rsa_public_key pk;
	bytes *n = &a[0], *e = &a[1], *digest = &a[2], *sig = &a[3];

	impls[nimpl].name = "i15"; impls[nimpl ++].f = &br_rsa_i15_pkcs1_vrfy;
	impls[nimpl].name = "i31"; impls[nimpl ++].f = &br_rsa_i31_pkcs1_vrfy;
	impls[nimpl].name = "i32"; impls[nimpl ++].f = &br_rsa_i32_pkcs1_vrfy;
	if (br_rsa_i62_pkcs1_vrfy_get() != NULL) {
		impls[nimpl].name = "i62";
		impls[nimpl ++].f = br_rsa_i62_pkcs1_vrfy_get();
	}
	impls[nimpl].name = "default";
	impls[nimpl ++].f = br_rsa_pkcs1_vrfy_get_default();
	pk.n = n->p;
	pk.nlen = n->n;
	pk.e = e->p;
	pk.elen = e->n;
	for (u = 0; u < nimpl; u ++) {
		unsigned char out[64];
		uint32_t rc;

		if (h == NULL || oid == NULL || bitlen_of(n) > WP_MAX_RSA) {
			printf("%s v=- eq=-\n", impls[u].name);
			continue;
		}
		memset(out, 0, sizeof out);
		rc = impls[u].f(sig->p, sig->n, oid, hash_size(h), &pk, out);
		printf("%s v=%u eq=%d\n", impls[u].name, (unsigned)rc,
			rc == 1 && digest->n == hash_size(h)
			&& eq(out, digest->p, digest->n));
	}
}

static void
do_rsapss(const char *hn, const char *mn, const char *slen_s, bytes *a)
{
	const br_hash_class *h = hash_by_name(hn), *m = hash_by_name(mn);
	struct { const char *name; br_rsa_pss_vrfy f; } impls[5];
	size_t nimpl = 0, u, slen = (size_t)strtoul(slen_s, NULL, 10);
	br_rsa_public_key pk;
	bytes *n = &a[0], *e = &a[1], *digest = &a[2], *sig = &a[3];

	impls[nimpl].name = "i15"; impls[nimpl ++].f = &br_rsa_i15_pss_vrfy;
	impls[nimpl].name = "i31"; impls[nimpl ++].f = &br_rsa_i31_pss_vrfy;
	impls[nimpl].name = "i32"; impls[nimpl ++].f = &br_rsa_i32_pss_vrfy;
	if (br_rsa_i62_pss_vrfy_get() != NULL) {
		impls[nimpl].name = "i62";
		impls[nimpl ++].f = br_rsa_i62_pss_vrfy_get();
	}
	impls[nimpl].name = "default";
	impls[nimpl ++].f = br_rsa_pss_vrfy_get_default();
	pk.n = n->p;
	pk.nlen = n->n;
	pk.e = e->p;
	pk.elen = e->n;
	for (u = 0; u < nimpl; u ++) {
		uint32_t rc;

		if (h == NULL || m == NULL || bitlen_of(n) > WP_MAX_RSA
			|| digest->n != hash_size(h))
		{
			printf("%s v=-\n", impls[u].name);
			continue;
		}
		rc = impls[u].f(sig->p, sig->n, h, m, digest->p, slen, &pk);
		printf("%s v=%u\n", impls[u].name, (unsigned)rc);
	}
}

static void
set_sk(br_rsa_private_key *sk, bytes *n, bytes *p, bytes *q, bytes *dp,
	bytes *dq, bytes *iq)
{
	sk->n_bitlen = bitlen_of(n);
	sk->p = p->p;
	sk->plen = p->n;
	sk->q = q->p;
	sk->qlen = q->n;
	sk->dp = dp->p;
	sk->dplen = dp->n;
	sk->dq = dq->p;
	sk->dqlen = dq->n;
	sk->iq = iq->p;
	sk->iqlen = iq->n;
}

static void
do_rsaoaep(const char *hn, const char *mn, bytes *a)
{
	const br_hash_class *h = hash_by_name(hn);
	struct { const char *name; br_rsa_oaep_decrypt f; } impls[5];
	size_t nimpl = 0, u;
	br_rsa_private_key sk;
	bytes *n = &a[0], *label = &a[6], *ct = &a[7], *msg = &a[8];

	impls[nimpl].name = "i15"; impls[nimpl ++].f = &br_rsa_i15_oaep_decrypt;
	impls[nimpl].name = "i31"; impls[nimpl ++].f = &br_rsa_i31_oaep_decrypt;
	impls[nimpl].name = "i32"; impls[nimpl ++].f = &br_rsa_i32_oaep_decrypt;
	if (br_rsa_i62_oaep_decrypt_get() != NULL) {
		impls[nimpl].name = "i62";
		impls[nimpl ++].f = br_rsa_i62_oaep_decrypt_get();
	}
	impls[nimpl].name = "default";
	impls[nimpl ++].f = br_rsa_oaep_decrypt_get_default();
	set_sk(&sk, n, &a[1], &a[2], &a[3], &a[4], &a[5]);
	for (u = 0; u < nimpl; u ++) {
		unsigned char *buf;
		size_t len;
		uint32_t rc;

		/* the API has one hash for the label and for MGF1 */
		if (h == NULL || strcmp(hn, mn) != 0 || sk.n_bitlen > WP_MAX_RSA) {
			printf("%s dec=- pt=-\n", impls[u].name);
			continue;
		}
		buf = malloc(ct->n + 1);
		memcpy(buf, ct->p, ct->n);
		len = ct->n;
		rc = impls[u].f(h, label->p, label->n, &sk, buf, &len);
		printf("%s dec=%u pt=%d\n", impls[u].name, (unsigned)rc,
			rc == 1 && len == msg->n && eq(buf, msg->p, len));
		free(buf);
	}
}

static void
do_rsasign(const char *hn, bytes *a)
{
	const br_hash_class *h = hash_by_name(hn);
	const unsigned char *oid = oid_by_hash(hn);
	struct { const char *name; br_rsa_pkcs1_sign f; } impls[5];
	size_t nimpl = 0, u;
	br_rsa_private_key sk;
	bytes *n = &a[0], *digest = &a[6], *sig = &a[7];

	impls[nimpl].name = "i15"; impls[nimpl ++].f = &br_rsa_i15_pkcs1_sign;
	impls[nimpl].name = "i31"; impls[nimpl ++].f = &br_rsa_i31_pkcs1_sign;
	impls[nimpl].name = "i32"; impls[nimpl ++].f = &br_rsa_i32_pkcs1_sign;
	if (br_rsa_i62_pkcs1_sign_get() != NULL) {
		impls[nimpl].name = "i62";
		impls[nimpl ++].f = br_rsa_i62_pkcs1_sign_get();
	}
	impls[nimpl].name = "default";
	impls[nimpl ++].f = br_rsa_pkcs1_sign_get_default();
	set_sk(&sk, n, &a[1], &a[2], &a[3], &a[4], &a[5]);
	for (u = 0; u < nimpl; u ++) {
		unsigned char *x;
		uint32_t rc;

		if (h == NULL || oid == NULL || sk.n_bitlen > WP_MAX_RSA) {
			printf("%s rc=- eq=-\n", impls[u].name);
			continue;
		}
		x = malloc(n->n + 1);
		rc = impls[u].f(oid, digest->p, digest->n, &sk, x);
		printf("%s rc=%u eq=%d\n", impls[u].name, (unsigned)rc,
			rc == 1 && sig->n == n->n && eq(x, sig->p, sig->n));
		free(x);
	}
}

int
main(void)
{
	char *line = NULL;
	size_t cap = 0;
	ssize_t got;

	while ((got = getline(&line, &cap, stdin)) > 0) {
		char *tok[16];
		bytes args[12];
		size_t nt = 0, i;
		char *p = line, *save;

		for (p = strtok_r(line, " \t\r\n", &save); p != NULL && nt < 16;
			p = strtok_r(NULL, " \t\r\n", &save))
		{
			tok[nt ++] = p;
		}
		if (nt == 0) {
			continue;
		}
		memset(args, 0, sizeof args);
		if (!strcmp(tok[0], "gcm") && nt == 7) {
			for (i = 0; i < 6; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_gcm(args);
		} else if (!strcmp(tok[0], "cbc") && nt == 5) {
			for (i = 0; i < 4; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_cbc(args);
		} else if (!strcmp(tok[0], "mlkgen") && nt == 4) {
			for (i = 0; i < 3; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_mlkgen(args);
		} else if (!strcmp(tok[0], "mlkenc") && nt == 5) {
			for (i = 0; i < 4; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_mlkenc(args);
		} else if (!strcmp(tok[0], "mlkdec") && nt == 4) {
			for (i = 0; i < 3; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_mlkdec(args);
		} else if (!strcmp(tok[0], "mlkseed") && nt == 5) {
			for (i = 0; i < 4; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_mlkseed(args);
		} else if (!strcmp(tok[0], "chactr") && nt == 6) {
			for (i = 0; i < 5; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_chactr(args);
		} else if (!strcmp(tok[0], "ccm") && nt == 7) {
			for (i = 0; i < 6; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_ccm(args);
		} else if (!strcmp(tok[0], "chapoly") && nt == 7) {
			for (i = 0; i < 6; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_chapoly(args);
		} else if (!strcmp(tok[0], "hmac") && nt == 5) {
			for (i = 0; i < 3; i ++) {
				args[i] = unhex(tok[i + 2]);
			}
			do_hmac(tok[1], args);
		} else if (!strcmp(tok[0], "hkdf") && nt == 7) {
			args[0] = unhex(tok[2]);
			args[1] = unhex(tok[3]);
			args[2] = unhex(tok[4]);
			args[3] = unhex(tok[6]);
			do_hkdf(tok[1], args, tok[5]);
		} else if (!strcmp(tok[0], "x25519") && nt == 4) {
			for (i = 0; i < 3; i ++) {
				args[i] = unhex(tok[i + 1]);
			}
			do_x25519(args);
		} else if (!strcmp(tok[0], "ecdh") && nt == 5) {
			for (i = 0; i < 3; i ++) {
				args[i] = unhex(tok[i + 2]);
			}
			do_ecdh(tok[1], args);
		} else if (!strcmp(tok[0], "ecdsa") && nt == 6) {
			for (i = 0; i < 3; i ++) {
				args[i] = unhex(tok[i + 3]);
			}
			do_ecdsa(tok[1], tok[2], args);
		} else if (!strcmp(tok[0], "rsavrfy") && nt == 6) {
			for (i = 0; i < 4; i ++) {
				args[i] = unhex(tok[i + 2]);
			}
			do_rsavrfy(tok[1], args);
		} else if (!strcmp(tok[0], "rsapss") && nt == 8) {
			for (i = 0; i < 4; i ++) {
				args[i] = unhex(tok[i + 4]);
			}
			do_rsapss(tok[1], tok[2], tok[3], args);
		} else if (!strcmp(tok[0], "rsaoaep") && nt == 12) {
			for (i = 0; i < 9; i ++) {
				args[i] = unhex(tok[i + 3]);
			}
			do_rsaoaep(tok[1], tok[2], args);
		} else if (!strcmp(tok[0], "rsasign") && nt == 10) {
			for (i = 0; i < 8; i ++) {
				args[i] = unhex(tok[i + 2]);
			}
			do_rsasign(tok[1], args);
		} else {
			fprintf(stderr, "bad command line\n");
			return 2;
		}
		for (i = 0; i < 12; i ++) {
			free(args[i].p);
		}
		printf(".\n");
	}
	free(line);
	return 0;
}
