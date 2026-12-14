/*
 * Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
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
 * Ed25519 (RFC 8032, section 5.1) on the "i31" big integer functions.
 *
 * Field elements modulo p = 2^255-19 are kept in Montgomery form, in
 * arrays of 10 words (the announced bit length, then 9 words of 31 bits),
 * the same format as the other i31 code. The group is the twisted Edwards
 * curve -x^2 + y^2 = 1 + d*x^2*y^2 in extended coordinates (X, Y, Z, T)
 * with x = X/Z, y = Y/Z, x*y = T/Z. The addition formula is complete
 * (it works for doubling and for the neutral element), the doubling
 * formula is the dedicated one.
 *
 * Scalar multiplication uses 4-bit windows and reads the table of
 * multiples through a full scan (secret scalars of signatures do not
 * select a memory address). Verification uses the same code. The
 * Montgomery multiplications and additions of the i31 code are constant
 * time.
 */

#define FE_LEN   10

typedef uint32_t fe[FE_LEN];

typedef struct {
	fe X, Y, Z, T;
} pt;

typedef struct {
	fe p;            /* 2^255 - 19 */
	uint32_t p0i;
	fe one, d2, d, sqrtm1;
	uint32_t l[FE_LEN];   /* the order of the base point, not in Montgomery form */
	uint32_t l0i;
	pt B;            /* the base point */
} ctx;

static const unsigned char P_BE[32] = {
	0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xED
};

static const unsigned char D_BE[32] = {
	0x52, 0x03, 0x6C, 0xEE, 0x2B, 0x6F, 0xFE, 0x73,
	0x8C, 0xC7, 0x40, 0x79, 0x77, 0x79, 0xE8, 0x98,
	0x00, 0x70, 0x0A, 0x4D, 0x41, 0x41, 0xD8, 0xAB,
	0x75, 0xEB, 0x4D, 0xCA, 0x13, 0x59, 0x78, 0xA3
};

static const unsigned char L_BE[32] = {
	0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x14, 0xDE, 0xF9, 0xDE, 0xA2, 0xF7, 0x9C, 0xD6,
	0x58, 0x12, 0x63, 0x1A, 0x5C, 0xF5, 0xD3, 0xED
};

static const unsigned char BX_BE[32] = {
	0x21, 0x69, 0x36, 0xD3, 0xCD, 0x6E, 0x53, 0xFE,
	0xC0, 0xA4, 0xE2, 0x31, 0xFD, 0xD6, 0xDC, 0x5C,
	0x69, 0x2C, 0xC7, 0x60, 0x95, 0x25, 0xA7, 0xB2,
	0xC9, 0x56, 0x2D, 0x60, 0x8F, 0x25, 0xD5, 0x1A
};

static const unsigned char BY_BE[32] = {
	0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
	0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
	0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
	0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x58
};

/* sqrt(-1) = 2^((p-1)/4) mod p */
static const unsigned char SQRTM1_BE[32] = {
	0x2B, 0x83, 0x24, 0x80, 0x4F, 0xC1, 0xDF, 0x0B,
	0x2B, 0x4D, 0x00, 0x99, 0x3D, 0xFB, 0xD7, 0xA7,
	0x2F, 0x43, 0x18, 0x06, 0xAD, 0x2F, 0xE4, 0x78,
	0xC4, 0xEE, 0x1B, 0x27, 0x4A, 0x0E, 0xA0, 0xB0
};

/* (p-5)/8 */
static const unsigned char PM5D8_BE[32] = {
	0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFD
};

/* p-2 */
static const unsigned char PM2_BE[32] = {
	0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xEB
};

/* ------------------------------------------------------------------- */
/* Field arithmetic (Montgomery form, values lower than p). */

static void
fe_add(const ctx *c, uint32_t *d, const uint32_t *a, const uint32_t *b)
{
	uint32_t t[FE_LEN], ctl;

	memcpy(t, a, sizeof t);
	ctl = br_i31_add(t, b, 1);
	ctl |= NOT(br_i31_sub(t, c->p, 0));
	br_i31_sub(t, c->p, ctl);
	memcpy(d, t, sizeof t);
}

static void
fe_sub(const ctx *c, uint32_t *d, const uint32_t *a, const uint32_t *b)
{
	uint32_t t[FE_LEN];

	memcpy(t, a, sizeof t);
	br_i31_add(t, c->p, br_i31_sub(t, b, 1));
	memcpy(d, t, sizeof t);
}

static void
fe_mul(const ctx *c, uint32_t *d, const uint32_t *a, const uint32_t *b)
{
	uint32_t t[FE_LEN];

	br_i31_montymul(t, a, b, c->p, c->p0i);
	memcpy(d, t, sizeof t);
}

/* x^e for a public exponent (big-endian); the result in Montgomery form */
static void
fe_pow(const ctx *c, uint32_t *d, const uint32_t *a,
	const unsigned char *e, size_t elen)
{
	uint32_t x[FE_LEN], t1[FE_LEN], t2[FE_LEN];

	memcpy(x, a, sizeof x);
	br_i31_from_monty(x, c->p, c->p0i);
	br_i31_modpow(x, e, elen, c->p, c->p0i, t1, t2);
	br_i31_to_monty(x, c->p);
	memcpy(d, x, sizeof x);
}

static void
fe_zero(const ctx *c, uint32_t *d)
{
	br_i31_zero(d, c->p[0]);
}

/* from 32 big-endian bytes, value lower than p (else 0 is returned) */
static uint32_t
fe_from_be(const ctx *c, uint32_t *d, const unsigned char *src)
{
	uint32_t ok;

	ok = br_i31_decode_mod(d, src, 32, c->p);
	br_i31_to_monty(d, c->p);
	return ok;
}

/* the canonical value as 32 little-endian bytes */
static void
fe_to_le(const ctx *c, unsigned char *dst, const uint32_t *a)
{
	uint32_t t[FE_LEN];
	unsigned char be[32];
	size_t u;

	memcpy(t, a, sizeof t);
	br_i31_from_monty(t, c->p, c->p0i);
	br_i31_encode(be, 32, t);
	for (u = 0; u < 32; u ++) {
		dst[u] = be[31 - u];
	}
}

/* the lowest bit of the canonical value */
static uint32_t
fe_lsb(const ctx *c, const uint32_t *a)
{
	uint32_t t[FE_LEN];

	memcpy(t, a, sizeof t);
	br_i31_from_monty(t, c->p, c->p0i);
	return t[1] & 1;
}

/* Montgomery forms are canonical (lower than p): compare as they are */
static uint32_t
fe_eq(const uint32_t *a, const uint32_t *b)
{
	uint32_t z, u;

	z = 0;
	for (u = 0; u < FE_LEN; u ++) {
		z |= a[u] ^ b[u];
	}
	return EQ(z, 0);
}

/* ------------------------------------------------------------------- */
/* Points. */

static void
pt_neutral(const ctx *c, pt *P)
{
	fe_zero(c, P->X);
	memcpy(P->Y, c->one, sizeof P->Y);
	memcpy(P->Z, c->one, sizeof P->Z);
	fe_zero(c, P->T);
}

/* R = P + Q (R may be P or Q) */
static void
pt_add(const ctx *c, pt *R, const pt *P, const pt *Q)
{
	fe A, B, C, D, E, F, G, H, t1, t2;

	fe_sub(c, t1, P->Y, P->X);
	fe_sub(c, t2, Q->Y, Q->X);
	fe_mul(c, A, t1, t2);
	fe_add(c, t1, P->Y, P->X);
	fe_add(c, t2, Q->Y, Q->X);
	fe_mul(c, B, t1, t2);
	fe_mul(c, t1, P->T, Q->T);
	fe_mul(c, C, t1, c->d2);
	fe_add(c, t1, P->Z, P->Z);
	fe_mul(c, D, t1, Q->Z);
	fe_sub(c, E, B, A);
	fe_sub(c, F, D, C);
	fe_add(c, G, D, C);
	fe_add(c, H, B, A);
	fe_mul(c, R->X, E, F);
	fe_mul(c, R->Y, G, H);
	fe_mul(c, R->T, E, H);
	fe_mul(c, R->Z, F, G);
}

/* R = 2*P (R may be P) */
static void
pt_double(const ctx *c, pt *R, const pt *P)
{
	fe A, B, C, E, F, G, H, t;

	fe_mul(c, A, P->X, P->X);
	fe_mul(c, B, P->Y, P->Y);
	fe_mul(c, t, P->Z, P->Z);
	fe_add(c, C, t, t);
	fe_add(c, H, A, B);
	fe_add(c, t, P->X, P->Y);
	fe_mul(c, t, t, t);
	fe_sub(c, E, H, t);
	fe_sub(c, G, A, B);
	fe_add(c, F, C, G);
	fe_mul(c, R->X, E, F);
	fe_mul(c, R->Y, G, H);
	fe_mul(c, R->T, E, H);
	fe_mul(c, R->Z, F, G);
}

/* R = s*P, s over 32 little-endian bytes; the memory access does not
   depend on s */
static void
pt_mul(const ctx *c, pt *R, const pt *P, const unsigned char *s)
{
	pt tab[16], acc, sel;
	int i;
	unsigned u;

	pt_neutral(c, &tab[0]);
	tab[1] = *P;
	for (u = 2; u < 16; u += 2) {
		pt_double(c, &tab[u], &tab[u >> 1]);
		pt_add(c, &tab[u + 1], &tab[u], P);
	}
	pt_neutral(c, &acc);
	for (i = 63; i >= 0; i --) {
		uint32_t w;

		w = ((uint32_t)s[i >> 1] >> ((i & 1) << 2)) & 15;
		pt_double(c, &acc, &acc);
		pt_double(c, &acc, &acc);
		pt_double(c, &acc, &acc);
		pt_double(c, &acc, &acc);
		sel = tab[0];
		for (u = 1; u < 16; u ++) {
			CCOPY(EQ(w, u), &sel, &tab[u], sizeof sel);
		}
		pt_add(c, &acc, &acc, &sel);
	}
	*R = acc;
	memset(tab, 0, sizeof tab);
	memset(&sel, 0, sizeof sel);
}

/* the 32 bytes of the encoding (RFC 8032, section 5.1.2) */
static void
pt_encode(const ctx *c, unsigned char *dst, const pt *P)
{
	fe zi, x, y;

	fe_pow(c, zi, P->Z, PM2_BE, sizeof PM2_BE);
	fe_mul(c, x, P->X, zi);
	fe_mul(c, y, P->Y, zi);
	fe_to_le(c, dst, y);
	dst[31] |= (unsigned char)(fe_lsb(c, x) << 7);
}

/* decoding (RFC 8032, section 5.1.3); returns 1 on success */
static uint32_t
pt_decode(const ctx *c, pt *P, const unsigned char *src)
{
	unsigned char yb[32];
	fe y, y2, u, v, v3, v7, x, vxx, nu, t;
	uint32_t ok, sign, case1, case2;
	size_t i;

	for (i = 0; i < 32; i ++) {
		yb[i] = src[31 - i];
	}
	sign = yb[0] >> 7;
	yb[0] &= 0x7F;
	ok = fe_from_be(c, y, yb);

	fe_mul(c, y2, y, y);
	fe_sub(c, u, y2, c->one);
	fe_mul(c, t, c->d, y2);
	fe_add(c, v, t, c->one);
	fe_mul(c, t, v, v);
	fe_mul(c, v3, t, v);
	fe_mul(c, t, v3, v3);
	fe_mul(c, v7, t, v);
	fe_mul(c, t, u, v7);
	fe_pow(c, t, t, PM5D8_BE, sizeof PM5D8_BE);
	fe_mul(c, x, u, v3);
	fe_mul(c, x, x, t);

	fe_mul(c, t, x, x);
	fe_mul(c, vxx, v, t);
	fe_zero(c, t);
	fe_sub(c, nu, t, u);
	case1 = fe_eq(vxx, u);
	case2 = fe_eq(vxx, nu);
	ok &= case1 | case2;
	fe_mul(c, t, x, c->sqrtm1);
	CCOPY(case2, x, t, sizeof x);

	/* x = 0 with the sign bit set is refused; else the sign is applied */
	{
		fe z;
		uint32_t is_zero, odd;

		fe_zero(c, z);
		is_zero = fe_eq(x, z);
		ok &= ~(is_zero & sign);
		odd = fe_lsb(c, x);
		fe_sub(c, t, z, x);
		CCOPY(odd ^ sign, x, t, sizeof x);
	}

	memcpy(P->X, x, sizeof x);
	memcpy(P->Y, y, sizeof y);
	memcpy(P->Z, c->one, sizeof P->Z);
	fe_mul(c, P->T, x, y);
	return ok;
}

/* ------------------------------------------------------------------- */

static void
ctx_init(ctx *c)
{
	br_i31_decode(c->p, P_BE, 32);
	c->p0i = br_i31_ninv31(c->p[1]);
	br_i31_zero(c->one, c->p[0]);
	c->one[1] = 1;
	br_i31_to_monty(c->one, c->p);
	fe_from_be(c, c->d, D_BE);
	fe_add(c, c->d2, c->d, c->d);
	fe_from_be(c, c->sqrtm1, SQRTM1_BE);
	br_i31_decode(c->l, L_BE, 32);
	c->l0i = br_i31_ninv31(c->l[1]);
	fe_from_be(c, c->B.X, BX_BE);
	fe_from_be(c, c->B.Y, BY_BE);
	memcpy(c->B.Z, c->one, sizeof c->B.Z);
	fe_mul(c, c->B.T, c->B.X, c->B.Y);
}

/* x = (bytes, little-endian) mod L */
static void
reduce_le(const ctx *c, uint32_t *x, const unsigned char *src, size_t len)
{
	unsigned char be[64];
	size_t u;

	for (u = 0; u < len; u ++) {
		be[u] = src[len - 1 - u];
	}
	br_i31_decode_reduce(x, be, len, c->l);
}

static void
scalar_to_le(unsigned char *dst, const uint32_t *x)
{
	unsigned char be[32];
	size_t u;

	br_i31_encode(be, 32, x);
	for (u = 0; u < 32; u ++) {
		dst[u] = be[31 - u];
	}
}

/*
 * The secret scalar (reduced modulo L: the base point has order L), the
 * prefix, and the public key.
 */
static void
expand(const ctx *c, uint32_t *a, unsigned char *prefix, unsigned char *pub,
	const unsigned char *seed)
{
	br_sha512_context hc;
	unsigned char h[64], ab[32];
	pt A;

	br_sha512_init(&hc);
	br_sha512_update(&hc, seed, 32);
	br_sha512_out(&hc, h);
	h[0] &= 248;
	h[31] &= 127;
	h[31] |= 64;
	reduce_le(c, a, h, 32);
	scalar_to_le(ab, a);
	memcpy(prefix, h + 32, 32);
	pt_mul(c, &A, &c->B, ab);
	pt_encode(c, pub, &A);
	memset(h, 0, sizeof h);
	memset(ab, 0, sizeof ab);
}

/* see bearssl_ec.h */
void
br_ed25519_i31_pubkey(unsigned char *pub, const unsigned char *seed)
{
	ctx c;
	uint32_t a[FE_LEN];
	unsigned char prefix[32];

	ctx_init(&c);
	expand(&c, a, prefix, pub, seed);
	memset(a, 0, sizeof a);
	memset(prefix, 0, sizeof prefix);
}

/* see bearssl_ec.h */
void
br_ed25519_i31_sign(unsigned char *sig, const unsigned char *seed,
	const void *msg, size_t len)
{
	ctx c;
	br_sha512_context hc;
	uint32_t a[FE_LEN], r[FE_LEN], k[FE_LEN], t[FE_LEN], s[FE_LEN];
	unsigned char prefix[32], pub[32], h[64], rb[32];
	pt R;
	uint32_t ctl;

	ctx_init(&c);
	expand(&c, a, prefix, pub, seed);

	br_sha512_init(&hc);
	br_sha512_update(&hc, prefix, 32);
	br_sha512_update(&hc, msg, len);
	br_sha512_out(&hc, h);
	reduce_le(&c, r, h, 64);
	scalar_to_le(rb, r);
	pt_mul(&c, &R, &c.B, rb);
	pt_encode(&c, sig, &R);

	br_sha512_init(&hc);
	br_sha512_update(&hc, sig, 32);
	br_sha512_update(&hc, pub, 32);
	br_sha512_update(&hc, msg, len);
	br_sha512_out(&hc, h);
	reduce_le(&c, k, h, 64);

	/* S = r + k*a mod L */
	br_i31_to_monty(k, c.l);
	br_i31_montymul(t, k, a, c.l, c.l0i);
	memcpy(s, r, sizeof s);
	ctl = br_i31_add(s, t, 1);
	ctl |= NOT(br_i31_sub(s, c.l, 0));
	br_i31_sub(s, c.l, ctl);
	scalar_to_le(sig + 32, s);

	memset(a, 0, sizeof a);
	memset(r, 0, sizeof r);
	memset(rb, 0, sizeof rb);
	memset(prefix, 0, sizeof prefix);
	memset(h, 0, sizeof h);
	memset(t, 0, sizeof t);
	memset(k, 0, sizeof k);
	memset(s, 0, sizeof s);
}

/* see bearssl_ec.h */
uint32_t
br_ed25519_i31_verify(const unsigned char *pub, const void *msg, size_t len,
	const unsigned char *sig)
{
	ctx c;
	br_sha512_context hc;
	uint32_t s[FE_LEN], k[FE_LEN];
	unsigned char sb[32], kb[32], h[64], enc[32];
	pt A, Q1, Q2;
	size_t u;
	uint32_t ok, z;

	ctx_init(&c);

	/* S must be lower than L (and is kept as it is) */
	for (u = 0; u < 32; u ++) {
		sb[u] = sig[63 - u];
	}
	ok = br_i31_decode_mod(s, sb, 32, c.l);
	memcpy(sb, sig + 32, 32);

	/* the public key must be a point of the curve */
	ok &= pt_decode(&c, &A, pub);

	br_sha512_init(&hc);
	br_sha512_update(&hc, sig, 32);
	br_sha512_update(&hc, pub, 32);
	br_sha512_update(&hc, msg, len);
	br_sha512_out(&hc, h);
	reduce_le(&c, k, h, 64);
	scalar_to_le(kb, k);

	/* [S]B - [k]A must be R (compared as encodings) */
	pt_mul(&c, &Q1, &c.B, sb);
	{
		fe zero;

		fe_zero(&c, zero);
		fe_sub(&c, A.X, zero, A.X);
		fe_sub(&c, A.T, zero, A.T);
	}
	pt_mul(&c, &Q2, &A, kb);
	pt_add(&c, &Q1, &Q1, &Q2);
	pt_encode(&c, enc, &Q1);
	z = 0;
	for (u = 0; u < 32; u ++) {
		z |= (uint32_t)(enc[u] ^ sig[u]);
	}
	ok &= EQ(z, 0);
	return ok;
}
