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

#ifndef BR_BEARSSL_KEM_H__
#define BR_BEARSSL_KEM_H__

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** \file bearssl_kem.h
 *
 * # Key encapsulation: ML-KEM-768 (FIPS 203)
 *
 * The code is mlkem-native (portable C, no assembly), copied into
 * `src/pq/mlkem-native/` without change (see `src/pq/VERSION`).
 * The functions are deterministic: the caller gives the random
 * values (from its own DRBG).
 *
 * Each function needs a work area of `BR_MLKEM768_WORK_LEN` bytes
 * (any alignment), given by the caller; with it the stack use stays
 * near 2.5 kB. The work area holds secret values while a call runs and
 * is cleared before the function returns. Work areas of two calls that
 * run at the same time must not overlap.
 *
 * Each function returns 1 on success, 0 on failure (a bad public key,
 * a work area that is too small).
 */

/** \brief Length of an ML-KEM-768 encapsulation (public) key (bytes). */
#define BR_MLKEM768_PUBLIC_LEN   1184
/** \brief Length of an ML-KEM-768 decapsulation (secret) key (bytes). */
#define BR_MLKEM768_SECRET_LEN   2400
/** \brief Length of an ML-KEM-768 ciphertext (bytes). */
#define BR_MLKEM768_CT_LEN       1088
/** \brief Length of the shared secret (bytes). */
#define BR_MLKEM768_SS_LEN       32
/** \brief Length of the seed of a key pair, d || z (bytes). */
#define BR_MLKEM768_SEED_LEN     64
/** \brief Length of the random value of an encapsulation (bytes). */
#define BR_MLKEM768_COINS_LEN    32
/** \brief Length of the work area of each function (bytes). */
#define BR_MLKEM768_WORK_LEN     15360

/**
 * \brief Make a key pair from a seed (ML-KEM.KeyGen_internal).
 *
 * \param work       work area.
 * \param work_len   its length (at least `BR_MLKEM768_WORK_LEN`).
 * \param pk         receives the public key (`BR_MLKEM768_PUBLIC_LEN`).
 * \param sk         receives the secret key (`BR_MLKEM768_SECRET_LEN`).
 * \param seed       64 random bytes (d || z).
 * \return  1 on success, 0 on failure.
 */
int br_mlkem768_keygen(void *work, size_t work_len,
	void *pk, void *sk, const void *seed);

/**
 * \brief Encapsulate (ML-KEM.Encaps_internal), after the check of the
 * public key of FIPS 203, section 7.2.
 *
 * \param work       work area.
 * \param work_len   its length (at least `BR_MLKEM768_WORK_LEN`).
 * \param ct         receives the ciphertext (`BR_MLKEM768_CT_LEN`).
 * \param ss         receives the shared secret (`BR_MLKEM768_SS_LEN`).
 * \param pk         the public key of the peer.
 * \param coins      32 random bytes.
 * \return  1 on success, 0 if the public key is not valid.
 */
int br_mlkem768_encaps(void *work, size_t work_len,
	void *ct, void *ss, const void *pk, const void *coins);

/**
 * \brief Decapsulate (ML-KEM.Decaps). A wrong ciphertext gives a
 * pseudo-random secret (implicit rejection), not an error.
 *
 * \param work       work area.
 * \param work_len   its length (at least `BR_MLKEM768_WORK_LEN`).
 * \param ss         receives the shared secret (`BR_MLKEM768_SS_LEN`).
 * \param ct         the ciphertext.
 * \param sk         the secret key.
 * \return  1 on success, 0 on failure (bad secret key, small work area).
 */
int br_mlkem768_decaps(void *work, size_t work_len,
	void *ss, const void *ct, const void *sk);

/**
 * \brief Check a public key (FIPS 203, section 7.2, modulus check).
 *
 * \param work       work area.
 * \param work_len   its length (at least `BR_MLKEM768_WORK_LEN`).
 * \param pk         the public key.
 * \return  1 if the key is valid, 0 otherwise.
 */
int br_mlkem768_check_public(void *work, size_t work_len, const void *pk);

#ifdef __cplusplus
}
#endif

#endif
