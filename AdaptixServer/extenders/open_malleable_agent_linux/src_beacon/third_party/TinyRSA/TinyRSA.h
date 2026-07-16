#ifndef __TINYRSA_H__
#define __TINYRSA_H__


#if !defined(TINYRSA_USE_GMP)
#include <stdint.h>
#else
//#include "BigInt.h"
#include <gmpxx.h>
#endif

class TinyRSA {
public:
	TinyRSA();
#if !defined(TINYRSA_USE_GMP)
	bool encrypt_bytes(const unsigned char* input, unsigned int input_len, const char* exponent_dec, const char* modulus_dec, unsigned char* output, unsigned int output_len);
#else
	mpz_class randBigNumber(int, mpz_class);
	mpz_class generate_prime(int); // generates a prime number given length

	mpz_class gcd(mpz_class, mpz_class);
	mpz_class modularInverse(mpz_class, mpz_class);

	mpz_class getTotient(mpz_class, mpz_class);

	mpz_class multiplicative_modulo(mpz_class, mpz_class, mpz_class);
	mpz_class modular_exponentiation(mpz_class, mpz_class, mpz_class);
	bool is_prime(mpz_class);

	void generate_keys(mpz_class&, mpz_class&, mpz_class&, int);

	mpz_class encrypt(mpz_class, mpz_class, mpz_class);
	mpz_class decrypt(mpz_class, mpz_class, mpz_class);
#endif
};

#endif
