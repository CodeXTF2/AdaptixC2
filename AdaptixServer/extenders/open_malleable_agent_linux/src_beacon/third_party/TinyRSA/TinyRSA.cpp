#include "TinyRSA.h"

#if !defined(TINYRSA_USE_GMP)

TinyRSA::TinyRSA() {}

struct tiny_rsa_u4096 {
    uint64_t limb[64];
};

static void tr_zero(tiny_rsa_u4096* v) {
    for (int i = 0; i < 64; i++)
        v->limb[i] = 0;
}

static bool tr_is_zero(const tiny_rsa_u4096* v) {
    for (int i = 0; i < 64; i++) {
        if (v->limb[i])
            return false;
    }
    return true;
}

static int tr_cmp(const tiny_rsa_u4096* a, const tiny_rsa_u4096* b) {
    for (int i = 63; i >= 0; i--) {
        if (a->limb[i] > b->limb[i])
            return 1;
        if (a->limb[i] < b->limb[i])
            return -1;
    }
    return 0;
}

static void tr_sub(tiny_rsa_u4096* a, const tiny_rsa_u4096* b) {
    uint64_t borrow = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t bi = b->limb[i] + borrow;
        uint64_t nextBorrow = (bi < b->limb[i] || a->limb[i] < bi) ? 1 : 0;
        a->limb[i] -= bi;
        borrow = nextBorrow;
    }
}

static void tr_add_mod(tiny_rsa_u4096* out, const tiny_rsa_u4096* a, const tiny_rsa_u4096* b, const tiny_rsa_u4096* mod) {
    tiny_rsa_u4096 sum;
    uint64_t carry = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t av = a->limb[i];
        uint64_t bv = b->limb[i];
        uint64_t s1 = av + bv;
        uint64_t c1 = (s1 < av) ? 1 : 0;
        uint64_t s2 = s1 + carry;
        uint64_t c2 = (s2 < s1) ? 1 : 0;
        sum.limb[i] = s2;
        carry = c1 | c2;
    }
    if (carry || tr_cmp(&sum, mod) >= 0)
        tr_sub(&sum, mod);
    *out = sum;
}

static void tr_shift_right_one(tiny_rsa_u4096* v) {
    for (int i = 0; i < 63; i++)
        v->limb[i] = (v->limb[i] >> 1) | (v->limb[i + 1] << 63);
    v->limb[63] >>= 1;
}

static void tr_mul_small(tiny_rsa_u4096* v, uint32_t m) {
    uint64_t carry = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t low = (v->limb[i] & 0xffffffffULL) * m + carry;
        uint64_t high = (v->limb[i] >> 32) * m + (low >> 32);
        v->limb[i] = (high << 32) | (low & 0xffffffffULL);
        carry = high >> 32;
    }
}

static void tr_add_small(tiny_rsa_u4096* v, uint32_t add) {
    uint64_t carry = add;
    for (int i = 0; i < 64 && carry; i++) {
        uint64_t old = v->limb[i];
        v->limb[i] += carry;
        carry = (v->limb[i] < old) ? 1 : 0;
    }
}

static bool tr_from_decimal(const char* dec, tiny_rsa_u4096* out) {
    tr_zero(out);
    if (!dec || !*dec)
        return false;
    while (*dec) {
        if (*dec < '0' || *dec > '9')
            return false;
        tr_mul_small(out, 10);
        tr_add_small(out, (uint32_t)(*dec - '0'));
        dec++;
    }
    return true;
}

static uint32_t tr_u32_from_decimal(const char* dec) {
    uint32_t out = 0;
    if (!dec)
        return 0;
    while (*dec >= '0' && *dec <= '9') {
        out = (out * 10) + (uint32_t)(*dec - '0');
        dec++;
    }
    return out;
}

static void tr_from_bytes(const unsigned char* bytes, unsigned int len, tiny_rsa_u4096* out) {
    tr_zero(out);
    if (len > 512) {
        bytes += (len - 512);
        len = 512;
    }
    for (unsigned int i = 0; i < len; i++) {
        unsigned int outIndex = len - 1 - i;
        out->limb[outIndex / 8] |= ((uint64_t)bytes[i]) << ((outIndex % 8) * 8);
    }
}

static void tr_to_bytes(const tiny_rsa_u4096* v, unsigned char* out, unsigned int out_len) {
    for (unsigned int i = 0; i < out_len; i++)
        out[i] = 0;
    unsigned int max = out_len < 512 ? out_len : 512;
    for (unsigned int i = 0; i < max; i++) {
        unsigned int srcIndex = max - 1 - i;
        out[i + (out_len - max)] = (unsigned char)((v->limb[srcIndex / 8] >> ((srcIndex % 8) * 8)) & 0xff);
    }
}

static void tr_mul_mod(tiny_rsa_u4096* out, const tiny_rsa_u4096* a, const tiny_rsa_u4096* b, const tiny_rsa_u4096* mod) {
    tiny_rsa_u4096 result;
    tiny_rsa_u4096 aa = *a;
    tiny_rsa_u4096 bb = *b;
    tr_zero(&result);
    while (!tr_is_zero(&bb)) {
        if (bb.limb[0] & 1)
            tr_add_mod(&result, &result, &aa, mod);
        tr_add_mod(&aa, &aa, &aa, mod);
        tr_shift_right_one(&bb);
    }
    *out = result;
}

bool TinyRSA::encrypt_bytes(const unsigned char* input, unsigned int input_len, const char* exponent_dec, const char* modulus_dec, unsigned char* output, unsigned int output_len) {
    tiny_rsa_u4096 mod;
    tiny_rsa_u4096 base;
    tiny_rsa_u4096 result;
    if (!tr_from_decimal(modulus_dec, &mod))
        return false;
    uint32_t exp = tr_u32_from_decimal(exponent_dec);
    if (exp == 0)
        return false;
    tr_from_bytes(input, input_len, &base);
    tr_zero(&result);
    result.limb[0] = 1;
    while (exp > 0) {
        if (exp & 1)
            tr_mul_mod(&result, &result, &base, &mod);
        exp >>= 1;
        if (exp)
            tr_mul_mod(&base, &base, &base, &mod);
    }
    tr_to_bytes(&result, output, output_len);
    return true;
}

#else

#include <math.h> // for pow in randmpz_class
#include <cstdlib>
#include <ctime>
#include <iostream>
using namespace std;

TinyRSA::TinyRSA() {
    srand(time(NULL));
}


mpz_class TinyRSA::randBigNumber(int length, mpz_class max = 0) {
    if (max == 0) {
        mpz_pow_ui (max.get_mpz_t(), mpz_class(10).get_mpz_t(), length);
    }
    
    mpz_class result;

    while (result < max) {
        result = rand() % 10;
        for (int i = 0; i < length; i++) {
            result = (result * 10) + (rand() % 10);
        }
    }

    return result;
}


mpz_class TinyRSA::generate_prime(int length = 218) {
    mpz_class result;

    while (true) {
        result = randBigNumber(length);
        if (is_prime(result)) {
            return result;
        }
    }
    return 0;
}

mpz_class TinyRSA::getTotient(mpz_class p, mpz_class q) {
    return mpz_class((p - 1) * (q - 1));
}


mpz_class TinyRSA::gcd(mpz_class a, mpz_class b) {
    mpz_class c;
    if (b > a) {
        c = a;
        a = b;
        b = c;
    }

    mpz_class latest;
    while (true) {
        latest = a % b;
        
        a = b;
        if (latest == mpz_class(0)) {
            return a;
        }
        else {
            b = latest;
        }
    }
}


// C function for extended Euclidean Algorithm
mpz_class gcd_ExtendedEuclidean(mpz_class a, mpz_class b, mpz_class *x, mpz_class *y) {
    // Base Case
    if (a == 0) {
        *x = 0, *y = 1;
        return b;
    }
 
    mpz_class x1, y1; // To store results of recursive call
    mpz_class gcd = gcd_ExtendedEuclidean(b%a, a, &x1, &y1);
 
    // Update x and y using results of recursive
    // call
    *x = y1 - (b/a) * x1;
    *y = x1;
 
    return gcd;
}


// Function to find modulo inverse of a
mpz_class TinyRSA::modularInverse(mpz_class a, mpz_class b) {
    mpz_class x, y;
    mpz_class g = gcd_ExtendedEuclidean(a, b, &x, &y);
    mpz_class res = 0;
    if (g != 1) {
        cout << "Inverse doesn't exist";
    }
    else
    {
        // b is added to handle negative x
        res = (x%b + b) % b;
    }
    return res;
}


// calculates (a * b) % c taking into account that a * b might overflow 
mpz_class TinyRSA::multiplicative_modulo(mpz_class a, mpz_class b, mpz_class mod)
{
    mpz_class x = 0,y = a % mod;
    while (b > 0)
    {
        if (b % 2 == 1)
        {    
            x = (x + y) % mod;
        }
        y = (y * 2) % mod;
        b = b / 2;
    }
    return x % mod;
}

 
// modular exponentiation
mpz_class TinyRSA::modular_exponentiation(mpz_class base, mpz_class exponent, mpz_class mod) {
    mpz_class x = 1;
    mpz_class y = base;
    while (exponent > 0) {
        if (exponent % 2 == 1) {
            x = (x * y) % mod;
        }
        y = (y * y) % mod;
        exponent = exponent / 2;
    }
    return x % mod;
}
 

// Miller-Rabin primality test
bool TinyRSA::is_prime(mpz_class prime_tested) {
    int iteration = 25; // iteration signifies the accuracy

    // not prime if < 2
    if (prime_tested < 2) {
        return false;
    }

    // not prime if % 2 = 0
    if (prime_tested != 2 && prime_tested % 2 == 0) {
        return false;
    }

    mpz_class s = prime_tested - 1;
    while (s % 2 == 0) {
        s = s / 2;
    }

    for (int i = 0; i < iteration; i++) {
        mpz_class base = rand() % (prime_tested - 1) + 1;
        mpz_class temp = s;
        mpz_class mod = modular_exponentiation(base, temp, prime_tested);
        while (temp != prime_tested - 1 && mod != 1 && mod != prime_tested - 1) {
            mod = multiplicative_modulo(mod, mod, prime_tested);
            temp = temp * 2;
        }
        if (mod != prime_tested - 1 && temp % 2 == 0) {
            return false;
        }
    }
    return true;
}


void TinyRSA::generate_keys(mpz_class &public_key, mpz_class &private_key, mpz_class &n, int length) {

    mpz_class first_prime = generate_prime(length);

    mpz_class second_prime = generate_prime(length);

    n = first_prime * second_prime;
    mpz_class totient = getTotient(first_prime, second_prime);
    
//    mpz_class private_key;

    while (true) {
        private_key = randBigNumber(65567, totient);
        if (private_key == 1 || private_key == 0) {
            continue;
        }
        if (gcd(private_key, totient) == 1) {
            break;
        }
    }
    public_key = modularInverse(private_key, totient);
}


mpz_class TinyRSA::encrypt(mpz_class to_encrypt, mpz_class key, mpz_class product) {
    mpz_class encrypted;
    mpz_powm(encrypted.get_mpz_t(), to_encrypt.get_mpz_t(), key.get_mpz_t(), product.get_mpz_t());
    return encrypted;
}


mpz_class TinyRSA::decrypt(mpz_class to_decrypt, mpz_class key, mpz_class product) {
    mpz_class decrypted;
    mpz_powm(decrypted.get_mpz_t(), to_decrypt.get_mpz_t(), key.get_mpz_t(), product.get_mpz_t());
    return decrypted;
}

#endif
