"""Every row of the mapping tables against expectations written by hand.

The expectations are typed out here and never derived from mapping-v2.json. A row without an
expectation fails, and so does an expectation without a row. The OIDs, curve OIDs and cipher
suites were also compared once with the names that OpenSSL 4.1.0 prints.
"""
import unittest

import support  # noqa: F401  (puts the tool on the path)
from names import Mapping

M = Mapping()


def rows(text):
    """[[first word, other words]] of the lines of a table."""
    return [line.split() for line in text.strip().splitlines()]


def pairs(text):
    """{first word: rest of the line} of the lines of a table."""
    table = [line.split(None, 1) for line in text.strip().splitlines()]
    assert len(dict(table)) == len(table), "a key is given twice"
    return {key: value.strip() for key, value in table}


# canonical spelling, then every accepted word (without case, "-", "_" and "/")
HASHES = """
MD2          md2
MD4          md4
MD5          md5
SHA-1        sha1
SHA-224      sha224 sha2224
SHA-256      sha256 sha2256
SHA-384      sha384 sha2384
SHA-512      sha512 sha2512
SHA-512-224  sha512224 sha2512224
SHA-512-256  sha512256 sha2512256
SHA3-224     sha3224
SHA3-256     sha3256
SHA3-384     sha3384
SHA3-512     sha3512
Keccak-256   keccak256
RIPEMD-160   ripemd160 rmd160
SM3          sm3
"""
MODES = """
ECB      ecb
CBC      cbc
CTR      ctr
CFB      cfb cfb128
CFB1     cfb1
CFB8     cfb8
OFB      ofb ofb128
GCM      gcm
CCM      ccm
OCB      ocb
XTS      xts
SIV      siv
GCM-SIV  gcmsiv
KW       kw wrap keywrap
KWP      kwp wrappad
"""
CURVES = """
P-192            p192 nistp192 secp192r1 prime192v1
P-224            p224 nistp224 secp224r1
P-256            p256 nistp256 secp256r1 prime256v1
P-384            p384 nistp384 secp384r1
P-521            p521 nistp521 secp521r1
secp160k1        secp160k1
secp160r1        secp160r1
secp160r2        secp160r2
secp192k1        secp192k1
secp224k1        secp224k1
secp256k1        secp256k1
sect163k1        sect163k1 k163 nistk163
sect163r2        sect163r2 b163 nistb163
sect233k1        sect233k1 k233 nistk233
sect233r1        sect233r1 b233 nistb233
sect283k1        sect283k1 k283 nistk283
sect283r1        sect283r1 b283 nistb283
sect409k1        sect409k1 k409 nistk409
sect409r1        sect409r1 b409 nistb409
sect571k1        sect571k1 k571 nistk571
sect571r1        sect571r1 b571 nistb571
brainpoolP160r1  brainpoolp160r1
brainpoolP160t1  brainpoolp160t1
brainpoolP192r1  brainpoolp192r1
brainpoolP192t1  brainpoolp192t1
brainpoolP224r1  brainpoolp224r1
brainpoolP224t1  brainpoolp224t1
brainpoolP256r1  brainpoolp256r1
brainpoolP256t1  brainpoolp256t1
brainpoolP320r1  brainpoolp320r1
brainpoolP320t1  brainpoolp320t1
brainpoolP384r1  brainpoolp384r1
brainpoolP384t1  brainpoolp384t1
brainpoolP512r1  brainpoolp512r1
brainpoolP512t1  brainpoolp512t1
Curve25519       curve25519 x25519
Curve448         curve448 x448
Ed25519          ed25519 edwards25519
Ed448            ed448 edwards448
"""

OIDS = """
1.2.840.113549.2.2             MD2
1.2.840.113549.2.4             MD4
1.2.840.113549.2.5             MD5
1.3.14.3.2.26                  SHA-1
2.16.840.1.101.3.4.2.1         SHA-256
2.16.840.1.101.3.4.2.2         SHA-384
2.16.840.1.101.3.4.2.3         SHA-512
2.16.840.1.101.3.4.2.4         SHA-224
2.16.840.1.101.3.4.2.5         SHA-512-224
2.16.840.1.101.3.4.2.6         SHA-512-256
2.16.840.1.101.3.4.2.7         SHA3-224
2.16.840.1.101.3.4.2.8         SHA3-256
2.16.840.1.101.3.4.2.9         SHA3-384
2.16.840.1.101.3.4.2.10        SHA3-512
1.2.840.113549.2.7             HMAC-SHA-1
1.2.840.113549.2.8             HMAC-SHA-224
1.2.840.113549.2.9             HMAC-SHA-256
1.2.840.113549.2.10            HMAC-SHA-384
1.2.840.113549.2.11            HMAC-SHA-512
1.2.840.113549.2.12            HMAC-SHA-512-224
1.2.840.113549.2.13            HMAC-SHA-512-256
2.16.840.1.101.3.4.1.1         AES-128-ECB
2.16.840.1.101.3.4.1.2         AES-128-CBC
2.16.840.1.101.3.4.1.3         AES-128-OFB
2.16.840.1.101.3.4.1.4         AES-128-CFB
2.16.840.1.101.3.4.1.5         AES-128-KW
2.16.840.1.101.3.4.1.6         AES-128-GCM
2.16.840.1.101.3.4.1.7         AES-128-CCM
2.16.840.1.101.3.4.1.8         AES-128-KWP
2.16.840.1.101.3.4.1.21        AES-192-ECB
2.16.840.1.101.3.4.1.22        AES-192-CBC
2.16.840.1.101.3.4.1.23        AES-192-OFB
2.16.840.1.101.3.4.1.24        AES-192-CFB
2.16.840.1.101.3.4.1.25        AES-192-KW
2.16.840.1.101.3.4.1.26        AES-192-GCM
2.16.840.1.101.3.4.1.27        AES-192-CCM
2.16.840.1.101.3.4.1.28        AES-192-KWP
2.16.840.1.101.3.4.1.41        AES-256-ECB
2.16.840.1.101.3.4.1.42        AES-256-CBC
2.16.840.1.101.3.4.1.43        AES-256-OFB
2.16.840.1.101.3.4.1.44        AES-256-CFB
2.16.840.1.101.3.4.1.45        AES-256-KW
2.16.840.1.101.3.4.1.46        AES-256-GCM
2.16.840.1.101.3.4.1.47        AES-256-CCM
2.16.840.1.101.3.4.1.48        AES-256-KWP
1.2.840.113549.3.7             DES-EDE3-CBC
1.3.14.3.2.7                   DES-CBC
1.2.840.113549.3.2             RC2-CBC
1.2.840.113549.3.4             RC4
1.2.840.113549.1.9.16.3.18     ChaCha20-Poly1305
1.2.840.113549.1.1.1           RSA
1.2.840.113549.1.1.4           RSASSA-PKCS1-MD5
1.2.840.113549.1.1.5           RSASSA-PKCS1-SHA-1
1.2.840.113549.1.1.7           RSA-OAEP
1.2.840.113549.1.1.10          RSA-PSS
1.2.840.113549.1.1.11          RSASSA-PKCS1-SHA-256
1.2.840.113549.1.1.12          RSASSA-PKCS1-SHA-384
1.2.840.113549.1.1.13          RSASSA-PKCS1-SHA-512
1.2.840.113549.1.1.14          RSASSA-PKCS1-SHA-224
1.2.840.10040.4.1              DSA
1.2.840.10040.4.3              DSA-SHA-1
2.16.840.1.101.3.4.3.2         DSA-SHA-256
1.2.840.10045.2.1              ECDSA
1.2.840.10045.4.1              ECDSA-SHA-1
1.2.840.10045.4.3.1            ECDSA-SHA-224
1.2.840.10045.4.3.2            ECDSA-SHA-256
1.2.840.10045.4.3.3            ECDSA-SHA-384
1.2.840.10045.4.3.4            ECDSA-SHA-512
1.3.101.110                    X25519
1.3.101.111                    X448
1.3.101.112                    Ed25519
1.3.101.113                    Ed448
1.2.840.113549.1.3.1           DH
2.16.840.1.101.3.4.4.1         ML-KEM-512
2.16.840.1.101.3.4.4.2         ML-KEM-768
2.16.840.1.101.3.4.4.3         ML-KEM-1024
2.16.840.1.101.3.4.3.17        ML-DSA-44
2.16.840.1.101.3.4.3.18        ML-DSA-65
2.16.840.1.101.3.4.3.19        ML-DSA-87
1.2.840.113549.1.5.12          PBKDF2
1.2.840.113549.1.9.16.3.28     HKDF-SHA-256
1.2.840.113549.1.9.16.3.29     HKDF-SHA-384
1.2.840.113549.1.9.16.3.30     HKDF-SHA-512
1.3.6.1.4.1.11591.4.11         scrypt
"""
CURVE_OIDS = """
1.2.840.10045.3.1.1  P-192
1.3.132.0.33         P-224
1.2.840.10045.3.1.7  P-256
1.3.132.0.34         P-384
1.3.132.0.35         P-521
1.3.132.0.10         secp256k1
"""

# every accepted word: protocol and version
PROTOCOLS = """
ssl2     SSL 2.0
sslv2    SSL 2.0
ssl20    SSL 2.0
sslv20   SSL 2.0
ssl3     SSL 3.0
sslv3    SSL 3.0
ssl30    SSL 3.0
sslv30   SSL 3.0
tls30    SSL 3.0
tls      TLS
tls1     TLS 1.0
tlsv1    TLS 1.0
tls10    TLS 1.0
tlsv10   TLS 1.0
tls11    TLS 1.1
tlsv11   TLS 1.1
tls12    TLS 1.2
tlsv12   TLS 1.2
tls13    TLS 1.3
tlsv13   TLS 1.3
dtls     DTLS
dtls1    DTLS 1.0
dtlsv1   DTLS 1.0
dtls10   DTLS 1.0
dtlsv10  DTLS 1.0
dtls12   DTLS 1.2
dtlsv12  DTLS 1.2
dtls13   DTLS 1.3
dtlsv13  DTLS 1.3
ssh      SSH
ssh2     SSH 2.0
sshv2    SSH 2.0
ssh20    SSH 2.0
sshv20   SSH 2.0
"""

# One suite for every row of the two tables: first every bulk part, then every key exchange.
SUITES = """
AES128-GCM-SHA256         TLS_RSA_WITH_AES_128_GCM_SHA256
AES256-GCM-SHA384         TLS_RSA_WITH_AES_256_GCM_SHA384
AES128-SHA256             TLS_RSA_WITH_AES_128_CBC_SHA256
AES256-SHA256             TLS_RSA_WITH_AES_256_CBC_SHA256
ECDHE-RSA-AES256-SHA384   TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
AES128-SHA                TLS_RSA_WITH_AES_128_CBC_SHA
AES256-SHA                TLS_RSA_WITH_AES_256_CBC_SHA
AES128-CCM                TLS_RSA_WITH_AES_128_CCM
AES256-CCM                TLS_RSA_WITH_AES_256_CCM
AES128-CCM8               TLS_RSA_WITH_AES_128_CCM_8
AES256-CCM8               TLS_RSA_WITH_AES_256_CCM_8
ECDHE-ECDSA-CHACHA20-POLY1305  TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
CAMELLIA128-SHA           TLS_RSA_WITH_CAMELLIA_128_CBC_SHA
CAMELLIA256-SHA           TLS_RSA_WITH_CAMELLIA_256_CBC_SHA
CAMELLIA128-SHA256        TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256
CAMELLIA256-SHA256        TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256
ECDHE-RSA-CAMELLIA256-SHA384   TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384
ARIA128-GCM-SHA256        TLS_RSA_WITH_ARIA_128_GCM_SHA256
ARIA256-GCM-SHA384        TLS_RSA_WITH_ARIA_256_GCM_SHA384
DES-CBC3-SHA              TLS_RSA_WITH_3DES_EDE_CBC_SHA
DES-CBC-SHA               TLS_RSA_WITH_DES_CBC_SHA
RC4-SHA                   TLS_RSA_WITH_RC4_128_SHA
RC4-MD5                   TLS_RSA_WITH_RC4_128_MD5
SEED-SHA                  TLS_RSA_WITH_SEED_CBC_SHA
IDEA-CBC-SHA              TLS_RSA_WITH_IDEA_CBC_SHA
NULL-SHA                  TLS_RSA_WITH_NULL_SHA
NULL-SHA256               TLS_RSA_WITH_NULL_SHA256
PSK-NULL-SHA384           TLS_PSK_WITH_NULL_SHA384
NULL-MD5                  TLS_RSA_WITH_NULL_MD5
ECDHE-ECDSA-AES128-SHA    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
ECDHE-RSA-AES128-SHA      TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
ECDHE-PSK-CHACHA20-POLY1305    TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256
ECDH-ECDSA-AES128-SHA     TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA
ECDH-RSA-AES128-SHA       TLS_ECDH_RSA_WITH_AES_128_CBC_SHA
DHE-RSA-AES128-SHA        TLS_DHE_RSA_WITH_AES_128_CBC_SHA
EDH-RSA-DES-CBC3-SHA      TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
DHE-DSS-AES128-SHA        TLS_DHE_DSS_WITH_AES_128_CBC_SHA
EDH-DSS-DES-CBC3-SHA      TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA
DHE-PSK-AES128-GCM-SHA256      TLS_DHE_PSK_WITH_AES_128_GCM_SHA256
RSA-PSK-AES128-GCM-SHA256      TLS_RSA_PSK_WITH_AES_128_GCM_SHA256
DH-RSA-AES128-SHA         TLS_DH_RSA_WITH_AES_128_CBC_SHA
DH-DSS-AES128-SHA         TLS_DH_DSS_WITH_AES_128_CBC_SHA
AECDH-AES128-SHA          TLS_ECDH_anon_WITH_AES_128_CBC_SHA
ADH-AES128-SHA            TLS_DH_anon_WITH_AES_128_CBC_SHA
PSK-AES128-GCM-SHA256     TLS_PSK_WITH_AES_128_GCM_SHA256
"""

# canonical name, category, then names that must give it; every rule needs one
NAMES = """
SHA-2  hash  sha2 SHA-2
SHA-3  hash  sha3 SHA-3
BLAKE2b  hash  blake2b
BLAKE2b-160  hash  blake2b160
BLAKE2b-256  hash  blake2b-256
BLAKE2b-384  hash  blake2b384
BLAKE2b-512  hash  BLAKE2b512
BLAKE2s  hash  blake2s
BLAKE2s-128  hash  blake2s128
BLAKE2s-160  hash  blake2s160
BLAKE2s-224  hash  blake2s224
BLAKE2s-256  hash  BLAKE2s256
BLAKE3  hash  blake3
Whirlpool  hash  whirlpool
HMAC  mac  hmac
HMAC-SHA-1  mac  HmacSHA1 hmacWithSHA1 sha1-hmac
HMAC-SHA-256  mac  HS256
HMAC-SHA-384  mac  HS384
HMAC-SHA-512  mac  HS512
Poly1305  mac  poly1305
AES  cipher  aes
AES-128  cipher  aes128
AES-192  cipher  aes192
AES-256  cipher  aes256
AES-CBC  cipher  AES/CBC/NoPadding AES/CBC/PKCS5Padding AES/CBC/PKCS7Padding aes-cbc-pkcs5
AES-128-CTR  cipher  aes-ctr-128 aes-128-ctr
AES-192-CTR  cipher  aes-ctr-192
AES-256-CTR  cipher  aes-ctr-256
AES-128-GCM  cipher  A128GCM
AES-192-GCM  cipher  A192GCM
AES-256-GCM  cipher  A256GCM
AES-128-KW  cipher  A128KW
AES-192-KW  cipher  A192KW
AES-256-KW  cipher  A256KW
CAMELLIA  cipher  camellia
CAMELLIA-128-CBC  cipher  camellia-128-cbc
CAMELLIA-192-CBC  cipher  camellia-192-cbc
CAMELLIA-256-CBC  cipher  camellia-256-cbc
ARIA  cipher  aria
ARIA-128-GCM  cipher  aria-128-gcm
ARIA-192-GCM  cipher  aria-192-gcm
ARIA-256-GCM  cipher  aria-256-gcm
DES-EDE3  cipher  des-ede3 3des 3des-ede des3 tripledes TDES tdea
DES-EDE3-CBC  cipher  des-ede3-cbc 3DES/CBC/NoPadding 3DES/CBC/PKCS5Padding 3des-cbc-pkcs7
DES  cipher  des
DES-CBC  cipher  des-cbc DES/CBC/PKCS5Padding DES/CBC/NoPadding des-cbc-pkcs7
Blowfish  cipher  bf blowfish
Blowfish-CBC  cipher  bf-cbc
CAST5  cipher  cast5 cast128
CAST5-CBC  cipher  cast5-cbc
IDEA  cipher  idea
IDEA-CBC  cipher  idea-cbc
RC2  cipher  rc2
RC2-CBC  cipher  rc2-cbc
SEED  cipher  seed
SEED-CBC  cipher  seed-cbc
SM4  cipher  sm4
SM4-CBC  cipher  sm4-cbc
RC4  cipher  rc4 arc4 arcfour
ChaCha20-Poly1305  cipher  chacha20-poly1305 chacha20-ietf-poly1305
XChaCha20-Poly1305  cipher  xchacha20poly1305 xchacha20-ietf-poly1305
XSalsa20-Poly1305  cipher  xsalsa20-poly1305
ChaCha20  cipher  chacha20
XChaCha20  cipher  xchacha20
Salsa20  cipher  salsa20
XSalsa20  cipher  xsalsa20
RSA  public-key  rsa rsaEncryption
RSA-512  public-key  rsa512
RSA-2048  public-key  rsa-2048 RSA_2048_bits rsa-2048-bit
RSA-16384  public-key  rsa16384
RSA-OAEP  public-key  rsa-oaep RSAES-OAEP
RSA-OAEP-SHA-1  public-key  RSAES-OAEP-MGF1-with-SHA1 RSA/ECB/OAEPWithSHA-1AndMGF1Padding
RSA-OAEP-SHA-256  public-key  RSA-OAEP-256 rsa-oaep-sha256
RSA-OAEP-SHA-384  public-key  RSA-OAEP-384
RSA-OAEP-SHA-512  public-key  RSA-OAEP-512
RSAES-PKCS1  public-key  rsaes-pkcs1 RSAES-PKCS1-v1_5 RSA1_5 RSA/ECB/PKCS1Padding
RSASSA-PKCS1  signature  rsassa-pkcs1 RSASSA-PKCS1-v1_5
RSASSA-PKCS1-SHA-1  signature  RSA-SHA1 rsa-pkcs1-sha1 RSA-v1_5-SHA1 SHA1withRSA sha1WithRSAEncryption sha1rsa
RSASSA-PKCS1-SHA-256  signature  RS256
RSASSA-PKCS1-SHA-384  signature  RS384
RSASSA-PKCS1-SHA-512  signature  RS512
RSA-PSS  signature  rsa-pss RSASSA-PSS
RSA-PSS-SHA-1  signature  RSASSA-PSS-SHA1 SHA1withRSAandMGF1 SHA1withRSA/PSS SHA1withRSASSA-PSS
RSA-PSS-SHA-256  signature  PS256 rsa_pss_pss_sha256 rsa_pss_rsae_sha256
RSA-PSS-SHA-384  signature  PS384
RSA-PSS-SHA-512  signature  PS512
RSA-PSS-2048  signature  rsa-pss-2048
RSA-PSS-16384  signature  rsa-pss-16384
DSA  signature  dsa
DSA-512  signature  dsa512
DSA-2048  signature  dsa-2048
DSA-15360  signature  dsa15360
DSA-SHA-1  signature  DSA-SHA1 dsaWithSHA1 SHA1withDSA
ECDSA  signature  ecdsa EC ecPublicKey
ECDSA-P-256  signature  ecdsa-p256 EC-P256 ES256
ECDSA-P-384  signature  ES384
ECDSA-P-521  signature  ES512
ECDSA-secp256k1  signature  ES256K
ECDSA-SHA-1  signature  ecdsa-with-SHA1 ecdsa-sha1 SHA1withECDSA
Ed25519  signature  ed25519 EdDSA-Ed25519
Ed448  signature  ed448 EdDSA-Ed448
EdDSA  signature  eddsa
ML-DSA  signature  ml-dsa
ML-DSA-44  signature  mldsa44
ML-DSA-65  signature  mldsa65
ML-DSA-87  signature  mldsa87
X25519  key-agreement  x25519 curve25519
X448  key-agreement  x448 curve448
ECDH  key-agreement  ecdh ECDH-ES ECDH-ES+A128KW ECDH-ES+A192KW ECDH-ES+A256KW
ECDH-P-256  key-agreement  ecdh-p256
DH  key-agreement  dh ffdh DiffieHellman dhKeyAgreement
DH-512  key-agreement  dh512
DH-2048  key-agreement  dh-2048 ffdh2048
DH-16384  key-agreement  dh16384
ML-KEM  key-agreement  ml-kem
ML-KEM-512  key-agreement  mlkem512
ML-KEM-768  key-agreement  mlkem768
ML-KEM-1024  key-agreement  mlkem1024
P-256  other  secp256r1
PBKDF2  kdf  pbkdf2
PBKDF2-HMAC-SHA-1  kdf  PBKDF2WithHmacSHA1 pbkdf2-sha1
PBKDF2-HMAC-SHA-256  kdf  PBES2-HS256+A128KW PBES2-HS256+A192KW PBES2-HS256+A256KW
PBKDF2-HMAC-SHA-384  kdf  PBES2-HS384+A128KW PBES2-HS384+A192KW PBES2-HS384+A256KW
PBKDF2-HMAC-SHA-512  kdf  PBES2-HS512+A128KW PBES2-HS512+A192KW PBES2-HS512+A256KW
HKDF  kdf  hkdf
HKDF-SHA-1  kdf  hkdf-sha1 HKDF-HMAC-SHA1 hkdfWithSHA1
scrypt  kdf  scrypt
bcrypt  kdf  bcrypt
Argon2  kdf  argon2
Argon2id  kdf  argon2id
Argon2i  kdf  argon2i
Argon2d  kdf  argon2d
CTR-DRBG  random  ctr-drbg CTR_DRBG
CTR-DRBG-AES-128  random  ctr-drbg-aes-128 aes-128-ctr-drbg
CTR-DRBG-AES-192  random  ctr-drbg-aes-192 aes-192-ctr-drbg
CTR-DRBG-AES-256  random  ctr-drbg-aes-256 aes-256-ctr-drbg
Hash-DRBG  random  hash-drbg
Hash-DRBG-SHA-256  random  Hash_DRBG_SHA256
HMAC-DRBG  random  hmac-drbg
HMAC-DRBG-SHA-512  random  HMAC_DRBG(SHA-512)
Dual-EC-DRBG  random  Dual_EC_DRBG dualec
Fortuna  random  fortuna
Yarrow  random  yarrow
CSPRNG  random  csprng csrng prng rng drbg NativePRNG SecureRandom randomBytes randomBytesSync randomBytesAsync randombytes_buf getRandomBytes pseudoRandomBytes getRandomValues randomUUID randomInt randomFill randomFillSync uuidv4 crypto.randomBytes node:crypto.randomBytes webcrypto.getRandomValues window.crypto.getRandomValues crypto.csprng webcrypto.prng node:crypto.rng cryptoRandomInt java.security.SecureRandom
"""

# (algorithm, properties): canonical name, or None where the two must not be the same
PROPERTIES = [
    ("SHA-2", {"parameterSetIdentifier": "224"}, "SHA-224"),
    ("SHA-2", {"parameterSetIdentifier": "256"}, "SHA-256"),
    ("SHA-2", {"parameterSetIdentifier": "384"}, "SHA-384"),
    ("SHA-2", {"parameterSetIdentifier": "512"}, "SHA-512"),
    ("SHA-3", {"parameterSetIdentifier": "224"}, "SHA3-224"),
    ("SHA-3", {"parameterSetIdentifier": "256"}, "SHA3-256"),
    ("SHA-3", {"parameterSetIdentifier": "384"}, "SHA3-384"),
    ("SHA-3", {"parameterSetIdentifier": "512"}, "SHA3-512"),
    ("3DES", {"parameterSetIdentifier": "168"}, "DES-EDE3"),
    ("3DES", {"parameterSetIdentifier": "192"}, "DES-EDE3"),
    ("3DES", {"parameterSetIdentifier": "112"}, None),
    ("DES", {"parameterSetIdentifier": "56"}, "DES"),
    ("DES", {"parameterSetIdentifier": "64"}, "DES"),
    ("DES", {"parameterSetIdentifier": "40"}, None),
    ("RSA", {"algorithmFamily": "RSAES-OAEP"}, "RSA-OAEP"),
    ("RSA", {"algorithmFamily": "RSAES-PKCS1"}, "RSAES-PKCS1"),
    ("RSA", {"algorithmFamily": "RSASSA-PKCS1"}, "RSASSA-PKCS1"),
    ("RSA", {"algorithmFamily": "RSASSA-PSS"}, "RSA-PSS"),
    ("RSA", {"padding": "oaep"}, "RSA-OAEP"),
    ("RSA", {"padding": "pkcs1v15", "primitive": "pke"}, "RSAES-PKCS1"),
    ("RSA", {"padding": "pkcs1v15", "primitive": "signature"}, "RSASSA-PKCS1"),
    ("RSA", {"padding": "pkcs1v15"}, "RSA"),
    ("RSA", {"primitive": "pke"}, "RSA"),
    ("RSA", {"primitive": "signature"}, "RSA"),
    ("RSA-2048", {"padding": "oaep"}, "RSA-2048"),
    ("EdDSA", {"curve": "Ed25519"}, "Ed25519"),
    ("EdDSA", {"curve": "Ed448"}, "Ed448"),
    ("ECDH", {"curve": "Curve25519"}, "X25519"),
    ("ECDH", {"curve": "Curve448"}, "X448"),
    ("DRBG", {"mode": "ctr"}, "CTR-DRBG"),
    ("DRBG", {"algorithmFamily": "Fortuna"}, "Fortuna"),
    ("DRBG", {"algorithmFamily": "Yarrow"}, "Yarrow"),
    ("ecdsa-p256-sha256", {}, "ECDSA-P-256"),
    ("ecdsa-p384-sha384", {}, "ECDSA-P-384"),
    ("ecdsa-p521-sha512", {}, "ECDSA-P-521"),
    ("ecdsa-secp256k1-sha256", {}, "ECDSA-secp256k1"),
    ("ecdsa-p521-sha256", {}, "ECDSA-P-521-SHA-256"),
]
# A property that the name already implies is no extra detail (and cannot contradict a label).
IMPLIED = [
    ("SHA-256", {"parameterSetIdentifier": "256"}), ("P-256", {"parameterSetIdentifier": "256"}),
    ("3DES", {"parameterSetIdentifier": "168"}), ("DES", {"parameterSetIdentifier": "56"}),
    ("Ed25519", {"parameterSetIdentifier": "255"}), ("Ed25519", {"curve": "Ed25519"}),
    ("Ed448", {"parameterSetIdentifier": "448"}), ("Ed448", {"curve": "Ed448"}),
    ("X25519", {"parameterSetIdentifier": "255"}), ("X25519", {"curve": "Curve25519"}),
    ("X448", {"parameterSetIdentifier": "448"}), ("X448", {"curve": "Curve448"}),
    ("CTR-DRBG", {"mode": "ctr"}),
]
# with SHA-256 and without a hash: the same algorithm only where CONVENTIONS names have no hash
HASH_OPTIONAL = {"RSA-OAEP": True, "ECDSA": True, "ECDSA-P-384": True, "DSA": False,
                 "RSASSA-PKCS1": False, "RSA-PSS": False, "HMAC": False, "HKDF": False,
                 "PBKDF2": False, "Hash-DRBG": False, "HMAC-DRBG": False}

# names of a specific generator without a rule of their own: kept, and never CSPRNG
OTHER_GENERATORS = ["Foo-DRBG", "ANSI X9.31", "Mersenne Twister", "SHA1PRNG", "FIPS 186-2 PRNG",
                    "MT19937", "MT19937-64", "xorshift", "xorshift128+", "xoshiro256**", "ISAAC",
                    "ISAAC-64", "Math.random", "MT", "std::mt19937", "Fortuna.randomBytes",
                    "Yarrow.randomBytes", "DualEC.randomBytes", "xoroshiro128+", "SplitMix64",
                    "SplittableRandom", "ThreadLocalRandom", "Linear Congruential Generator",
                    "LCG", "LCG64", "MINSTD", "PCG32", "java.util.Random"]
# names that say nothing or something else: not CSPRNG by the primitive drbg either
NOT_GENERATORS = ["", "KDF", "X9.63-KDF", "KBKDF", "hash", "digest", "MAC", "cipher", "AEAD",
                  "encryption", "signature", "KEM"]


class Tables(unittest.TestCase):
    def names(self):
        return [(canonical, category, name)
                for canonical, category, *names in rows(NAMES) for name in names]

    def test_words(self):
        for kind, text, write in (("hash", HASHES, "%s"), ("mode", MODES, "AES-128-%s"),
                                  ("curve", CURVES, "ECDSA-%s")):
            expected = {word: name for name, *words in rows(text) for word in words}
            self.assertEqual(set(M.tokens[kind]), set(expected), kind)
            for word, name in expected.items():
                self.assertEqual(M.algorithm(write % word).canonical, write % name, word)
                self.assertEqual(M.algorithm(write % word.upper()).canonical, write % name, word)
                self.assertEqual(M.algorithm(write % word).category,
                                 {"hash": "hash", "mode": "cipher", "curve": "signature"}[kind])

    def test_words_in_properties(self):
        for name, *words in rows(MODES):
            for word in words:
                self.assertEqual(M.algorithm("AES", {"mode": word}).canonical, "AES-" + name)
        registries = ("nist", "secg", "x962", "brainpool", "other")
        self.assertEqual(set(M.data["curveRegistries"]), set(registries))
        for name, *words in rows(CURVES):
            for word in words:
                for value in [word] + [r + "/" + word for r in registries]:
                    for key in ("curve", "ellipticCurve"):
                        self.assertEqual(M.algorithm("ECDSA", {key: value}).canonical,
                                         "ECDSA-" + name, value)

    def test_oids(self):
        expected = pairs(OIDS)
        self.assertEqual(set(M.data["oids"]), set(expected))
        for oid, name in expected.items():
            self.assertEqual(M.algorithm(oid).canonical, name, oid)
            self.assertEqual(M.algorithm("no known name", {}, oid).canonical, name, oid)

    def test_curve_oids(self):
        expected = pairs(CURVE_OIDS)
        self.assertEqual(set(M.data["curveOids"]), set(expected))
        for oid, curve in expected.items():
            self.assertEqual(M.algorithm("ECDSA", {"curve": oid}).canonical, "ECDSA-" + curve)
            self.assertEqual(M.algorithm("ECDSA", {}, oid).canonical, "ECDSA-" + curve)

    def test_protocols(self):
        expected = pairs(PROTOCOLS)
        self.assertEqual(set(M.protocols), set(expected))
        for word, name in expected.items():
            self.assertEqual(M.protocol(word).canonical, name)
            self.assertEqual(M.algorithm(word).canonical, name)

    def test_suites(self):
        table = M.data["cipherSuites"]
        prefixes = sorted(table["exchange"], key=len, reverse=True)
        used = {"exchange": set(), "bulk": set()}
        for openssl, iana in pairs(SUITES).items():
            self.assertEqual(M.suite(openssl).canonical, iana, openssl)
            prefix = next(p for p in prefixes if openssl.startswith(p))
            used["exchange"].add(prefix)
            used["bulk"].add(openssl[len(prefix):])
        for part in used:
            self.assertEqual(used[part], set(table[part]))

    def test_names_and_categories(self):
        for canonical, category, name in self.names():
            got = M.algorithm(name)
            self.assertEqual((got.canonical, got.category), (canonical, category), name)

    def test_every_rule_and_algorithm_has_an_expectation(self):
        names = [name for _, _, name in self.names()] + ["SHA-256"]
        used = set()
        for name in names:
            key = name.lower()
            for char in "-_/ .()+,:":
                key = key.replace(char, "")
            # None: a name with a prefix, which only the rule for functions accepts
            used.add(next((i for i, (p, _) in enumerate(M.rules) if p.fullmatch(key)), None))
        self.assertEqual([M.data["rules"][i]["match"] for i in range(len(M.rules))
                          if i not in used], [])
        self.assertEqual({r["algorithm"] for r in M.data["rules"]}, set(M.algorithms))

    def test_properties(self):
        for name, props, canonical in PROPERTIES:
            got = M.algorithm(name, props)
            if canonical is None:
                self.assertNotEqual(got.canonical, M.algorithm(name).canonical, (name, props))
            else:
                self.assertEqual(got.canonical, canonical, (name, props))
        for name, props in IMPLIED:
            got = M.algorithm(name, props)
            self.assertEqual((got.extra, got.notes), ({}, []), (name, props))
            self.assertEqual(got.canonical, M.algorithm(name).canonical)

    def test_hash_optional(self):
        for name, optional in HASH_OPTIONAL.items():
            relation = M.relation(M.algorithm(name + "-SHA-256"), M.algorithm(name), "")
            self.assertEqual(relation, "hash-not-in-conventions" if optional else None, name)

    def test_asset_types(self):
        self.assertEqual(M.data["assetTypes"], {
            "algorithm": "scored", "protocol": "scored", "related-crypto-material": "listed",
            "certificate": "listed"})

    def test_unresolved_words(self):
        words = ["unresolved", "unknown", "undetermined"]
        self.assertEqual(sorted(M.data["unresolvedNames"]), sorted(words))
        for word in words:
            self.assertFalse(M.algorithm(word).resolved)

    def test_other_generators(self):
        for name in OTHER_GENERATORS:
            for props in ({}, {"primitive": "drbg"}):
                got = M.algorithm(name, props)
                self.assertEqual(got.category, "random", name)
                self.assertNotEqual(got.canonical, "CSPRNG", name)

    def test_not_generators(self):
        for name in NOT_GENERATORS:
            got = M.algorithm(name, {"primitive": "drbg"})
            self.assertEqual((got.category, got.by_primitive), ("other", False), name)
        for name in ("Random", "os.urandom", "mtrand", "cipher-random"):
            got = M.algorithm(name, {"primitive": "drbg"})
            self.assertEqual((got.canonical, got.by_primitive), ("CSPRNG", True), name)
            self.assertNotEqual(M.algorithm(name).canonical, "CSPRNG", name)


if __name__ == "__main__":
    unittest.main()
