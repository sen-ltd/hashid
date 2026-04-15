"""Per-rule positive and negative tests.

For every format we want at least one positive (should match) and one negative
(same length but mangled / wrong class / wrong prefix) test. These tests go
through the individual rule functions rather than the classifier to keep them
small and specific.
"""

from __future__ import annotations

import pytest

from hashid.rules import (
    argon2_rule,
    base64_sha1_rule,
    base64_sha256_rule,
    bcrypt_rule,
    crc32_rule,
    is_base64,
    is_hex,
    ldap_ssha_rule,
    md5_crypt_rule,
    md5_rule,
    mysql323_rule,
    mysql_old_rule,
    ntlm_rule,
    pbkdf2_django_rule,
    scrypt_rule,
    sha1_rule,
    sha224_rule,
    sha256_crypt_rule,
    sha256_rule,
    sha384_rule,
    sha3_256_rule,
    sha3_512_rule,
    sha512_crypt_rule,
    sha512_rule,
    unix_des_crypt_rule,
)


# Well-known test vectors
MD5_PASSWORD = "5f4dcc3b5aa765d61d8327deb882cf99"  # md5("password")
SHA1_PASSWORD = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"  # sha1("password")
SHA256_PASSWORD = (
    "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
)  # sha256("password")
SHA512_PASSWORD = (
    "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb9"
    "80b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86"
)
BCRYPT_PASSWORD = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
ARGON2_VECTOR = (
    "$argon2id$v=19$m=65536,t=3,p=4"
    "$c29tZXNhbHQ"
    "$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
)


# --- hex + base64 helpers ----------------------------------------------------


def test_is_hex_accepts_lowercase():
    assert is_hex("deadbeef")


def test_is_hex_accepts_uppercase():
    assert is_hex("DEADBEEF")


def test_is_hex_rejects_non_hex():
    assert not is_hex("zzz")


def test_is_hex_rejects_empty():
    assert not is_hex("")


def test_is_base64_accepts_padded():
    assert is_base64("cGFzc3dvcmQ=")  # "password"


def test_is_base64_rejects_bad_length():
    assert not is_base64("abc")


def test_is_base64_rejects_bad_chars():
    assert not is_base64("****====")


# --- raw hex -----------------------------------------------------------------


def test_md5_positive():
    c = md5_rule(MD5_PASSWORD)
    assert c is not None
    assert c.name == "MD5"
    assert c.hashcat_mode == 0


def test_md5_negative_wrong_length():
    assert md5_rule(MD5_PASSWORD[:-1]) is None


def test_md5_negative_non_hex():
    assert md5_rule("g" * 32) is None


def test_ntlm_positive_same_shape_as_md5():
    c = ntlm_rule(MD5_PASSWORD)
    assert c is not None
    assert c.name == "NTLM"
    assert c.hashcat_mode == 1000


def test_ntlm_negative_bcrypt_doesnt_match():
    assert ntlm_rule(BCRYPT_PASSWORD) is None


def test_sha1_positive():
    c = sha1_rule(SHA1_PASSWORD)
    assert c is not None
    assert c.name == "SHA-1"


def test_sha1_negative_md5_length():
    assert sha1_rule(MD5_PASSWORD) is None


def test_sha224_positive():
    # sha224("") truncated for length test
    v = "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
    assert sha224_rule(v) is not None


def test_sha224_negative():
    assert sha224_rule("0" * 55) is None  # off by one


def test_sha256_positive():
    c = sha256_rule(SHA256_PASSWORD)
    assert c is not None
    assert c.hashcat_mode == 1400


def test_sha256_negative_too_short():
    assert sha256_rule(SHA256_PASSWORD[:-1]) is None


def test_sha3_256_same_shape_as_sha256():
    c = sha3_256_rule(SHA256_PASSWORD)
    assert c is not None
    assert c.score < 0.70  # strictly lower-ranked than SHA-256


def test_sha384_positive():
    v = "0" * 96
    c = sha384_rule(v)
    assert c is not None
    assert c.name == "SHA-384"


def test_sha384_negative():
    assert sha384_rule("0" * 97) is None


def test_sha512_positive():
    c = sha512_rule(SHA512_PASSWORD)
    assert c is not None
    assert c.hashcat_mode == 1700


def test_sha512_negative_hex_only():
    assert sha512_rule("z" * 128) is None


def test_sha3_512_shares_length_with_sha512():
    c = sha3_512_rule(SHA512_PASSWORD)
    assert c is not None
    assert c.score < 0.65


# --- bcrypt ------------------------------------------------------------------


def test_bcrypt_positive_canonical():
    c = bcrypt_rule(BCRYPT_PASSWORD)
    assert c is not None
    assert c.score == 1.00
    assert "cost=10" in c.notes


@pytest.mark.parametrize(
    "variant",
    ["$2a$", "$2b$", "$2x$", "$2y$"],
)
def test_bcrypt_variants_all_accepted(variant):
    body = BCRYPT_PASSWORD[4:]
    assert bcrypt_rule(variant + body) is not None


def test_bcrypt_negative_unknown_variant():
    # $2c$ is not a known variant
    assert bcrypt_rule("$2c$" + BCRYPT_PASSWORD[4:]) is None


def test_bcrypt_negative_bad_cost_format():
    # single-digit cost
    assert bcrypt_rule("$2a$5$" + BCRYPT_PASSWORD[7:]) is None


def test_bcrypt_negative_truncated():
    assert bcrypt_rule(BCRYPT_PASSWORD[:-1]) is None


# --- argon2 ------------------------------------------------------------------


def test_argon2id_positive():
    c = argon2_rule(ARGON2_VECTOR)
    assert c is not None
    assert c.name == "Argon2id"


def test_argon2_negative_missing_params():
    assert argon2_rule("$argon2id$v=19$somesalt$somehash") is None


# --- django pbkdf2 -----------------------------------------------------------


def test_pbkdf2_django_positive():
    v = (
        "pbkdf2_sha256$260000"
        "$somesalt"
        "$Rqx5V8vUGqeDqXJ0xR5z5rGhHCWQW7qHs3AzPKjYh3U="
    )
    c = pbkdf2_django_rule(v)
    assert c is not None
    assert "260000" in c.notes


def test_pbkdf2_django_negative_missing_parts():
    assert pbkdf2_django_rule("pbkdf2_sha256$260000") is None


# --- scrypt ------------------------------------------------------------------


def test_scrypt_positive():
    c = scrypt_rule("$scrypt$ln=14,r=8,p=1$c29tZXNhbHQ$c29tZWhhc2g")
    assert c is not None
    assert c.name == "scrypt"


def test_scrypt_negative():
    assert scrypt_rule("$5$notscrypt") is None


# --- crypt() families --------------------------------------------------------


def test_md5crypt_positive():
    c = md5_crypt_rule("$1$saltsalt$0wz7gbhG6i.Q.n9eYxJqg1")
    assert c is not None
    assert c.hashcat_mode == 500


def test_md5crypt_negative():
    assert md5_crypt_rule("$2a$notmd5crypt") is None


def test_sha256crypt_positive():
    c = sha256_crypt_rule(
        "$5$rounds=5000$saltsalt$"
        "RdYk9/TzLJeMCE8fgh0iR9XGtHxXpZMJyTnVbX8e5i9"
    )
    assert c is not None
    assert c.hashcat_mode == 7400


def test_sha256crypt_negative():
    assert sha256_crypt_rule("$6$notthisone") is None


def test_sha512crypt_positive():
    c = sha512_crypt_rule(
        "$6$rounds=5000$saltsalt$"
        "Afake/Long/Hash/Thats/Not/Real/Butlongenoughtolookplausible"
    )
    assert c is not None
    assert c.hashcat_mode == 1800


def test_sha512crypt_negative():
    assert sha512_crypt_rule("$5$nope") is None


def test_unix_des_crypt_positive():
    c = unix_des_crypt_rule("kR.lY5cDMIQ7U")  # valid shape
    assert c is not None


def test_unix_des_crypt_negative_wrong_length():
    assert unix_des_crypt_rule("short") is None


# --- MySQL -------------------------------------------------------------------


def test_mysql_new_positive():
    v = "*" + "A" * 40
    c = mysql_old_rule(v)
    assert c is not None
    assert c.score == 1.00


def test_mysql_new_negative_no_star():
    assert mysql_old_rule("A" * 40) is None


def test_mysql_323_positive():
    c = mysql323_rule("7c222fb2927d828a")  # 16 hex
    assert c is not None


def test_mysql_323_negative_wrong_length():
    assert mysql323_rule("7c222fb2927d828") is None  # 15 chars


# --- LDAP --------------------------------------------------------------------


def test_ldap_ssha_positive():
    c = ldap_ssha_rule("{SSHA}MDEyMzQ1Njc4OWFiY2RlZg==")
    assert c is not None
    assert c.name == "LDAP {SSHA}"


def test_ldap_sha_positive():
    c = ldap_ssha_rule("{SHA}cGFzc3dvcmQ=")
    assert c is not None


def test_ldap_negative():
    assert ldap_ssha_rule("not a ldap hash") is None


# --- base64 digest -----------------------------------------------------------


def test_base64_sha256_positive():
    # 32 bytes = 44 base64 chars with trailing =
    v = "XDFWAbjMo8M2d/g1XK5ly10Rt5Ci7/LwkWE8aFjDzyk="
    c = base64_sha256_rule(v)
    assert c is not None


def test_base64_sha256_negative_no_padding():
    assert base64_sha256_rule("A" * 44) is None  # no trailing =


def test_base64_sha1_positive():
    # 20 bytes = 28 base64 chars with trailing =
    v = "W6ph5Mm5Pz8GgiULbPgzG37mj9g="
    c = base64_sha1_rule(v)
    assert c is not None


def test_base64_sha1_negative_wrong_length():
    assert base64_sha1_rule("W6ph5Mm5Pz8GgiULbPgzG37mj9g==") is None


# --- CRC32 -------------------------------------------------------------------


def test_crc32_positive():
    c = crc32_rule("deadbeef")
    assert c is not None


def test_crc32_negative_hex_but_wrong_length():
    assert crc32_rule("deadbee") is None
