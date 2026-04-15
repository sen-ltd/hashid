"""Classifier integration tests — multi-rule interactions and ranking."""

from __future__ import annotations

from hashid.classifier import classify

MD5_PASSWORD = "5f4dcc3b5aa765d61d8327deb882cf99"
SHA1_PASSWORD = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
SHA256_PASSWORD = (
    "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
)
BCRYPT_VECTOR = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"


def test_md5_returns_both_md5_and_ntlm():
    a = classify(MD5_PASSWORD)
    names = [c.name for c in a.candidates]
    assert "MD5" in names
    assert "NTLM" in names


def test_md5_ranks_above_ntlm():
    a = classify(MD5_PASSWORD)
    assert a.candidates[0].name == "MD5"  # higher score wins
    assert a.candidates[0].score >= a.candidates[1].score


def test_sha1_and_mysql5_both_reported():
    a = classify(SHA1_PASSWORD)
    names = [c.name for c in a.candidates]
    assert "SHA-1" in names
    assert "MySQL 5+" in names


def test_sha256_ranks_above_sha3_256():
    a = classify(SHA256_PASSWORD)
    top = [c.name for c in a.candidates[:2]]
    assert "SHA-256" in top
    # SHA-256 is strictly ranked above SHA3-256 because it's far more common.
    sha256_idx = next(i for i, c in enumerate(a.candidates) if c.name == "SHA-256")
    sha3_idx = next(
        i for i, c in enumerate(a.candidates) if c.name == "SHA3-256 (Keccak)"
    )
    assert sha256_idx < sha3_idx


def test_bcrypt_is_singular():
    a = classify(BCRYPT_VECTOR)
    assert len(a.candidates) == 1
    assert a.candidates[0].name == "bcrypt"
    assert a.candidates[0].score == 1.00


def test_unknown_string_empty_candidates():
    a = classify("not a hash at all")
    assert a.candidates == ()


def test_only_filter_pins_ntlm():
    a = classify(MD5_PASSWORD, only="ntlm")
    assert len(a.candidates) == 1
    assert a.candidates[0].name == "NTLM"


def test_only_filter_case_insensitive():
    a = classify(MD5_PASSWORD, only="NTLM")
    assert a.candidates[0].name == "NTLM"


def test_only_filter_unknown_name_empty():
    a = classify(MD5_PASSWORD, only="blake2")
    assert a.candidates == ()


def test_crackable_only_keeps_md5():
    a = classify(MD5_PASSWORD, crackable_only=True)
    # MD5 and NTLM both have hashcat modes.
    assert all(c.crackable for c in a.candidates)
    assert len(a.candidates) >= 1


def test_whitespace_stripped():
    a = classify("  " + MD5_PASSWORD + "\n")
    assert a.value == MD5_PASSWORD
    assert any(c.name == "MD5" for c in a.candidates)


def test_analysis_reports_hex_class():
    a = classify(MD5_PASSWORD)
    assert a.is_hex is True
    assert a.length == 32


def test_analysis_reports_non_hex_for_bcrypt():
    a = classify(BCRYPT_VECTOR)
    assert a.is_hex is False


def test_empty_input_no_candidates():
    a = classify("")
    assert a.candidates == ()
    assert a.length == 0
