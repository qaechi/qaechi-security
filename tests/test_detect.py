# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

import random
import time

import numbers_kr as numbers
import pytest

from qaechi.security import KINDS, find


def hits(text, kinds=KINDS):
    return [(m.kind, m.text, m.level) for m in find(text, kinds)]


def kinds_of(text):
    return [m.kind for m in find(text, KINDS)]


# --- Check digits -----------------------------------------------------------------------

def test_published_numbers_pass():
    # Company numbers from the public business information on samsung.com.
    assert hits("124-81-00998") == [("brn", "124-81-00998", "confirmed")]
    assert hits("130111-0006246") == [("crn", "130111-0006246", "confirmed")]
    # The card networks' test number.
    assert hits("4111 1111 1111 1111") == [("card", "4111 1111 1111 1111", "confirmed")]


@pytest.mark.parametrize("kind, make", [
    ("rrn", lambda r: numbers.resident(r, r.choice("123490"))),
    ("frn", lambda r: numbers.resident(r, r.choice("5678"))),
    ("brn", numbers.business),
    ("crn", numbers.corporate),
    ("card", numbers.card),
])
def test_every_valid_number_is_confirmed(kind, make):
    rng = random.Random(7)
    for _ in range(500):
        n = make(rng)
        assert hits(f"번호 {n} 입니다") == [(kind, n, "confirmed")]


@pytest.mark.parametrize("kinds, make", [
    ({"rrn"}, lambda r: numbers.resident(r, r.choice("1234"), valid=False)),
    ({"frn"}, lambda r: numbers.resident(r, r.choice("5678"), valid=False)),
    ({"brn"}, lambda r: numbers.business(r, valid=False)),
    ({"crn"}, lambda r: numbers.corporate(r, valid=False)),
    ({"card"}, lambda r: numbers.card(r, valid=False)),
])
def test_a_wrong_check_digit_is_still_reported(kinds, make):
    rng = random.Random(8)
    for _ in range(500):
        n = make(rng)
        assert [(m.text, m.level) for m in find(n, kinds)] == [(n, "pattern")]


# --- Shared shapes ----------------------------------------------------------------------

def test_label_decides_between_a_person_and_a_company():
    # 110111 is the Seoul registry's company prefix and also 2011-01-11.
    n = "110111-1234567"
    assert kinds_of(f"법인등록번호: {n}") == ["crn"]
    assert kinds_of(f"주민등록번호: {n}") == ["rrn"]


def test_open_case_counts_as_a_person():
    assert hits("110111-1234567") == [("rrn", "110111-1234567", "pattern")]


@pytest.mark.parametrize("kind, make", [
    ("rrn", lambda r: numbers.resident(r, "1", valid=False)),
    ("crn", lambda r: numbers.corporate(r, office="1101", valid=False))])
def test_the_other_kind_never_hides_the_one_asked_for(kind, make):
    for seed in range(1000):
        n = make(random.Random(seed))
        assert [m.text for m in find(n, [kind])] == [n]


def test_crn_with_an_impossible_date():
    assert hits("131311-1234567") == [("crn", "131311-1234567", "pattern")]


@pytest.mark.parametrize("label", [
    "주민등록번호", "주 민 등 록 번 호", "주민등록번호(본인)", "주민번호 :", "주민등록번호 |",
    "주민등록번호\n", "주민등록번호는", "RRN:", "Resident registration number:"])
def test_labels(label):
    assert hits(f"{label} 901301-1234567") == [("rrn", "901301-1234567", "confirmed")]


def test_thirteen_digits_in_a_row_need_a_label_or_a_check_digit():
    valid = numbers.resident(random.Random(3), "1").replace("-", "")
    wrong = numbers.resident(random.Random(3), "1", valid=False).replace("-", "")
    assert kinds_of(valid) == ["rrn"]
    assert kinds_of(wrong) == []
    assert kinds_of(f"주민등록번호 {wrong}") == ["rrn"]


# --- Kinds without a check digit --------------------------------------------------------

@pytest.mark.parametrize("text, number", [
    ("입금계좌: 국민은행 123456-04-123456", "123456-04-123456"),
    ("계좌번호 110-123-456789 (예금주 홍길동)", "110-123-456789"),
    ("계좌번호(원화) | 신한 | 110-123-456789", "110-123-456789"),
    ("농협은행 301-1234-5678-91", "301-1234-5678-91"),
    ("Account number: 110123456789", "110123456789")])
def test_account(text, number):
    assert hits(text) == [("account", number, "label")]


@pytest.mark.parametrize("text", [
    "110-123-456789", "국민은행 02-2073-7114", "국민은행 1588-9999",
    "국민은행 1000000000원", "계좌 관련 문의 02-123-4567"])
def test_not_an_account(text):
    assert "account" not in kinds_of(text)
    assert find(text) == []


@pytest.mark.parametrize("number", [
    "010-1234-5678", "01012345678", "010.1234.5678", "02-123-4567", "031-123-4567",
    "(02) 2123-4567", "02)2123-4567", "070-4123-4567", "+82 10-1234-5678", "+82-2-2123-4567"])
def test_phone(number):
    assert hits(f"담당자 {number} 로") == [("phone", number, "pattern")]
    assert hits(f"연락처: {number}") == [("phone", number, "confirmed")]


def test_email_next_to_korean():
    assert hits("메일은kim.lee@example.co.kr입니다") == [("email", "kim.lee@example.co.kr", "confirmed")]


def test_passport_needs_a_label():
    assert kinds_of("M12345678") == []
    assert hits("여권번호 M12345678") == [("passport", "M12345678", "confirmed")]
    assert hits("Passport No. M123A4567") == [("passport", "M123A4567", "confirmed")]


def test_license():
    assert hits("11-20-123456-78") == [("license", "11-20-123456-78", "pattern")]
    assert hits("운전면허번호: 11-20-123456-78") == [("license", "11-20-123456-78", "confirmed")]


def test_secret():
    # Put together here so that secret scanners do not report this file.
    for key in ("sk-" + "a1B2" * 8, "AKIA" + "ABCD1234" * 2, "ghp_" + "a1B2" * 9):
        assert hits(f"key={key}") == [("secret", key, "pattern")]
    block = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIabc+/=\n-----END RSA PRIVATE KEY-----"
    assert hits(f"x\n{block}\ny") == [("secret", block, "pattern")]
    cut = "-----BEGIN " + "PRIVATE KEY-----\nMIIabc+/="
    assert hits(cut) == [("secret", cut, "pattern")]


# --- What business documents are full of ------------------------------------------------

@pytest.mark.parametrize("text", [
    "금 132,000,000원 (부가세 포함)", "1,284,330", "132000000", "2027-01-04", "2027.01.04",
    "2027-01-04 ~ 2027-06-30", "20270104", "문서번호 HB-2027-0015", "제2027-0015호",
    "INV123-45-67890", "ISBN 978-89-1234-567-8", "8801234567893", "1700000000000",
    "192.168.100.100", "2024 2025 2026 2027", "1000 2000 3000 4000", "KS X 1001:2004",
    "우편번호 06234", "1588-1234", "3.141592653589793", "12-34-56"])
def test_not_reported(text):
    assert hits(text) == []


# --- Folding and offsets ----------------------------------------------------------------

@pytest.mark.parametrize("written", [
    "９００１０１－１２３４５６７", "900101–1234567", "900101 - 1234567", "900101-​1234567",
    "900101 - 1234567"])
def test_other_spellings_and_offsets(written):
    text = f"㈜한빛 주민등록번호：{written}입니다"
    (m,) = find(text)
    assert (m.kind, m.text) == ("rrn", written)
    assert text[m.start:m.end] == written


def test_matches_are_ordered_and_do_not_overlap():
    text = "주민등록번호 900101-1234567, 사업자 124-81-00998, 카드 4111-1111-1111-1111"
    found = find(text)
    assert [m.kind for m in found] == ["rrn", "brn", "card"]
    assert all(a.end <= b.start for a, b in zip(found, found[1:], strict=False))


def test_repr_does_not_show_the_number():
    assert "900101" not in repr(find("주민등록번호 900101-1234567"))


def test_unknown_kind():
    with pytest.raises(ValueError, match="unknown kind.*ssn.*use rrn"):
        find("x", ["ssn"])
    with pytest.raises(TypeError):
        find("x", "rrn")


@pytest.mark.parametrize("unit", [
    "1", "1-", "a", "a.", "a@a.", "eyJ", "sk-", "가", "은행 ", "계좌 ", "주 민 ", " ", "|", "​",
    "900101-1234567 ", "-----BEGIN " + "PRIVATE KEY-----\n", "[RRN#1"])
def test_hostile_text_stays_fast(unit):
    text = unit * (200_000 // len(unit))
    started = time.perf_counter()
    find(text, KINDS)
    assert time.perf_counter() - started < 5
