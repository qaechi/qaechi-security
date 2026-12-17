# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

import copy
import pickle

import pytest

from qaechi.security import KINDS, Pseudonymizer, find, mask

TEXT = ("성명 홍길동 주민등록번호 900101-1234567\n사업자등록번호 124-81-00998\n"
        "담당자 010-1234-5678, hong@example.com\n계좌번호 국민은행 123456-04-123456")


@pytest.mark.parametrize("text, covered", [
    ("주민등록번호 900101-1234567", "주민등록번호 900101-1******"),
    ("124-81-00998", "124-81-*****"),
    ("법인등록번호 130111-0006246", "법인등록번호 130111-*******"),
    ("4111-1111-1111-1111", "4111-****-****-****"),
    ("010-1234-5678", "010-****-****"),
    ("hong@example.com", "h***@example.com"),
    ("여권번호 M12345678", "여권번호 M********"),
    ("계좌번호 110-123-456789", "계좌번호 110-***-******")])
def test_mask(text, covered):
    assert mask(text, KINDS) == covered
    assert len(covered) == len(text)


def test_mask_leaves_contacts_by_default():
    assert "010-1234-5678, hong@example.com" in mask(TEXT)
    assert "1234567" not in mask(TEXT)


def test_mask_secret_keeps_nothing():
    assert mask("key sk-" + "a1B2" * 8) == "key **-" + "*" * 32


def test_round_trip():
    table = Pseudonymizer(KINDS)
    masked = table.mask(TEXT)
    assert find(masked, KINDS) == []
    assert "주민등록번호 [RRN#1]" in masked and "사업자등록번호 [BRN#1]" in masked
    assert table.restore(masked) == TEXT
    assert table.restore("[BRN#1]") == "124-81-00998"
    assert table.counts == {"rrn": 1, "brn": 1, "phone": 1, "email": 1, "account": 1}


def test_same_spelling_same_placeholder_across_calls():
    table = Pseudonymizer()
    assert table.mask("주민번호 900101-1234567") == "주민번호 [RRN#1]"
    assert table.mask("주민번호 900101-1234567, 주민번호 910101-1234567") == (
        "주민번호 [RRN#1], 주민번호 [RRN#2]")
    # Another spelling keeps its own entry: restoring must give back the page's own text.
    assert table.mask("주민번호 9001011234567") == "주민번호 [RRN#3]"


def test_a_known_number_is_replaced_without_its_label():
    table = Pseudonymizer()
    assert table.mask("110-123-456789") == "110-123-456789"
    table.mask("계좌번호 110-123-456789")
    assert table.mask("- account: 110-123-456789 (입금)") == "- account: [ACCOUNT#1] (입금)"
    # Written without hyphens it is still that number, and comes back as it was written.
    masked = table.mask("110123456789원이 아님")
    assert masked == "[ACCOUNT#2]원이 아님"
    assert table.restore(masked) == "110123456789원이 아님"
    assert table.mask("9110123456789") == "9110123456789"


def test_one_way_gives_one_placeholder_per_number():
    table = Pseudonymizer()
    text = "계좌번호 110-123-456789 (quote: 110123456789)"
    assert table.mask(text, one_way=True) == "계좌번호 [ACCOUNT#1] (quote: 110123456789)"
    assert table.mask(text, one_way=True) == "계좌번호 [ACCOUNT#1] (quote: [ACCOUNT#1])"


@pytest.mark.parametrize("answer", [
    "[RRN 1]", "[RRN1]", "RRN#1", "[rrn#1]", "[RRN#1", "[ RRN#1 ]", "[RRN#2]", "[BRN#1]",
    "번호는 [RRN#1]과 [RRN#9]"])
def test_changed_or_invented_placeholder(answer):
    table = Pseudonymizer()
    table.mask("주민번호 900101-1234567")
    assert table.restore(answer) is None


def test_answer_without_placeholders():
    assert Pseudonymizer().restore("132000000") == "132000000"


def test_document_that_already_has_placeholders():
    text = "양식 예시 [RRN#1], card#2. 주민번호 900101-1234567"
    table = Pseudonymizer()
    masked = table.mask(text)
    assert masked == "양식 예시 [TEXT#1], [TEXT#2]. 주민번호 [RRN#1]"
    assert table.restore(masked) == text
    assert table.counts == {"rrn": 1}


def test_table_does_not_leak():
    table = Pseudonymizer()
    table.mask("주민번호 900101-1234567")
    assert repr(table) == "Pseudonymizer(counts={'rrn': 1})"
    for leak in (pickle.dumps, copy.copy):
        with pytest.raises(TypeError, match="cannot be pickled"):
            leak(table)
