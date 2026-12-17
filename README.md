# qaechi-security

Finds ID numbers, card numbers and secrets in Korean and English document text. Cover them before
you store the text, or swap them for placeholders before a model call and put them back in the
answer. Pure Python, no dependencies, no network calls.

[한국어](README.ko.md) | [How the qaechi modules fit together](https://qaechi.github.io/modules/)

```bash
pip install qaechi-security
```

## What it does not catch

Read this first. A clean result is not proof that a text holds no personal data.

- Names, addresses and birth dates
- Numbers inside images, and numbers split across two lines
- Account and passport numbers without a label or a bank name in front of them
- ID numbers of countries other than Korea

## Keep numbers away from a model

```python
from qaechi.security import Pseudonymizer

table = Pseudonymizer()                       # one per job
prompt = table.mask("사업자등록번호 124-81-00998")   # 사업자등록번호 [BRN#1]
answer = ask_model(prompt)                    # "[BRN#1]"
value = table.restore(answer)                 # "124-81-00998"
```

The model still sees which number sits next to which label, so it can fill a field that asks for
the number. `restore()` returns `None` when the answer holds a placeholder that was changed or made
up (`[BRN 1]`, `[BRN#7]`); treat that answer as missing. The table lives in memory only and refuses
to be pickled.

Account and passport numbers are recognized by the label in front of them. Once the table has seen
one, `mask()` replaces it everywhere, with or without the label. Pass every part of a document
through `mask()` once before the pass whose result you send, so that mentions before the labeled one
are covered too.

## Cover numbers before storing

```python
from qaechi.security import mask

mask("주민등록번호 900101-1234567")   # 주민등록번호 900101-1******
```

The length stays the same, so offsets into the text stay valid. The first digits stay readable: for
a resident registration number that is the birth date and the digit for sex. This cannot be undone.

## Find

```python
from qaechi.security import find

for m in find("사업자등록번호 124-81-00998"):
    print(m.kind, m.start, m.end, m.level)   # brn 8 20 confirmed
```

| Kind | What | Check |
|---|---|---|
| `rrn` | Resident registration number | Date, check digit |
| `frn` | Foreigner registration number | Date, check digit |
| `brn` | Business registration number | Check digit |
| `crn` | Corporate registration number | Check digit |
| `card` | Payment card number | Luhn |
| `account` | Bank account number | Label or bank name in front |
| `passport` | Korean passport number | Label in front |
| `license` | Korean driver's license number | Shape |
| `secret` | API keys, tokens, private keys | Shape |
| `phone` | Korean phone number | Shape |
| `email` | Email address | Shape |

`phone` and `email` are off unless you name them, because the contact person is often a field to
extract: `find(text, kinds=["phone", "email"])`. `KINDS` holds all of them, `DEFAULT_KINDS` the
default. All three entry points take `kinds`.

| Level | Meaning |
|---|---|
| `confirmed` | The check digit is right, or a label in front names the number |
| `pattern` | Only the shape fits |
| `label` | No fixed shape; taken for this kind because of the label in front |

A wrong check digit lowers the level and does not drop the number: resident numbers issued since
October 2020 no longer carry one.

A corporate registration number can have the same shape as a resident registration number. The label
decides first, then the check digit. If both leave it open, it is reported as `rrn`.

## License

Apache-2.0. See [LICENSE](LICENSE).
