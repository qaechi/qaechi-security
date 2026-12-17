# qaechi-security

한국어와 영어 문서 글에서 식별번호, 카드번호, 비밀값을 찾습니다. 저장하기 전에 가리거나, 모델을 호출하기 전에
자리표시로 바꿨다가 답에서 원래 값으로 되돌립니다. 순수 Python이고 의존성과 네트워크 호출이 없습니다.

[English](README.md) | [모듈 구성](https://qaechi.github.io/ko/modules/)

```bash
pip install qaechi-security
```

## 찾지 못하는 것

먼저 확인하세요. 찾은 것이 없다고 해서 개인정보가 없는 글이라는 뜻은 아닙니다.

- 이름, 주소, 생년월일
- 이미지 속 번호, 두 줄에 나뉘어 적힌 번호
- 앞에 이름표나 은행 이름이 없는 계좌번호, 앞에 이름표가 없는 여권번호
- 한국 외 국가의 식별번호

## 모델에 번호를 보내지 않기

```python
from qaechi.security import Pseudonymizer

table = Pseudonymizer()                       # 작업마다 하나
prompt = table.mask("사업자등록번호 124-81-00998")   # 사업자등록번호 [BRN#1]
answer = ask_model(prompt)                    # "[BRN#1]"
value = table.restore(answer)                 # "124-81-00998"
```

어떤 번호가 어떤 이름표 옆에 있는지는 모델에 그대로 보이므로, 번호 자체를 요청한 필드도 채울 수 있습니다.
답에 바뀌었거나 지어낸 자리표시(`[BRN 1]`, `[BRN#7]`)가 있으면 `restore()`가 `None`을 돌려줍니다. 이때는 답이
없는 것으로 처리하세요. 표는 메모리에만 있고 pickle로 저장할 수 없습니다.

## 저장하기 전에 가리기

```python
from qaechi.security import mask

mask("주민등록번호 900101-1234567")   # 주민등록번호 900101-1******
```

길이가 바뀌지 않아 글 안의 위치 값은 그대로 유효합니다. 앞자리는 읽을 수 있게 남습니다. 주민등록번호라면 생년월일과
성별 자리입니다. 가린 값은 되돌릴 수 없습니다.

## 찾기

```python
from qaechi.security import find

for m in find("사업자등록번호 124-81-00998"):
    print(m.kind, m.start, m.end, m.level)   # brn 8 20 confirmed
```

| 종류 | 대상 | 확인 방법 |
|---|---|---|
| `rrn` | 주민등록번호 | 날짜, 검증 숫자 |
| `frn` | 외국인등록번호 | 날짜, 검증 숫자 |
| `brn` | 사업자등록번호 | 검증 숫자 |
| `crn` | 법인등록번호 | 검증 숫자 |
| `card` | 카드번호 | Luhn |
| `account` | 계좌번호 | 앞의 이름표나 은행 이름 |
| `passport` | 여권번호 | 앞의 이름표 |
| `license` | 운전면허번호 | 형식 |
| `secret` | API 키, 토큰, 개인 키 | 형식 |
| `phone` | 전화번호 | 형식 |
| `email` | 이메일 주소 | 형식 |

담당자 연락처는 추출 대상인 경우가 많아 `phone`과 `email`은 지정했을 때만 찾습니다:
`find(text, kinds=["phone", "email"])`. 전체 목록은 `KINDS`, 기본 목록은 `DEFAULT_KINDS`이고, 세 기능 모두
`kinds`를 받습니다.

| 수준 | 뜻 |
|---|---|
| `confirmed` | 검증 숫자가 맞거나, 앞의 이름표가 그 번호를 가리킴 |
| `pattern` | 형식만 맞음 |
| `label` | 정해진 형식이 없어 앞의 이름표로 판단함 |

검증 숫자가 틀리면 수준만 낮추고 결과에서 빼지 않습니다. 2020년 10월 이후 발급된 주민등록번호에는 검증 숫자가 없습니다.

법인등록번호와 주민등록번호는 형식이 같을 수 있습니다. 이름표로 먼저 판단하고, 없으면 검증 숫자로 판단합니다.
그래도 가릴 수 없으면 `rrn`으로 알립니다.

## 라이선스

Apache-2.0. [LICENSE](LICENSE)를 참고하세요.
