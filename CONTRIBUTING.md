# Contributing

Small, focused PRs get reviewed fastest. For a new kind of number, open an issue first with the
public rule it follows.

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install ".[dev]"
ruff check .
pytest
```

Install again after changing the code (`pip install --no-deps --force-reinstall .`): `qaechi` is a
namespace shared by several packages, so the tests run against the installed one.

- **No real numbers in tests or issues.** Generate them (`tests/numbers_kr.py`).
- A new pattern needs a test for what it finds and one for a business document it must leave alone.
- No dependencies and no network calls.
- PR titles follow [Conventional Commits](https://www.conventionalcommits.org/).
- Sign every commit (`git commit -s`). The sign-off certifies the
  [Developer Certificate of Origin](https://developercertificate.org/), and CI checks it.

Contributions are accepted under the [Apache-2.0](LICENSE) license.
