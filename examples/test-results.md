# Test results (actual run, 2026-12-07)

Command: `python3 tests/run_tests.py`

```
vulnerable app: 15 findings {'critical': 4, 'high': 9, 'medium': 2, 'low': 0}
clean app:      0 findings
expected findings checked: 15
ALL TESTS PASSED
```

History: the first run failed 2 checks. (1) `dbPassword = "..."` was not detected because the regex required a word boundary before "password"; fixed. (2) The leak check was too strict, but reviewing it exposed a real risk: code lines shown as evidence could contain a secret. A redaction step was added and the test now searches the whole output for the fake secret values.

Limits: fixtures are synthetic and written by the same author as the checks. This shows the checks work on the patterns they target; it does not measure real-world detection rate or false-alarm rate on large real apps.
