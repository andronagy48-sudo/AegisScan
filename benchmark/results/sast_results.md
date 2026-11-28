# AegisScan SAST & Secrets Benchmark Results

- **Generated:** 2026-11-28T16:30:39Z
- **Corpus:** 61 files (48 Python, 13 JavaScript/TypeScript)

## Overall Accuracy

| Tool | Scope | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AegisScan | All (Python + JS/TS) | 61 | 31 | 3 | 7 | 91.2% | 81.6% | 86.1% |
| AegisScan | Python only | 48 | 24 | 2 | 7 | 92.3% | 77.4% | 84.2% |
| Bandit (1.9.4) | Python only | 48 | 26 | 17 | 5 | 60.5% | 83.9% | 70.3% |

## AegisScan Per-CWE Breakdown (All Files)

| CWE | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CWE-295 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-327 | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-330 | 0 | 0 | 2 | 0.0% | 0.0% | 0.0% |
| CWE-377 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-489 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-502 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-78 | 6 | 1 | 1 | 85.7% | 85.7% | 85.7% |
| CWE-79 | 3 | 1 | 0 | 75.0% | 100.0% | 85.7% |
| CWE-798 | 3 | 0 | 1 | 100.0% | 75.0% | 85.7% |
| CWE-89 | 5 | 1 | 2 | 83.3% | 71.4% | 76.9% |
| CWE-95 | 4 | 0 | 1 | 100.0% | 80.0% | 88.9% |

## AegisScan Misses (False Negatives)

| File | Expected CWE | Missed |
| --- | --- | ---: |
| `py_cmdi_hard_aliased_import.py` | CWE-78 | 1 |
| `py_eval_hard_builtin_alias.py` | CWE-95 | 1 |
| `py_random_reset_code_insecure.py` | CWE-330 | 1 |
| `py_random_token_insecure.py` | CWE-330 | 1 |
| `py_secret_hard_split_concat.py` | CWE-798 | 1 |
| `py_sqli_hard_dict_taint.py` | CWE-89 | 1 |
| `py_sqli_hard_interprocedural.py` | CWE-89 | 1 |

## AegisScan False Positives

| File | Reported CWE | Rule | Line | Snippet |
| --- | --- | --- | ---: | --- |
| `js_xss_hard_dompurify_safe.js` | CWE-79 | AEGIS-SAST-101 | 3 | `el.innerHTML = DOMPurify.sanitize(userHtml);` |
| `py_cmdi_hard_shlex_quote_safe.py` | CWE-78 | AEGIS-SAST-003 | 8 | `subprocess.run(f"echo {shlex.quote(message)}", shell=True, check=True)` |
| `py_sqli_hard_sanitizer_safe.py` | CWE-89 | AEGIS-SAST-006 | 12 | `cur.execute(f"SELECT id, username FROM users ORDER BY {sort_col}")` |
