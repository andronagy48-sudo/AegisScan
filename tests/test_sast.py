"""Tests for the Python AST and JS/TS SAST engine."""

from pathlib import Path

from aegisscan.engines.sast_engine import scan_file_sast
from aegisscan.models import Severity


def test_python_sql_injection_detected(tmp_path: Path) -> None:
    src = tmp_path / "db.py"
    src.write_text(
        'def get_user(cur, uid):\n'
        '    cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "db.py")
    assert any(f.rule_id == "AEGIS-SAST-006" and f.severity == Severity.CRITICAL for f in findings)


def test_python_parameterized_sql_is_clean(tmp_path: Path) -> None:
    src = tmp_path / "safe_db.py"
    src.write_text(
        'def get_user(cur, uid):\n'
        '    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n',
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "safe_db.py")
    assert findings == []


def test_python_command_injection_and_eval(tmp_path: Path) -> None:
    src = tmp_path / "cmd.py"
    src.write_text(
        "import os, subprocess\n"
        "def run_bad(user_cmd, expr):\n"
        "    os.system(user_cmd)\n"
        "    subprocess.run(user_cmd, shell=True)\n"
        "    return eval(expr)\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "cmd.py")
    ids = {f.rule_id for f in findings}
    assert {"AEGIS-SAST-001", "AEGIS-SAST-002", "AEGIS-SAST-003"}.issubset(ids)


def test_python_unsafe_deserialization_and_yaml(tmp_path: Path) -> None:
    src = tmp_path / "deser.py"
    src.write_text(
        "import pickle, yaml\n"
        "def load_data(raw_bytes, raw_yml):\n"
        "    a = pickle.loads(raw_bytes)\n"
        "    b = yaml.load(raw_yml)\n"
        "    c = yaml.load(raw_yml, Loader=yaml.SafeLoader)\n"
        "    return a, b, c\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "deser.py")
    ids = [f.rule_id for f in findings]
    assert ids.count("AEGIS-SAST-004") == 1
    assert ids.count("AEGIS-SAST-005") == 1


def test_python_weak_crypto_and_tls_verify_false(tmp_path: Path) -> None:
    src = tmp_path / "crypto_net.py"
    src.write_text(
        "import hashlib, requests\n"
        "digest = hashlib.md5(b'secret').hexdigest()\n"
        "non_sec = hashlib.md5(b'cache', usedforsecurity=False).hexdigest()\n"
        "requests.get('https://example.com', verify=False)\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "crypto_net.py")
    ids = [f.rule_id for f in findings]
    assert ids.count("AEGIS-SAST-007") == 1
    assert ids.count("AEGIS-SAST-008") == 1


def test_js_tsx_sinks_detected(tmp_path: Path) -> None:
    src = tmp_path / "View.tsx"
    src.write_text(
        "export function Bio({ html }: { html: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "View.tsx")
    assert any(f.rule_id == "AEGIS-SAST-101" and f.cwe == "CWE-79" for f in findings)
