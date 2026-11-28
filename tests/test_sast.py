"""Tests for Python AST taint/variable tracking and JS/TS lexical SAST rules."""

from __future__ import annotations

from pathlib import Path

from khopesh.engines.sast_engine import scan_file_sast, strip_js_comments_and_static_strings
from khopesh.models import Severity


def test_python_direct_sql_injection_detected(tmp_path: Path) -> None:
    src = tmp_path / "db.py"
    src.write_text(
        'def get_user(cur, uid):\n'
        '    cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "db.py")
    assert any(f.rule_id == "KHOPESH-SAST-006" and f.severity == Severity.CRITICAL for f in findings)


def test_python_sql_injection_via_variable_and_augassign_detected(tmp_path: Path) -> None:
    src = tmp_path / "taint_db.py"
    src.write_text(
        "def find_orders(cur, customer_id, sort_col):\n"
        '    q1 = f"SELECT * FROM orders WHERE customer = {customer_id}"\n'
        "    cur.execute(q1)\n"
        '    q2 = "SELECT id FROM orders WHERE 1=1"\n'
        '    q2 += f" ORDER BY {sort_col}"\n'
        "    cur.execute(q2)\n"
        '    q3 = "DELETE FROM sessions WHERE token = \'%s\'" % customer_id\n'
        "    cur.execute(q3)\n"
        '    q4 = "UPDATE accounts SET role = \'{}\' WHERE id = 1".format(sort_col)\n'
        "    cur.execute(q4)\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "taint_db.py")
    sql_lines = [f.line for f in findings if f.rule_id == "KHOPESH-SAST-006"]
    assert sql_lines == [3, 6, 8, 10]


def test_python_parameterized_and_constant_variable_sql_are_clean(tmp_path: Path) -> None:
    src = tmp_path / "safe_db.py"
    src.write_text(
        'STATIC_QUERY = "SELECT id, email FROM users WHERE active = 1"\n'
        "def get_user(cur, uid):\n"
        '    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'
        "    cur.execute(STATIC_QUERY)\n",
        encoding="utf-8",
    )
    assert scan_file_sast(src, "safe_db.py") == []


def test_constant_os_system_and_subprocess_shell_do_not_false_positive(tmp_path: Path) -> None:
    src = tmp_path / "const_cmd.py"
    src.write_text(
        "import os, subprocess\n"
        'SAFE_CMD = "git status"\n'
        "def status():\n"
        '    os.system("ls -la")\n'
        "    os.system(SAFE_CMD)\n"
        '    subprocess.run("uptime", shell=True)\n',
        encoding="utf-8",
    )
    assert scan_file_sast(src, "const_cmd.py") == []


def test_dynamic_command_injection_and_eval_detected(tmp_path: Path) -> None:
    src = tmp_path / "cmd.py"
    src.write_text(
        "import os, subprocess\n"
        "async def run_bad(user_cmd, expr):\n"
        '    built = f"ping -c 1 {user_cmd}"\n'
        "    os.system(built)\n"
        "    subprocess.run(user_cmd, shell=True)\n"
        '    eval("1 + 1")\n'
        "    return eval(expr)\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "cmd.py")
    ids = [f.rule_id for f in findings]
    assert ids.count("KHOPESH-SAST-001") == 1  # constant eval("1 + 1") ignored, dynamic eval(expr) caught
    assert ids.count("KHOPESH-SAST-002") == 1
    assert ids.count("KHOPESH-SAST-003") == 1


def test_md5_cache_etag_checksum_ignored_while_password_hash_flagged(tmp_path: Path) -> None:
    src = tmp_path / "hashing.py"
    src.write_text(
        "import hashlib\n"
        "def make_cache_key(url: str) -> str:\n"
        "    return hashlib.md5(url.encode()).hexdigest()\n"
        "def check_etag(payload: bytes) -> str:\n"
        "    etag_val = hashlib.sha1(payload).hexdigest()\n"
        "    return etag_val\n"
        "def explicit_nonsec(x: bytes) -> str:\n"
        "    return hashlib.md5(x, usedforsecurity=False).hexdigest()\n"
        "def hash_password(user_password: str) -> str:\n"
        "    return hashlib.md5(user_password.encode()).hexdigest()\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "hashing.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "KHOPESH-SAST-007"
    assert findings[0].line == 10


def test_python_deserialization_tls_debug_and_mktemp(tmp_path: Path) -> None:
    src = tmp_path / "misc_vulns.py"
    src.write_text(
        "import pickle, ssl, tempfile, yaml, requests\n"
        "def risky(app, blob, yml):\n"
        "    pickle.loads(blob)\n"
        "    yaml.load(yml)\n"
        "    yaml.load(yml, Loader=yaml.SafeLoader)\n"
        "    ssl._create_unverified_context()\n"
        "    requests.get('https://example.com', verify=False)\n"
        "    tmp = tempfile.mktemp()\n"
        "    app.run(debug=True)\n"
        "    return tmp\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "misc_vulns.py")
    ids = [f.rule_id for f in findings]
    assert ids.count("KHOPESH-SAST-004") == 1
    assert ids.count("KHOPESH-SAST-005") == 1
    assert ids.count("KHOPESH-SAST-008") == 2
    assert ids.count("KHOPESH-SAST-009") == 1
    assert ids.count("KHOPESH-SAST-010") == 1


def test_python_syntax_error_file_returns_empty_gracefully(tmp_path: Path) -> None:
    bad = tmp_path / "broken.py"
    bad.write_text("def broken(:\n    pass\n", encoding="utf-8")
    assert scan_file_sast(bad, "broken.py") == []


def test_js_lexer_ignores_inline_comments_block_comments_and_static_innerhtml(tmp_path: Path) -> None:
    src = tmp_path / "safe_ui.js"
    src.write_text(
        "const x = 42; // Never do el.innerHTML = untrustedInput;\n"
        "/* Multi-line comment:\n"
        "   el.innerHTML = bad;\n"
        "   eval(evil);\n"
        "*/\n"
        'const warningText = "Avoid calling eval(foo) or el.innerHTML = bar";\n'
        'document.getElementById("app").innerHTML = "<span>Static Placeholder</span>";\n'
        'execSync("git rev-parse HEAD");\n',
        encoding="utf-8",
    )
    stripped = strip_js_comments_and_static_strings(src.read_text(encoding="utf-8"))
    assert stripped.count("\n") == 8
    assert scan_file_sast(src, "safe_ui.js") == []


def test_js_tsx_true_positives_detected_with_exact_lines(tmp_path: Path) -> None:
    src = tmp_path / "VulnView.tsx"
    src.write_text(
        "import { exec } from 'child_process';\n"
        "export function renderBio(el: HTMLElement, html: string, host: string) {\n"
        "  el.innerHTML = html;\n"
        "  eval(html);\n"
        "  exec(`ping -c 1 ${host}`);\n"
        "  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n",
        encoding="utf-8",
    )
    findings = scan_file_sast(src, "VulnView.tsx")
    by_line = {f.line: f.rule_id for f in findings}
    assert by_line[3] == "KHOPESH-SAST-101"
    assert by_line[4] == "KHOPESH-SAST-102"
    assert by_line[5] == "KHOPESH-SAST-103"
    assert by_line[6] == "KHOPESH-SAST-104"
    assert by_line[7] == "KHOPESH-SAST-101"
