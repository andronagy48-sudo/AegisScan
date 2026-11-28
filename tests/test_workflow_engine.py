"""Unit tests for the GitHub Actions workflow supply-chain audit engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from khopesh.engines.workflow_engine import is_workflow_file, scan_file_workflow
from khopesh.models import EngineCategory, Finding, Severity

PINNED_SHA = "a5ac7e51b41094c92402da3b24376905380afc29"
DOCKER_DIGEST = "sha256:" + "a" * 64


def _scan(tmp_path: Path, content: str, rel_path: str = ".github/workflows/test.yml") -> list[Finding]:
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return scan_file_workflow(target, rel_path)


# ---------------------------------------------------------------------------
# Path detection & unreadable/non-workflow handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (".github/workflows/ci.yml", True),
        (".github/workflows/deploy.yaml", True),
        ("repo/sub/.github/workflows/release.yml", True),
        (r"repo\.github\workflows\build.YAML", True),
        ("action.yml", True),
        ("action.yaml", True),
        (".github/actions/custom/action.yml", True),
        (r"packages\my-action\action.yaml", True),
        ("docker-compose.yml", False),
        (".github/dependabot.yml", False),
        (".github/workflows/nested/ci.yml", False),
        (".github/workflows/README.md", False),
        (".github/workflows/.yml", False),
        ("", False),
    ],
)
def test_is_workflow_file(path: str, expected: bool) -> None:
    assert is_workflow_file(path) is expected


def test_scan_non_workflow_or_missing_file_returns_empty(tmp_path: Path) -> None:
    other = tmp_path / "config.yml"
    other.write_text("permissions: write-all\n", encoding="utf-8")
    assert scan_file_workflow(other, "config.yml") == []

    missing = tmp_path / ".github" / "workflows" / "missing.yml"
    assert scan_file_workflow(missing, ".github/workflows/missing.yml") == []


# ---------------------------------------------------------------------------
# KHOPESH-GHA-001: Privileged checkout of untrusted PR code
# ---------------------------------------------------------------------------


def test_gha_001_pull_request_target_untrusted_checkout(tmp_path: Path) -> None:
    wf = (
        "name: PR Target\n"
        "on: pull_request_target\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{PINNED_SHA}\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "          persist-credentials: false\n"
    )
    findings = _scan(tmp_path, wf)
    gha001 = [f for f in findings if f.rule_id == "KHOPESH-GHA-001"]
    assert len(gha001) == 1
    assert gha001[0].severity == Severity.CRITICAL
    assert gha001[0].category == EngineCategory.CICD
    assert gha001[0].cwe == "CWE-829"
    assert gha001[0].owasp == "CICD-SEC-4: Poisoned Pipeline Execution"
    assert gha001[0].line == 11
    assert "github.event.pull_request.head.sha" in gha001[0].snippet


def test_gha_001_workflow_run_and_head_ref_variants(tmp_path: Path) -> None:
    wf = (
        "on: [push, workflow_run]\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  post:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{PINNED_SHA}\n"
        "        with:\n"
        "          ref: ${{ github.event.workflow_run.head_branch }}\n"
        "          persist-credentials: false\n"
        f"      - uses: actions/checkout@{PINNED_SHA}\n"
        "        with:\n"
        "          ref: ${{ github.head_ref }}\n"
        "          persist-credentials: false\n"
    )
    findings = _scan(tmp_path, wf)
    gha001 = [f for f in findings if f.rule_id == "KHOPESH-GHA-001"]
    assert [f.line for f in gha001] == [9, 13]


def test_gha_001_negative_unprivileged_pull_request(tmp_path: Path) -> None:
    wf = (
        "on:\n"
        "  pull_request:\n"
        "    branches: [main]\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{PINNED_SHA}\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
    )
    findings = _scan(tmp_path, wf)
    assert not any(f.rule_id == "KHOPESH-GHA-001" for f in findings)


# ---------------------------------------------------------------------------
# KHOPESH-GHA-002: Script injection in run / actions/github-script
# ---------------------------------------------------------------------------


def test_gha_002_block_scalar_and_inline_run_injection(tmp_path: Path) -> None:
    wf = (
        "on: issues\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  triage:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Inline injection\n"
        '        run: echo "${{ github.event.issue.title }}"\n'
        "      - name: Block injection\n"
        "        run: |\n"
        '          echo "safe line"\n'
        '          echo "${{ github.event.comment.body }}"\n'
        '          echo "${{ github.event.commits[0].message }}"\n'
        '          echo "${{ github.event.pages.*.page_name }}"\n'
        "      - name: Folded block injection\n"
        "        run: >-\n"
        '          echo "${{ github.event.pull_request.head.ref }}"\n'
    )
    findings = _scan(tmp_path, wf)
    gha002 = [f for f in findings if f.rule_id == "KHOPESH-GHA-002"]
    assert [f.line for f in gha002] == [8, 12, 13, 14, 17]
    assert all(f.severity == Severity.HIGH and f.confidence == "HIGH" for f in gha002)
    assert all(f.cwe == "CWE-94" for f in gha002)
    assert all("env:" in f.remediation for f in gha002)


def test_gha_002_github_script_injection(tmp_path: Path) -> None:
    wf = (
        "on: pull_request\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  comment:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/github-script@{PINNED_SHA}\n"
        "        with:\n"
        "          script: |\n"
        '            const title = "${{ github.event.pull_request.title }}";\n'
        "            console.log(title);\n"
    )
    findings = _scan(tmp_path, wf)
    gha002 = [f for f in findings if f.rule_id == "KHOPESH-GHA-002"]
    assert len(gha002) == 1
    assert gha002[0].line == 10
    assert gha002[0].severity == Severity.HIGH


def test_gha_002_inputs_medium_and_dedup_on_same_line(tmp_path: Path) -> None:
    wf = (
        "on: workflow_dispatch\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  run:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        '      - run: echo "${{ github.event.inputs.tag }}"\n'
        '      - run: echo "${{ inputs.env }}"\n'
        '      - run: echo "${{ github.event.issue.title }} ${{ inputs.env }}"\n'
    )
    findings = _scan(tmp_path, wf)
    gha002 = [f for f in findings if f.rule_id == "KHOPESH-GHA-002"]
    assert len(gha002) == 3
    assert gha002[0].line == 7 and gha002[0].severity == Severity.MEDIUM and gha002[0].confidence == "MEDIUM"
    assert gha002[1].line == 8 and gha002[1].severity == Severity.MEDIUM and gha002[1].confidence == "MEDIUM"
    assert gha002[2].line == 9 and gha002[2].severity == Severity.HIGH and gha002[2].confidence == "HIGH"


def test_gha_002_false_positive_discipline(tmp_path: Path) -> None:
    wf = (
        "on: pull_request\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  safe:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Process ${{ github.event.pull_request.title }}\n"
        "        if: ${{ github.event.pull_request.body != '' }}\n"
        "        env:\n"
        "          PR_TITLE: ${{ github.event.pull_request.title }}\n"
        "          PR_BODY: ${{ github.event.pull_request.body }}\n"
        "        run: |\n"
        '          echo "$PR_TITLE"\n'
        '          echo "${{ github.sha }}"\n'
        '          echo "${{ github.ref }}"\n'
        '          echo "${{ matrix.python }}"\n'
        '          echo "${{ secrets.MY_SECRET }}"\n'
        '          echo "${{ steps.build.outputs.version }}"\n'
        '          echo "${{ env.PR_TITLE }}"\n'
        '          echo "${{ github.event.pull_request.number }}"\n'
        '          echo "${{ github.repository }}"\n'
        f"      - uses: some-org/comment-action@{PINNED_SHA}\n"
        "        with:\n"
        "          body: ${{ github.event.issue.body }}\n"
        "          script: |\n"
        '            echo "${{ github.event.issue.title }}"\n'
    )
    findings = _scan(tmp_path, wf)
    assert not any(f.rule_id == "KHOPESH-GHA-002" for f in findings)


# ---------------------------------------------------------------------------
# KHOPESH-GHA-003: Unpinned actions, reusable workflows, and docker://
# ---------------------------------------------------------------------------


def test_gha_003_pinning_severities_and_exemptions(tmp_path: Path) -> None:
    wf = (
        "on: push\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  reusable:\n"
        "    uses: third-org/shared/.github/workflows/build.yml@main\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: github/codeql-action/init@v3\n"
        "      - uses: some-vendor/tool@v1.2.3\n"
        f"      - uses: actions/setup-python@{PINNED_SHA} # v5\n"
        "      - uses: ./local/action\n"
        "      - uses: docker://alpine:3.19\n"
        f"      - uses: docker://ghcr.io/org/tool@{DOCKER_DIGEST}\n"
    )
    findings = _scan(tmp_path, wf)
    gha003 = [f for f in findings if f.rule_id == "KHOPESH-GHA-003"]
    assert [(f.line, f.severity) for f in gha003] == [
        (5, Severity.MEDIUM),
        (9, Severity.LOW),
        (10, Severity.LOW),
        (11, Severity.MEDIUM),
        (14, Severity.MEDIUM),
    ]
    assert all(f.cwe == "CWE-829" and f.owasp == "CICD-SEC-3: Dependency Chain Abuse" for f in gha003)


# ---------------------------------------------------------------------------
# KHOPESH-GHA-004: Permissions
# ---------------------------------------------------------------------------


def test_gha_004_missing_permissions_and_write_all(tmp_path: Path) -> None:
    wf_missing = (
        "on: push\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    f_missing = _scan(tmp_path, wf_missing)
    gha004_m = [f for f in f_missing if f.rule_id == "KHOPESH-GHA-004"]
    assert len(gha004_m) == 1
    assert gha004_m[0].severity == Severity.MEDIUM
    assert gha004_m[0].line == 1

    wf_write_all = (
        "on: push\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    f_wa = _scan(tmp_path, wf_write_all)
    gha004_wa = [f for f in f_wa if f.rule_id == "KHOPESH-GHA-004"]
    assert len(gha004_wa) == 1
    assert gha004_wa[0].severity == Severity.HIGH
    assert gha004_wa[0].line == 2
    assert gha004_wa[0].owasp == "CICD-SEC-5: Insufficient PBAC"


def test_action_yml_does_not_trigger_gha_004(tmp_path: Path) -> None:
    action_yml = (
        "name: My Composite Action\n"
        "runs:\n"
        "  using: composite\n"
        "  steps:\n"
        f"    - uses: actions/checkout@{PINNED_SHA}\n"
        "    - run: echo hello\n"
        "      shell: bash\n"
    )
    findings = _scan(tmp_path, action_yml, rel_path="action.yml")
    assert findings == []


# ---------------------------------------------------------------------------
# KHOPESH-GHA-005: ACTIONS_ALLOW_UNSECURE_COMMANDS
# ---------------------------------------------------------------------------


def test_gha_005_unsecure_commands(tmp_path: Path) -> None:
    wf = (
        "on: push\n"
        "permissions: read-all\n"
        "env:\n"
        "  ACTIONS_ALLOW_UNSECURE_COMMANDS: 'true'\n"
        "  SAFE_FLAG: false\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        "      ACTIONS_ALLOW_UNSECURE_COMMANDS: false\n"
        "    steps:\n"
        "      - run: |\n"
        "          export ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n"
    )
    findings = _scan(tmp_path, wf)
    gha005 = [f for f in findings if f.rule_id == "KHOPESH-GHA-005"]
    assert [f.line for f in gha005] == [4, 13]
    assert all(f.severity == Severity.HIGH and f.cwe == "CWE-77" for f in gha005)


# ---------------------------------------------------------------------------
# KHOPESH-GHA-006: secrets: inherit
# ---------------------------------------------------------------------------


def test_gha_006_secrets_inherit(tmp_path: Path) -> None:
    wf = (
        "on: push\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  call-a:\n"
        f"    uses: org/repo/.github/workflows/a.yml@{PINNED_SHA}\n"
        "    secrets: inherit\n"
        "  call-b:\n"
        f"    uses: org/repo/.github/workflows/b.yml@{PINNED_SHA}\n"
        "    secrets:\n"
        "      token: ${{ secrets.MY_TOKEN }}\n"
    )
    findings = _scan(tmp_path, wf)
    gha006 = [f for f in findings if f.rule_id == "KHOPESH-GHA-006"]
    assert len(gha006) == 1
    assert gha006[0].line == 6
    assert gha006[0].severity == Severity.LOW
    assert gha006[0].cwe == "CWE-200"
    assert gha006[0].owasp == "CICD-SEC-5: Insufficient PBAC"


# ---------------------------------------------------------------------------
# KHOPESH-GHA-007: persist-credentials in privileged trigger
# ---------------------------------------------------------------------------


def test_gha_007_persist_credentials(tmp_path: Path) -> None:
    wf = (
        "on:\n"
        "  pull_request_target:\n"
        "    types: [opened]\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  a:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{PINNED_SHA}\n"
        f"      - uses: actions/checkout@{PINNED_SHA}\n"
        "        with:\n"
        "          persist-credentials: false\n"
        f"      - uses: actions/checkout@{PINNED_SHA}\n"
        "        with:\n"
        "          persist-credentials: true\n"
    )
    findings = _scan(tmp_path, wf)
    gha007 = [f for f in findings if f.rule_id == "KHOPESH-GHA-007"]
    assert [f.line for f in gha007] == [9, 13]
    assert all(f.severity == Severity.MEDIUM and f.cwe == "CWE-522" for f in gha007)


# ---------------------------------------------------------------------------
# KHOPESH-GHA-008: self-hosted runner on PR triggers
# ---------------------------------------------------------------------------


def test_gha_008_self_hosted_on_pr_forms(tmp_path: Path) -> None:
    wf = (
        "'on':\n"
        "  - push\n"
        "  - pull_request\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  scalar:\n"
        "    runs-on: self-hosted\n"
        "    steps:\n"
        "      - run: echo ok\n"
        "  flow:\n"
        "    runs-on: [self-hosted, linux, x64]\n"
        "    steps:\n"
        "      - run: echo ok\n"
        "  block:\n"
        "    runs-on:\n"
        "      - self-hosted\n"
        "      - linux\n"
        "    steps:\n"
        "      - run: echo ok\n"
        "  mapping:\n"
        "    runs-on:\n"
        "      group: internal\n"
        "      labels: [self-hosted, gpu]\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    findings = _scan(tmp_path, wf)
    gha008 = [f for f in findings if f.rule_id == "KHOPESH-GHA-008"]
    assert [f.line for f in gha008] == [7, 11, 16, 23]
    assert all(f.severity == Severity.HIGH and f.cwe == "CWE-284" for f in gha008)


def test_gha_008_negative_push_only(tmp_path: Path) -> None:
    wf = (
        "on: [push]\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  deploy:\n"
        "    runs-on: self-hosted\n"
        "    steps:\n"
        "      - run: echo deploy\n"
    )
    findings = _scan(tmp_path, wf)
    assert not any(f.rule_id == "KHOPESH-GHA-008" for f in findings)


# ---------------------------------------------------------------------------
# Comments, quoted '#', safe workflow, and repo's own CI workflow
# ---------------------------------------------------------------------------


def test_comment_handling_and_quoted_hash(tmp_path: Path) -> None:
    wf = (
        "# permissions: write-all\n"
        "on: push\n"
        "permissions: read-all # explicit least privilege\n"
        "jobs:\n"
        "  check:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      # - uses: third/unpinned@v1\n"
        "      # - run: echo ${{ github.event.issue.title }}\n"
        f"      - uses: actions/checkout@{PINNED_SHA} # v4\n"
        '      - run: echo "color #ff0000" # ${{ github.event.issue.title }}\n'
        '      - run: echo "hash # ${{ github.event.issue.title }}"\n'
    )
    findings = _scan(tmp_path, wf)
    assert len(findings) == 1
    assert findings[0].rule_id == "KHOPESH-GHA-002"
    assert findings[0].line == 12


def test_safe_workflow_zero_findings(tmp_path: Path) -> None:
    wf = (
        "name: Hardened CI\n"
        "on:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  pull_request:\n"
        "    branches: [main]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{PINNED_SHA}\n"
        "        with:\n"
        "          persist-credentials: false\n"
        "      - name: Run tests\n"
        "        env:\n"
        "          PR_TITLE: ${{ github.event.pull_request.title }}\n"
        "        run: |\n"
        '          echo "Testing $PR_TITLE"\n'
        "          pytest -q\n"
    )
    assert _scan(tmp_path, wf) == []


def test_repo_ci_workflow_has_no_critical_or_high_findings() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    ci_path = repo_root / ".github" / "workflows" / "ci.yml"
    assert ci_path.exists()
    findings = scan_file_workflow(ci_path, ".github/workflows/ci.yml")
    severe = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    assert severe == []
