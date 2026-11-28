"""Normalized version parsing and range comparison for SemVer, PEP 440, OpenSSH, and OpenSSL."""

from __future__ import annotations

import re

VersionKey = tuple[int, int, int, int, int, int]

_DISTRO_SUFFIX_RE = re.compile(r"[\s+]|-(?:\d+)?(?:ubuntu|deb|el\d|centos|rhel|alpine|gentoo|arch)", re.IGNORECASE)
_CORE_NUMS_RE = re.compile(r"^(\d+(?:\.\d+)*)(.*)$")
_PORTABLE_PATCH_RE = re.compile(r"^[_.-]?p(\d+)\b", re.IGNORECASE)
_PRERELEASE_RE = re.compile(r"^[_.-]?(alpha|beta|rc|pre|dev)\.?(\d*)", re.IGNORECASE)
_SUBPATCH_LETTER_RE = re.compile(r"^([a-z])(?:\b|$)", re.IGNORECASE)


def parse_version_key(raw_version: str) -> VersionKey | None:
    """Parse a version string into a comparable 6-tuple `(maj, min, pat, rev, pre_rank, patch_sub)`.

    Examples:
      - `"9.7"`     -> `(9, 7, 0, 0, 0, 0)`
      - `"9.7p1"`   -> `(9, 7, 0, 0, 0, 1)`   (strictly `< (9, 8, 0, 0, 0, 0)`)
      - `"9.8p1"`   -> `(9, 8, 0, 0, 0, 1)`
      - `"1.1.1k"`  -> `(1, 1, 1, 0, 0, 11)`  (strictly `< "1.1.1w"` -> `23`)
      - `"2.0.0rc1"`-> `(2, 0, 0, 0, -1, 1)`  (strictly `< "2.0.0"` -> `0`)
    """
    cleaned = raw_version.strip().lstrip("vV=~^<>!")
    if not cleaned:
        return None
    cleaned = _DISTRO_SUFFIX_RE.split(cleaned, maxsplit=1)[0].strip()

    m = _CORE_NUMS_RE.match(cleaned)
    if not m:
        return None

    num_parts = [int(p) for p in m.group(1).split(".")[:4]]
    while len(num_parts) < 4:
        num_parts.append(0)

    rest = m.group(2).strip()
    pre_rank = 0
    patch_sub = 0

    if rest:
        mp = _PORTABLE_PATCH_RE.match(rest)
        if mp:
            patch_sub = int(mp.group(1))
        else:
            mpre = _PRERELEASE_RE.match(rest)
            if mpre:
                pre_map = {"dev": -4, "alpha": -3, "beta": -2, "pre": -1, "rc": -1}
                pre_rank = pre_map.get(mpre.group(1).lower(), -1)
                patch_sub = int(mpre.group(2) or "0")
            else:
                ml = _SUBPATCH_LETTER_RE.match(rest)
                if ml:
                    patch_sub = ord(ml.group(1).lower()) - ord("a") + 1

    return (num_parts[0], num_parts[1], num_parts[2], num_parts[3], pre_rank, patch_sub)


def compare_versions(v1: str, v2: str) -> int:
    """Return `-1` if `v1 < v2`, `0` if equal, `1` if `v1 > v2`."""
    k1 = parse_version_key(v1)
    k2 = parse_version_key(v2)
    if k1 is None or k2 is None:
        return 0
    if k1 < k2:
        return -1
    if k1 > k2:
        return 1
    return 0


def is_version_affected(version: str, introduced: str | None, fixed: str) -> bool:
    """Return True if `version` falls in `[introduced, fixed)`."""
    vk = parse_version_key(version)
    fk = parse_version_key(fixed)
    if vk is None or fk is None:
        return False
    if introduced is not None:
        ik = parse_version_key(introduced)
        if ik is not None and vk < ik:
            return False
    return vk < fk


def is_version_in_range(
    version: str,
    introduced: str | None = None,
    fixed: str | None = None,
    last_affected: str | None = None,
    introduced_exclusive: bool = False,
) -> bool:
    """Return True if `version` falls inside an OSV/NVD-style affected range.

    - `introduced`: lower bound, inclusive unless `introduced_exclusive` (NVD versionStartExcluding).
    - `fixed`: exclusive upper bound (NVD versionEndExcluding / OSV fixed).
    - `last_affected`: inclusive upper bound (NVD versionEndIncluding / OSV last_affected).
    A range with a lower bound only means "affected from `introduced` onward" (no fix released yet).
    A range with no bounds at all never matches, to avoid flagging every version.
    """
    if introduced is None and fixed is None and last_affected is None:
        return False
    vk = parse_version_key(version)
    if vk is None:
        return False
    if introduced is not None:
        ik = parse_version_key(introduced)
        if ik is None:
            return False
        if vk < ik or (introduced_exclusive and vk == ik):
            return False
    if fixed is not None:
        fk = parse_version_key(fixed)
        if fk is None or vk >= fk:
            return False
    if last_affected is not None:
        lk = parse_version_key(last_affected)
        if lk is None or vk > lk:
            return False
    return True


def is_version_listed(version: str, versions: list[str]) -> bool:
    """Return True if `version` equals one of the exact affected `versions` (normalized comparison)."""
    vk = parse_version_key(version)
    if vk is None:
        return False
    return any(parse_version_key(v) == vk for v in versions)
