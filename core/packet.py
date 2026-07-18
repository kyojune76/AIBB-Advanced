#!/usr/bin/env python3
"""
core/packet.py — clone된 레포 → 콜드스타트 패킷 생성.

패킷 = agent.py 가 분석 시작 시 받는 구조화된 컨텍스트:
  - 디렉토리 트리 (depth 4)
  - 언어·의존성 스냅샷
  - sink 맵 (sinks.py 패턴으로 grep한 hit 목록)
  - few-shot: 유사 확인 패턴 (results/patterns/confirmed.jsonl)
"""
import json
import os
import re
import subprocess
from pathlib import Path

from core.sinks import compiled_sinks, compiled_sources

PATTERNS_FILE = "results/patterns/confirmed.jsonl"

# 의존성 파일 우선순위
DEP_FILES = [
    "pom.xml", "build.gradle", "build.gradle.kts",
    "go.mod", "requirements.txt", "pyproject.toml",
    "package.json", "Cargo.toml", "CMakeLists.txt",
    "mix.exs", "Gemfile", "composer.json",
]

# 진입점 후보
ENTRY_GLOBS = [
    "**/main.go", "**/main.py", "**/main.cpp", "**/main.java",
    "**/server.go", "**/server.py", "**/app.py", "**/app.go",
    "**/Application.java", "**/Server.java",
    "**/cmd/*/main.go",
]


def build_tree(root: str, max_depth: int = 2, max_items: int = 120) -> str:
    """디렉토리 트리 문자열 — 상위 디렉토리 구조만 (depth 2)."""
    try:
        result = subprocess.run(
            ["find", root, "-maxdepth", str(max_depth),
             "!", "-path", "*/.git/*",
             "!", "-name", "*.class", "!", "-name", "*.o", "!", "-name", "*.pyc",
             "-print"],
            capture_output=True, text=True, timeout=15,
        )
        lines = result.stdout.splitlines()
        lines = [l.replace(root, ".") for l in lines]
        if len(lines) > max_items:
            lines = lines[:max_items] + [f"... ({len(lines)-max_items} more items at depth<={max_depth})"]
        return "\n".join(lines)
    except Exception as e:
        return f"[tree error] {e}"


def detect_deps(root: str) -> dict:
    """의존성 파일 첫 40줄 스냅샷."""
    snap = {}
    for rel in DEP_FILES:
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()[:40]
                snap[rel] = "".join(lines)
            except Exception:
                pass
    return snap


def find_entry_points(root: str) -> list[str]:
    """진입점 후보 파일 경로 목록."""
    found = []
    for pattern in ENTRY_GLOBS:
        try:
            result = subprocess.run(
                ["find", root, "-path", f"*/.git", "-prune", "-o",
                 "-name", pattern.split("/")[-1], "-print"],
                capture_output=True, text=True, timeout=10,
            )
            for p in result.stdout.splitlines():
                rel = p.replace(root + "/", "")
                if ".git" not in rel:
                    found.append(rel)
        except Exception:
            pass
    return found[:20]


def build_sink_map(root: str, max_hits_per_class: int = 5) -> dict:
    """sinks.py 패턴으로 레포 전체 grep → vuln_class별 hit 목록 (클래스당 최대 5개)."""
    sinks = compiled_sinks()
    sink_map: dict[str, list[str]] = {}

    for vuln_class, patterns in sinks.items():
        hits: list[str] = []
        for pat in patterns:
            if len(hits) >= max_hits_per_class:
                break
            try:
                result = subprocess.run(
                    ["grep", "-rn", "-E", pat.pattern,
                     "--exclude-dir=.git", "--exclude-dir=vendor",
                     "--exclude-dir=node_modules", "--exclude-dir=tests",
                     "--exclude-dir=test", "--exclude-dir=dist",
                     "--exclude-dir=build", "--exclude-dir=.github",
                     "--include=*.go", "--include=*.java", "--include=*.py",
                     "--include=*.cpp", "--include=*.c", "--include=*.ts",
                     "--include=*.js", "--include=*.rb", "--include=*.php",
                     "--include=*.rs", "--include=*.scala",
                     "-m", "3",   # 파일당 최대 3개만
                     root],
                    capture_output=True, text=True, timeout=15,
                    encoding="utf-8", errors="replace",
                )
                for line in result.stdout.splitlines():
                    rel = line.replace(root + "/", "")[:200]  # 라인 길이 제한
                    if rel not in hits:
                        hits.append(rel)
                    if len(hits) >= max_hits_per_class:
                        break
            except Exception:
                pass
        if hits:
            sink_map[vuln_class] = hits

    return sink_map


def load_similar_patterns(language: str | None, sink_map: dict) -> list[dict]:
    """confirmed.jsonl에서 언어·vuln_class가 겹치는 패턴 로드 (few-shot용)."""
    if not os.path.isfile(PATTERNS_FILE):
        return []
    hit_classes = set(sink_map.keys())
    results = []
    with open(PATTERNS_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                p = json.loads(line)
            except Exception:
                continue
            lang_match = (not language) or (p.get("language", "").lower() == (language or "").lower())
            class_match = p.get("vuln_class") in hit_classes
            if lang_match or class_match:
                results.append(p)
    return results


def detect_language(root: str, deps: dict) -> str | None:
    """의존성 파일로 주 언어 추정."""
    if "pom.xml" in deps or "build.gradle" in deps:
        return "Java"
    if "go.mod" in deps:
        return "Go"
    if "requirements.txt" in deps or "pyproject.toml" in deps:
        return "Python"
    if "composer.json" in deps:
        return "PHP"
    if "package.json" in deps:
        return "TypeScript"
    if "Cargo.toml" in deps:
        return "Rust"
    if "CMakeLists.txt" in deps:
        return "C++"
    if "mix.exs" in deps:
        return "Elixir"
    if "Gemfile" in deps:
        return "Ruby"
    return None


def build(repo_root: str, full_name: str) -> dict:
    """콜드스타트 패킷 빌드 (메인 진입점)."""
    print(f"[packet] 트리 스캔: {repo_root}")
    tree = build_tree(repo_root)

    print("[packet] 의존성 감지")
    deps = detect_deps(repo_root)
    language = detect_language(repo_root, deps)

    print("[packet] 진입점 탐색")
    entries = find_entry_points(repo_root)

    print("[packet] sink 맵 생성")
    sink_map = build_sink_map(repo_root)

    print("[packet] 유사 패턴 검색")
    similar = load_similar_patterns(language, sink_map)

    total_sinks = sum(len(v) for v in sink_map.values())
    print(f"[packet] 완료 — language={language}  sinks={total_sinks}  similar_patterns={len(similar)}")

    return {
        "full_name": full_name,
        "repo_root": repo_root,
        "language": language,
        "tree": tree,
        "deps": deps,
        "entry_points": entries,
        "sink_map": sink_map,
        "similar_patterns": similar,
    }
