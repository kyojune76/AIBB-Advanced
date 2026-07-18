#!/usr/bin/env python3
"""
core/sinks.py — 언어 무관 위험 패턴(sink) 카탈로그.

packet.py 가 clone된 레포를 grep해서 'sink 맵'을 만들 때 사용한다.
각 패턴은 vuln_class로 묶인 정규식. LLM에게 '냄새 맡기' 출발점으로 제공된다.

AIBB-Solo 대응: 졸프의 nmap 신호처럼, 싸게 만든 정적 신호 = LLM 추론의 시드.
주의: 매칭은 '의심 지점'일 뿐 취약 확정이 아니다. 도달 가능성은 agent가 판단한다.
"""
import re

# vuln_class -> [정규식]  (언어 무관 + 주요 언어 혼합)
SINK_PATTERNS = {
    "command_injection": [
        r"\bsystem\s*\(", r"\bpopen\s*\(", r"\bexec[lv]?[pe]?\s*\(",
        r"\bshell_exec\s*\(", r"\bproc_open\s*\(", r"subprocess\.(?:call|run|Popen)",
        r"os\.system", r"child_process", r"Runtime\.getRuntime\(\)\.exec",
        # Ruby: 백틱/%x/Open3/IO.popen/Kernel
        r"%x[\(\{\[]", r"Open3\.(?:capture|popen)", r"IO\.popen", r"`[^`]*#\{",
    ],
    "code_eval": [
        r"\beval\s*\(", r"\bassert\s*\(", r"new\s+Function", r"\bFunction\s*\(",
        r"create_function", r"\bexec\s*\(",
        # Ruby: 동적 디스패치/상수화 — send(params)/constantize 가 RCE·권한우회로
        r"\.constantize\b", r"const_get\s*\(", r"\.(?:public_)?send\s*\(",
        r"instance_eval\b", r"class_eval\b", r"\.try\s*\(\s*params",
    ],
    "deserialization": [
        r"\bunserialize\s*\(", r"pickle\.loads", r"yaml\.load\b(?!er)",
        r"ObjectInputStream", r"Marshal\.load", r"\.readObject\s*\(",
        r"Oj\.load", r"YAML\.(?:load|unsafe_load)\b",
    ],
    "sql_injection": [
        r"query\s*\(\s*[\"'`].*\$", r"execute\s*\(\s*[\"'`].*%",
        r"\.raw\s*\(", r"mysqli?_query", r"cursor\.execute\s*\(\s*[\"'`].*%",
        # Rails: 문자열 보간이 들어간 where/order/select/joins/pluck + Arel.sql
        r"\.where\s*\(\s*[\"'][^\"']*#\{", r"\.(?:order|group|having)\s*\(\s*[\"'][^\"']*#\{",
        r"\.(?:select|joins|pluck)\s*\(\s*[\"'][^\"']*#\{",
        r"find_by_sql", r"exec_(?:query|update|delete)\s*\(\s*[\"'][^\"']*#\{",
        r"Arel\.sql\s*\(", r"sanitize_sql\w*",
    ],
    "path_traversal": [
        r"file_get_contents\s*\(", r"readFile(?:Sync)?\s*\(", r"sendFile\s*\(",
        r"include\s*\(\s*\$", r"require\s*\(\s*\$", r"new\s+File\s*\(",
    ],
    "ssti": [
        r"render_template_string", r"\.render\s*\(",
        r"Jinja2|Twig|Velocity|Freemarker",
    ],
    "ssrf": [
        r"requests\.(?:get|post)\s*\(\s*[^)]*\+", r"urllib.*urlopen",
        r"curl_exec", r"http\.(?:get|request)\s*\(",
        # Ruby: Net::HTTP / URI.open / open-uri / Faraday / Excon / HTTParty / Discourse FinalDestination
        r"Net::HTTP", r"URI\.(?:open|parse)\s*\(", r"open-uri", r"Faraday",
        r"Excon", r"HTTParty", r"FinalDestination",
    ],
    "xxe": [
        r"DocumentBuilderFactory", r"SAXParser", r"simplexml_load",
        r"etree\.parse", r"libxml_",
    ],
    # 웹 바운티 핵심 — 클라이언트/서버 XSS sink
    "xss": [
        r"\.innerHTML\s*=", r"\.outerHTML\s*=", r"insertAdjacentHTML",
        r"dangerouslySetInnerHTML", r"document\.write(?:ln)?\s*\(",
        r"\.html\s*\(", r"v-html", r"\{\{\{",              # jQuery .html(), Vue v-html, mustache unescaped
        r"echo\s+\$_(?:GET|POST|REQUEST)", r"<%=\s*[^%]*param",
        # Rails/ERB: html_safe / raw() / <%== / sanitize / render inline / content_tag
        r"\.html_safe\b", r"\braw\s*\(", r"<%==", r"\bsanitize\s*\(",
        r"render\s+inline:", r"content_tag\s*\(",
    ],
    "open_redirect": [
        r"(?:redirect|sendRedirect|location\.href|location\.replace|header\s*\(\s*[\"']Location)\s*[:=(].*"
        r"(?:req|request|params|query|\$_(?:GET|POST|REQUEST))",
        # Rails: redirect_to 에 사용자 입력
        r"redirect_to\s+params", r"redirect_to\s+[^,\n]*params\[",
    ],
}

# 외부 입력 source 시그널 — sink와 가까울수록 도달 가능성 ↑
SOURCE_PATTERNS = [
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b",
    r"request\.(?:args|form|json|values|data|files|GET|POST|body|query|params)",
    r"req\.(?:body|query|params|cookies|headers)",
    r"getParameter\s*\(", r"@RequestParam", r"@PathVariable",
    r"HttpServletRequest",
    r"params\[", r"params\.(?:require|permit|fetch)", r"cookies\[", r"request\.headers\[",
]


def compiled_sinks():
    """vuln_class -> [compiled regex]"""
    return {k: [re.compile(p) for p in v] for k, v in SINK_PATTERNS.items()}


def compiled_sources():
    return [re.compile(p) for p in SOURCE_PATTERNS]
