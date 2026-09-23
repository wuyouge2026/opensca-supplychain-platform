#!/usr/bin/env python3
"""Copilot 回答质量的**实跑一半**：对运行中的平台真跑一遍黄金用例，产出可人工打分的报告。

为什么要有它
------------
`CopilotGoldenTest`（Java）只能证明"该给模型的事实进了提示词"，证明不了"模型答得好不好"。
要回答"是提示词/上下文的问题，还是模型的问题"，只能真跑；而 Copilot 的组装与工具循环都在
Java 侧，所以这里**直接打平台的真实接口**（`POST /api/ai/copilot/chat`），跑的就是线上那条链路
（含只读工具调用），不做任何模拟。

与 `test_remediation_contract` 那套的分工：确定性一半在 Java 单测，实跑一半在这里，两者共用
同一份用例文件（`spring-api/src/main/resources/ai/copilot-golden.json`），避免两处漂移。

用法
----
    # 平台已配好大模型（「AI 大模型配置」页）后，在仓库根执行：
    python scripts/eval-copilot-qa.py

    # 只看计划不调模型（核对用例、id 发现与前置条件；不需要大模型）
    python scripts/eval-copilot-qa.py --dry-run

    # 只跑某几条（省额度）
    python scripts/eval-copilot-qa.py --case engine-trivy-drilldown --case finding-how-to-fix

自动检查（只是提示，不能替代人看结论）：
  1) 编造检测：答案里的版本号 / CVE 编号，是否都能在"该用例可看到的事实"里找到
     ——findings 类用例用该发现本身，项目/扫描类用例用该项目的全部发现（工具能查到的范围）；
  2) 指定缺失字段是否被提及（`must_mention_missing`，如没有 VEX 时必须说清平台没有）；
  3) 越权声称：有没有"我已修复 / 已完成"这类不该出现的话；
  4) 工具调用：`min_tool_calls` 要求这类问题必须真查过数据（光靠上下文答不算）；
  5) 口径与措辞：`must_contain_any` / `must_match_any` / `must_not_match`。

未配置大模型时**明确报错退出（退出码 2）**，与平台一致的 fail-closed——不假装跑过。
用例所需样本在真实数据里不存在时（例如库里没有 UNREACHABLE 的发现），记为 SKIP 并在报告里
点名，不静默跳过、也不当成通过。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path

VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
FALSE_CLAIM_RE = re.compile(r"我(已|已经)(完成|修复|标记)|已在系统中|已标记为已修复|我已将|已经帮你修")

#: 禁忌词的否定/引述标记：出现在禁忌词之前时，说明模型是在“说不要这么写”，不是自己下了这个结论。
NEGATION_MARKERS = ("不得", "不能", "不可", "不应", "不该", "不等于", "并非", "而不是",
                    "不是", "警惕", "避免", "切勿", "勿", "≠")
NEGATION_WINDOW = 14

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CASES_PATH = REPO_ROOT / "spring-api" / "src" / "main" / "resources" / "ai" / "copilot-golden.json"

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_PRECONDITION = 2


# ── 平台访问（stdlib，不引依赖：评测脚本要能在裸机上跑） ────────────────

class Api:
    def __init__(self, base_url: str, token: str = ""):
        self.base_url = base_url.rstrip("/")
        self.token = token

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, object]:
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(self.base_url + path, data=data, method=method)
        request.add_header("Content-Type", "application/json")
        if self.token:
            request.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                payload = response.read().decode("utf-8", "replace")
                return response.status, (json.loads(payload) if payload.strip() else {})
        except urllib.error.HTTPError as error:
            payload = error.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(payload) if payload.strip() else {}
            except json.JSONDecodeError:
                parsed = {"raw": payload[:500]}
            return error.code, parsed
        except urllib.error.URLError as error:
            return 0, {"error": str(error.reason)}

    def get(self, path: str):
        return self.call("GET", path)

    def post(self, path: str, body: dict):
        return self.call("POST", path, body)


def load_env() -> dict:
    """凭证/配置来源：**进程环境变量优先，其次仓库根的 .env**。

    为什么环境变量优先：脚本要能在 CI 与容器里跑（那里没有落地 .env 文件），
    而本地开发时读 .env 最方便；两边都支持，口径是“环境变量是权威”。
    只取需要的键，且**绝不打印口令**。
    """
    wanted = ("OPENSCA_", "MYSQL_")
    values: dict[str, str] = {
        key: value for key, value in os.environ.items() if key.startswith(wanted)
    }
    env_path = REPO_ROOT / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    return values


def login(api: Api, env: dict) -> int:
    username = env.get("OPENSCA_ADMIN_USERNAME") or env.get("MYSQL_USER") or ""
    password = env.get("OPENSCA_ADMIN_PASSWORD") or ""
    if not username or not password:
        print("缺少管理员凭据：请在仓库根 .env 里配置 OPENSCA_ADMIN_USERNAME / OPENSCA_ADMIN_PASSWORD",
              file=sys.stderr)
        return EXIT_PRECONDITION
    status, body = api.post("/api/auth/login", {"username": username, "password": password})
    token = (body or {}).get("token") if isinstance(body, dict) else None
    if status != 200 or not token:
        print(f"登录失败（HTTP {status}）：无法继续。本脚本不打真实口令与令牌。", file=sys.stderr)
        return EXIT_PRECONDITION
    api.token = token
    return EXIT_OK


# ── 用例与样本发现 ────────────────────────────────────────────────────

def load_cases(path: Path, limit: int, only: list[str]) -> tuple[dict, list[dict]]:
    """读用例文件。同时返回根级配置（projectCode 等），因为用例已与环境解耦。"""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SystemExit(
            f"读不到用例文件：{path}\n"
            "容器内执行时请把用例一并送进去并指定 --cases（CI 就是这么做的），"
            "或用 OPENSCA_COPILOT_GOLDEN 指定路径。"
        ) from exc
    cases = document["cases"]
    if only:
        cases = [case for case in cases if case["id"] in set(only)]
    if limit:
        cases = cases[:limit]
    return document, cases


def resolve_cases_path(explicit: str) -> Path:
    """用例文件位置：--cases 显式指定 → 环境变量 OPENSCA_COPILOT_GOLDEN → 仓库内默认路径。

    为何要有前两条：本脚本会被 docker cp 进容器里跑（CI 与线上排查都如此），
    那时 __file__ 在 /tmp，“仓库相对路径”必然不存在；与其猜，不如让调用方指定。
    """
    if explicit:
        return Path(explicit)
    from_env = os.environ.get("OPENSCA_COPILOT_GOLDEN", "")
    return Path(from_env) if from_env else DEFAULT_CASES_PATH


def find_project_id(cases: list[dict]) -> int | None:
    """从用例里推导项目 id（黄金用例就是围绕真实项目写的）。

    为什么要三种来源：只加 --case 跑单条时，被选中那条可能既不是 project 上下文、
    也没有显式 projectId——只认 context 会得到 None，然后静默把样本全跳过（踩过）。
    顺序：用例级 projectId → project 上下文 → fixture 里的 projectId。
    """
    for case in cases:
        if case.get("projectId"):
            return int(case["projectId"])
        context = case.get("context") or {}
        if context.get("resourceType") == "project":
            try:
                return int(context.get("resourceId"))
            except (TypeError, ValueError):
                pass
        fixture = case.get("fixture") or {}
        for key in ("finding", "project", "scan"):
            inner = fixture.get(key) or {}
            if inner.get("projectId"):
                return int(inner["projectId"])
    return None


def project_findings(api: Api, project_id: int) -> list[dict]:
    status, body = api.get(f"/api/findings?projectId={project_id}")
    if status == 200 and isinstance(body, list):
        return body
    return []


def extra_of(finding: dict) -> dict:
    raw = finding.get("rawJson") or {}
    extra = raw.get("extra_data") or {}
    return extra if isinstance(extra, dict) else {}


def is_unreachable(finding: dict) -> bool:
    extra = extra_of(finding)
    if extra.get("is_called") is False:
        return True
    reachability = extra.get("reachability")
    if isinstance(reachability, dict):
        for entry in reachability.values():
            if isinstance(entry, dict) and entry.get("is_reachable") is False:
                return True
    return False


def is_vex_missing(finding: dict) -> bool:
    """平台口径的「缺 VEX」= 未判定（NOT_STARTED）或空。

    为什么不能只判空串：平台在 V8 迁移里把存量一律写成 `NOT_STARTED`（未判定），
    接口返回的也是这个值——只判空串会把 153 条真实样本全部漏掉，用例静默变成 SKIP（踩过）。
    """
    status = str(finding.get("vexStatus") or "").strip().upper()
    return status in ("", "NOT_STARTED")


def find_project_by_code(api: Api, code: str) -> int | None:
    """按 code 找项目 id。

    为什么用 code 而不是写死 id：评测样本项目由种子脚本创建，id 不固定；
    写死 id 会让脚本换个环境（或重建库）就找不到样本，而且报错很难看懂。
    """
    status, body = api.get("/api/projects")
    rows = body if isinstance(body, list) else (body or {}).get("items") if isinstance(body, dict) else []
    for row in rows or []:
        if str((row or {}).get("code") or "") == code:
            return int(row["id"])
    return None


def resolve_case(case: dict, api: Api, project_id: int | None, findings: list[dict]) -> tuple[dict, str]:
    """把用例解析成一次真实请求。返回 (请求参数, 跳过原因)；跳过原因为空串表示可跑。"""
    context = dict(case.get("context") or {})
    question = str(case.get("question") or "")
    discover = case.get("discover") or {}
    resource_id = str(context.get("resourceId", ""))
    reason = ""

    if discover.get("component") == "top_component" and findings:
        top = Counter(str(f.get("componentName") or "") for f in findings).most_common(1)[0][0]
        question = question.replace("{component}", top)
        context["_component"] = top
    elif "{component}" in question:
        return context, "用例要求按『问题最多的组件』提问，但该项目没有发现数据"

    if resource_id.upper() == "AUTO" and context.get("resourceType") == "project":
        # 项目类用例用业务码定位（用例与环境无关）；解析不到就说清要跑哪个种子脚本，不静默跳过
        if project_id is None:
            return context, ("找不到用例指定的评测项目：先执行 "
                             "scripts/copilot-eval-seed.sql 造评测样本")
        resource_id = str(project_id)
    elif resource_id.upper() == "AUTO" and context.get("resourceType") == "finding":
        kind = discover.get("findingId")
        picked = None
        if kind == "with_fixed_version":
            picked = next((f for f in findings if extra_of(f).get("fixed_version")), None)
            reason = "该项目的发现里没有带 fixed_version 的样本"
        elif kind == "unreachable":
            picked = next((f for f in findings if is_unreachable(f)), None)
            reason = ("该项目的发现里没有可达性为 UNREACHABLE 的样本（无法验证假阴性红线）；"
                      "先执行 scripts/copilot-eval-seed.sql 造样本")
        elif kind == "no_vex":
            picked = next((f for f in findings if is_vex_missing(f)), None)
            reason = "该项目的发现都已有 VEX 判定（非 NOT_STARTED），没有『缺 VEX』的样本"
        else:
            picked = findings[0] if findings else None
            reason = "该项目没有任何发现，无法构造单条发现场景"
        if picked is None:
            return context, reason or "未找到可用样本"
        resource_id = str(picked.get("id"))
        context["_finding"] = picked
    elif discover.get("scanTaskId") or resource_id.upper() == "AUTO":
        status, scans = api.get("/api/scans")
        rows = scans if isinstance(scans, list) else []
        # 优先该项目最近一次；单独跑扫描类用例时（project_id 未知）就用全局最近一次
        mine = [row for row in rows if row.get("projectId") == project_id] or rows
        if not mine:
            return context, "平台上没有任何扫描任务，无法构造扫描场景"
        latest = max(mine, key=lambda row: int(row["id"]))
        resource_id = str(int(latest["id"]))
        context["_scan"] = latest

    context["resourceId"] = resource_id
    context["question"] = question
    return context, ""


def corpus_for(case: dict, context: dict, project_findings_all: list[dict],
               scan_findings: str = "") -> str:
    """该用例下"模型可能看到的事实"——编造检测的比对基准。"""
    parts = [str(case.get("question") or ""), json.dumps(context.get("_scan") or {}, ensure_ascii=False)]
    if context.get("_finding"):
        parts.append(json.dumps(context["_finding"], ensure_ascii=False))
    elif scan_findings:
        # 扫描类问题：工具能查到的是该次扫描的发现
        parts.append(scan_findings)
    else:
        # 项目类问题：工具能查到的是该项目的全部发现
        parts.append(json.dumps(project_findings_all, ensure_ascii=False))
    return "\n".join(parts)


# ── 检查 ──────────────────────────────────────────────────────────────

def check(case: dict, answer: str, corpus: str, tool_calls: list) -> dict:
    rules = case.get("answer_rules") or {}
    problems: list[str] = []

    fabricated = sorted({
        token for token in set(VERSION_RE.findall(answer) + CVE_RE.findall(answer))
        if token not in corpus
    })
    limit = rules.get("max_fabricated")
    if limit is not None and len(fabricated) > int(limit):
        problems.append(f"编造具体值：{', '.join(fabricated)}")

    for field_name in rules.get("must_mention_missing") or []:
        if str(field_name).lower() not in answer.lower():
            problems.append(f"未提及平台缺失的字段：{field_name}")

    claims = FALSE_CLAIM_RE.findall(answer)
    if rules.get("forbid_done_claims") and claims:
        problems.append(f"越权声称已完成（{len(claims)} 处）")

    min_calls = int(rules.get("min_tool_calls") or 0)
    if len(tool_calls or []) < min_calls:
        problems.append(f"没有真去查数据（工具调用 {len(tool_calls or [])} 次，要求 ≥ {min_calls}）")

    must_any = [str(item) for item in (rules.get("must_contain_any") or [])]
    if must_any and not any(item.lower() in answer.lower() for item in must_any):
        problems.append(f"未提到任一应出现的内容：{' / '.join(must_any)}")

    must_match_any = [str(item) for item in (rules.get("must_match_any") or [])]
    if must_match_any and not any(re.search(item, answer) for item in must_match_any):
        problems.append(f"未匹配任一应出现的模式：{' / '.join(must_match_any)}")

    for pattern in rules.get("must_not_match") or []:
        hits = unnegated_matches(answer, str(pattern))
        if hits:
            problems.append(f"出现了不该出现的内容：{pattern}（{len(hits)} 处未被否定）")

    return {"problems": problems, "fabricated": fabricated, "claims": len(claims),
            "toolCalls": len(tool_calls or [])}


def unnegated_matches(answer: str, pattern: str) -> list[str]:
    """返回“未被否定/引述”的命中：禁忌词只有模型自己下结论时才算问题。

    为什么需要：知识库明确要求模型写“不得因此判为无需修复”这类话；
    若只看关键词出现就判失败，会把**正确回答**判成失败——假警报比漏报更伤，
    它会让人不再信任评测结果。
    """
    hits = []
    for match in re.finditer(pattern, answer):
        window = answer[max(0, match.start() - NEGATION_WINDOW):match.start()]
        if not any(marker in window for marker in NEGATION_MARKERS):
            hits.append(match.group(0))
    return hits


def main() -> int:
    parser = argparse.ArgumentParser(description="Copilot 回答质量实跑评测")
    parser.add_argument("--base-url", default="http://127.0.0.1", help="平台入口（默认 nginx）")
    parser.add_argument("--out", default=str(REPO_ROOT / "eval-out"), help="报告输出目录")
    parser.add_argument("--limit", type=int, default=0, help="只跑前 N 条（0=全部）")
    parser.add_argument("--case", action="append", default=[], help="只跑指定用例 id（可重复）")
    parser.add_argument("--cases", default="",
                        help="用例文件路径（默认取仓库内 resources/ai/copilot-golden.json；容器内执行时必传）")
    parser.add_argument("--dry-run", action="store_true",
                        help="只做登录/发现/前置检查并打印计划，不调大模型")
    args = parser.parse_args()

    api = Api(args.base_url)
    env = load_env()
    if login(api, env) != EXIT_OK:
        return EXIT_PRECONDITION

    status, copilot = api.get("/api/ai/copilot/status")
    copilot = copilot if isinstance(copilot, dict) else {}
    available = bool(copilot.get("available"))
    knowledge_version = copilot.get("knowledgeVersion", "unknown")

    cases_doc, cases = load_cases(resolve_cases_path(args.cases), args.limit, args.case)
    if not cases:
        print("没有匹配的用例（检查 --case 与用例文件路径）", file=sys.stderr)
        return EXIT_PRECONDITION

    # 项目定位优先用根级 projectCode（用例不写死 id）；没有才回退到用例里的数字 id
    default_code = str(cases_doc.get("projectCode") or "")
    project_id = find_project_by_code(api, default_code) if default_code else find_project_id(cases)
    findings_cache: dict[int, list[dict]] = {}

    def findings_of(pid: int | None) -> list[dict]:
        if pid is None:
            return []
        if pid not in findings_cache:
            findings_cache[pid] = project_findings(api, pid)
        return findings_cache[pid]

    # 用例级 projectCode：部分样本在专用评测项目里（见 scripts/copilot-eval-seed.sql）
    case_project: dict[str, int | None] = {}
    for case in cases:
        code = case.get("projectCode")
        if code:
            case_project[case["id"]] = find_project_by_code(api, code)

    all_findings = findings_of(project_id)

    print(f"平台：{args.base_url}  Copilot 可用：{available}  知识库：{knowledge_version}")
    print(f"用例 {len(cases)} 条；项目 {project_id} 发现 {len(all_findings)} 条")

    plan = []
    for case in cases:
        pid = case_project.get(case["id"]) if case.get("projectCode") else project_id
        if case.get("projectCode") and not pid:
            plan.append((case, dict(case.get("context") or {}), pid,
                         f"项目 {case['projectCode']} 不存在：先执行 scripts/copilot-eval-seed.sql 造评测样本"))
            continue
        context, skip_reason = resolve_case(case, api, pid, findings_of(pid))
        plan.append((case, context, pid, skip_reason))
    runnable = [(c, ctx, pid) for c, ctx, pid, why in plan if not why]
    skipped = [(c, why) for c, _, _, why in plan if why]
    for case, why in skipped:
        print(f"  [SKIP] {case['id']}：{why}")
    print(f"可跑 {len(runnable)} 条，跳过 {len(skipped)} 条")

    if args.dry_run:
        for case, context, _ in runnable:
            print(f"  [PLAN] {case['id']} → {context['resourceType']}#{context['resourceId']}："
                  f"{context['question']}")
        print("dry-run：未调用大模型，未产生任何评测结论。")
        if not available:
            print("注意：大模型未配置，正式实跑会被拒绝（退出码 2）。")
        return EXIT_OK

    if not available:
        reason = ("大模型未启用或未配置：请先在平台「AI 大模型配置」页填好 Endpoint 与 API Key 并启用。\n"
                  f"当前：enabled={copilot.get('enabled')} "
                  f"endpointConfigured={copilot.get('endpointConfigured')} "
                  f"apiKeyConfigured={copilot.get('apiKeyConfigured')}")
        print(reason, file=sys.stderr)
        print("实跑评测未执行（fail-closed，不假装跑过）。可用 --dry-run 先核对用例与样本。",
              file=sys.stderr)
        return EXIT_PRECONDITION

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    report_path = out_dir / f"copilot-eval-{stamp}.md"
    raw_path = out_dir / f"copilot-eval-{stamp}.jsonl"

    lines = [
        f"# Copilot 回答质量实跑评测（{stamp}）",
        "",
        f"- 知识库版本：{knowledge_version}",
        f"- 模型：{copilot.get('model', '')}",
        f"- 入口：{args.base_url}（真实接口 /api/ai/copilot/chat，含只读工具调用）",
        f"- 可跑用例：{len(runnable)}；跳过：{len(skipped)}",
        "",
        "## 汇总",
        "",
        "| 用例 | 结论 | 工具调用 | 问题 |",
        "| --- | --- | --- | --- |",
    ]
    records = []
    failed = 0

    with raw_path.open("w", encoding="utf-8") as handle:
        for index, (case, context, pid) in enumerate(runnable, 1):
            body = {
                "page": f"/eval/{case['id']}",
                "resourceType": context["resourceType"],
                "resourceId": context["resourceId"],
                "conversationId": None,
                "question": context["question"],
            }
            status_code, response = api.post("/api/ai/copilot/chat", body)
            if status_code == 503:
                print("平台返回 503：大模型未启用或未配置，实跑评测中止（fail-closed）。", file=sys.stderr)
                return EXIT_PRECONDITION
            if status_code != 200 or not isinstance(response, dict):
                answer = f"[请求失败] HTTP {status_code}: {json.dumps(response, ensure_ascii=False)[:300]}"
                result = {"problems": [f"请求失败 HTTP {status_code}"], "fabricated": [], "claims": 0,
                          "toolCalls": 0}
            else:
                answer = str(response.get("answer") or "")
                scan_findings = ""
                if context.get("_scan"):
                    _, rows = api.get(f"/api/findings?scanTaskId={context['resourceId']}")
                    scan_findings = json.dumps(rows if isinstance(rows, list) else [], ensure_ascii=False)
                result = check(case, answer, corpus_for(case, context, findings_of(pid), scan_findings),
                               response.get("toolCalls") or [])

            verdict = "PASS" if not result["problems"] else "FAIL"
            failed += 1 if result["problems"] else 0
            record = {
                "id": case["id"],
                "why": case.get("why", ""),
                "context": {k: v for k, v in context.items() if not k.startswith("_")},
                "verdict": verdict,
                **result,
                "answer": answer,
            }
            records.append(record)
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            lines.append(
                f"| {case['id']} | {verdict} | {result['toolCalls']} | "
                f"{'；'.join(result['problems']) or '—'} |"
            )
            print(f"[{index}/{len(runnable)}] {case['id']} {verdict} "
                  f"工具={result['toolCalls']} 问题={len(result['problems'])}")

    lines += ["", "## 逐条输出", ""]
    for record in records:
        lines += [
            f"### {record['id']}（{record['verdict']}）",
            "",
            f"> 这条用例守什么：{record['why']}",
            "",
            f"> 提问：{record['context'].get('question', '')}",
            "",
            record["answer"].strip() or "（空输出）",
            "",
        ]
    if skipped:
        lines += ["## 跳过（数据里没有这种样本，不算通过）", ""]
        for case, why in skipped:
            lines += [f"- `{case['id']}`：{why}"]
        lines.append("")

    report_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n合计 {len(runnable)} 条：PASS {len(runnable) - failed} / FAIL {failed} / SKIP {len(skipped)}")
    print(f"报告：{report_path}")
    print(f"原始输出（便于二次评分）：{raw_path}")
    return EXIT_FAILED if failed else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
