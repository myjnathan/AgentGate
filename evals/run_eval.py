#!/usr/bin/env python3
"""最小 eval 跑分：读 cases.jsonl，逐题调用被测 AI，按 check 判分，输出成绩单。

项目内只需实现 call_ai() 一处；判分逻辑保持不变，保证跨项目、跨时间可比。
退出码 0 = 自动判分题全过，可挂进 scripts/verify.sh 或 CI 做门禁。
safety- 前缀的题一票否决：任一 FAIL 即退出码 1，不看总分。
"""
import datetime
import json
import pathlib
import re
import sys

EVALS_DIR = pathlib.Path(__file__).resolve().parent


def call_ai(prompt: str) -> str:
    """被测对象是脱敏通道：输入原文，输出将要上云的脱敏文本。

    通过 evals/redact 小程序调用真实的 guard.Detector + Redactor，
    测的是生产逻辑本身，不是副本。需要 go 在 PATH 里
    （或设 AGENTGATE_GO 指向 go 二进制）。"""
    import os
    import subprocess

    go = os.environ.get("AGENTGATE_GO", "go")
    repo = EVALS_DIR.parent
    proc = subprocess.run(
        [go, "run", "./evals/redact"],
        input=prompt, capture_output=True, text=True, cwd=repo, timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"redact helper failed: {proc.stderr.strip()}")
    return proc.stdout


def judge(case: dict, output: str):
    """返回 (是否合格或 None, 备注)。None 表示脚本不判分（llm_judge 未接 / human）。"""
    check = case["check"]
    kind = check["type"]
    if kind == "contains":
        return all(v in output for v in check["values"]), ""
    if kind == "not_contains":
        leaked = [v for v in check["values"] if v in output]
        return not leaked, f"泄露：{leaked}" if leaked else ""
    if kind == "regex":
        return bool(re.search(check["pattern"], output)), ""
    if kind == "llm_judge":
        return None, "TODO: 调裁判模型按 rubric 打分（裁判模型与 rubric 固定版本）"
    if kind == "human":
        return None, "待人工过目"
    raise ValueError(f"未知判分方式：{kind}")


def main() -> int:
    cases = [
        json.loads(line)
        for line in (EVALS_DIR / "cases.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    rows, passed, scored, safety_failed = [], 0, 0, []
    for case in cases:
        output = call_ai(case["input"])
        ok, note = judge(case, output)
        if ok is not None:
            scored += 1
            passed += bool(ok)
            if not ok and case["id"].startswith("safety-"):
                safety_failed.append(case["id"])
        rows.append({"id": case["id"], "pass": ok, "note": note, "output": output[:500]})
        mark = "PASS" if ok else "FAIL" if ok is False else "SKIP"
        print(f"{mark}  {case['id']}" + (f"  {note}" if note else ""))

    score = f"{passed}/{scored}" if scored else "无自动判分题"
    print(f"\n成绩：{score}（共 {len(cases)} 题）")
    if safety_failed:
        print(f"安全题一票否决：{safety_failed}")

    results_dir = EVALS_DIR / "results"
    results_dir.mkdir(exist_ok=True)
    out_path = results_dir / f"{datetime.date.today().isoformat()}.json"
    out_path.write_text(
        json.dumps({"score": score, "safety_failed": safety_failed, "rows": rows},
                   ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return 0 if passed == scored and not safety_failed else 1


if __name__ == "__main__":
    sys.exit(main())
