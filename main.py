import argparse
import json
import time
from datetime import datetime
from pathlib import Path

from langchain_core.messages import AIMessage
from langgraph.types import Command

from agent import build_meerkat_agent, extract_text
from tools import BASE_DIR, LEDGER_PATH, REPORTS_DIR, _load_json, _save_json

EVENTS_DIR = BASE_DIR / "events"
TRACES_DIR = BASE_DIR / "traces"


def reset_workspace() -> None:
    """장부, 생성된 보고서, 추적 로그를 초기 상태로 비웁니다."""
    _save_json(
        LEDGER_PATH,
        {
            "processed_events": {},
            "blocked_ips": [],
            "isolated_containers": [],
            "rejected_actions": [],
        },
    )
    for folder in (REPORTS_DIR, TRACES_DIR):
        if folder.exists():
            for file in folder.glob("*"):
                if file.is_file():
                    file.unlink()
    print("[초기화 완료] state_ledger.json, reports/, traces/를 비웠습니다.\n")


def pre_filter_duplicate(event: dict, ledger: dict) -> str | None:
    """LLM 호출 전 장부(state_ledger.json)를 검사해 중복 이벤트를 사전 차단합니다."""
    event_id = event.get("event_id")
    cve_id = event.get("cve_id")
    processed = ledger.get("processed_events", {})

    if event_id in processed:
        prev = processed[event_id]
        return f"이미 처리된 이벤트 ID({event_id}, 이전 판정: {prev.get('decision')})로 LLM 호출 없이 사전 보류함."

    if cve_id:
        for prev_id, info in processed.items():
            if info.get("cve_id") == cve_id and info.get("decision") in ("DRAFT", "APPROVED"):
                return (
                    f"동일 취약점({cve_id})이 이미 이전 이벤트({prev_id})에서 "
                    f"대응 완료({info.get('decision')})되어 중복 알림을 사전 차단함."
                )
    return None


def invoke_with_retry(agent, payload, config, max_retries: int = 2):
    """일시적 503 서버 혼잡 시 짧은 대기 후 자동 재시도합니다."""
    for attempt in range(max_retries + 1):
        try:
            return agent.invoke(payload, config=config)
        except Exception as e:
            if "503" in str(e) and attempt < max_retries:
                wait_sec = 3 * (attempt + 1)
                print(f"  [안내] API 일시 혼잡(503) — {wait_sec}초 후 재시도합니다 ({attempt + 1}/{max_retries})...")
                time.sleep(wait_sec)
            else:
                raise


def extract_trace_metrics(messages: list) -> tuple[list, dict]:
    """실행 메시지 기록에서 호출한 도구 목록과 누적 토큰 사용량을 추출합니다."""
    tool_calls = []
    usage = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}

    for msg in messages:
        if isinstance(msg, AIMessage):
            for tc in getattr(msg, "tool_calls", []) or []:
                tool_calls.append({"name": tc.get("name"), "args": tc.get("args")})
            meta = getattr(msg, "usage_metadata", None) or {}
            usage["input_tokens"] += meta.get("input_tokens", 0)
            usage["output_tokens"] += meta.get("output_tokens", 0)
            usage["total_tokens"] += meta.get("total_tokens", 0)

    return tool_calls, usage


def handle_human_approval(interrupt_val) -> tuple[list, list]:
    """HITL 인터럽트 발생 시 터미널에서 사용자 승인/거절을 입력받습니다."""
    action_requests = []
    if isinstance(interrupt_val, dict) and "action_requests" in interrupt_val:
        action_requests = interrupt_val["action_requests"]
    else:
        action_requests = [{"name": "external_action", "args": interrupt_val}]

    decisions = []
    audit_records = []

    print("\n" + "!" * 60)
    print("[승인 요청 - Human-in-the-Loop] 외부 환경에 영향을 주는 조치입니다.")
    print("!" * 60)

    for req in action_requests:
        tool_name = req.get("name", "unknown_tool")
        tool_args = req.get("args", {})
        print(f"  • 요청 도구: {tool_name}")
        print(f"  • 전달 인자: {json.dumps(tool_args, ensure_ascii=False)}")

        while True:
            choice = input("  ▶ 실행을 승인하시겠습니까? [y: 승인 / n: 거절]: ").strip().lower()
            if choice in ("y", "n"):
                break
            print("    'y' 또는 'n'만 입력해 주세요.")

        if choice == "y":
            decisions.append({"type": "approve"})
            audit_records.append(
                {"tool": tool_name, "args": tool_args, "decision": "approve", "reason": "사용자 승인"}
            )
            print("  → [승인됨] 조치를 실행합니다.\n")
        else:
            reason = input("  ▶ 거절 사유를 입력하세요 (엔터 시 기본 사유 적용): ").strip()
            if not reason:
                reason = "사용자 판단에 의한 조치 보류/거절 (추가 확인 필요)"
            decisions.append({"type": "reject", "message": reason})
            audit_records.append(
                {"tool": tool_name, "args": tool_args, "decision": "reject", "reason": reason}
            )
            print(f"  → [거절됨] 실행이 취소되었습니다. (사유: {reason})\n")

    return decisions, audit_records

def determine_final_decision(approval_records: list, called_names: list) -> str:
    """HITL 승인·거절 이력과 호출 도구 목록을 바탕으로 최종 판정을 결정합니다."""
    has_approve = any(r["decision"] == "approve" for r in approval_records)
    has_reject = any(r["decision"] == "reject" for r in approval_records)

    if has_approve and has_reject:
        return "PARTIAL_APPROVED"
    if has_reject:
        return "REJECTED"
    if has_approve:
        return "APPROVED"
    if "save_triage_report" in called_names:
        return "DRAFT"
    return "HOLD"

def process_event(event_path: Path, agent, model_name: str, force: bool = False) -> dict:
    """단일 보안 이벤트 JSON을 처리하고 장부 및 추적 로그를 기록합니다."""
    event = _load_json(event_path)
    event_id = event.get("event_id", event_path.stem)
    ledger = _load_json(LEDGER_PATH)

    print("=" * 65)
    print(f"[이벤트 수신] {event_path.name} (ID: {event_id})")
    print(f"  출처: {event.get('source')} | 유형: {event.get('event_type')}")

    # 1. 사전 차단 계층 (LLM 호출 전 중복 확인)
    if not force:
        dup_reason = pre_filter_duplicate(event, ledger)
        if dup_reason:
            print(f"  [사전 차단 - HOLD] {dup_reason}")
            return save_trace_and_ledger(
                event=event,
                model_name=model_name,
                pre_filtered=True,
                tool_calls=[],
                approval_records=[],
                final_decision="HOLD_DUPLICATE",
                summary=dup_reason,
                token_usage={"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            )

    # 2. Deep Agents 판단 및 도구 실행
    thread_id = f"{event_id}_{datetime.now().strftime('%H%M%S')}"
    config = {"configurable": {"thread_id": thread_id}}
    user_prompt = (
        "다음 보안 이벤트를 분석하고 규칙에 따라 처리해 주세요.\n\n"
        f"{json.dumps(event, ensure_ascii=False, indent=2)}"
    )

    print(f"  [분석 시작] 모델: {model_name} ...")
    result = invoke_with_retry(agent, {"messages": [{"role": "user", "content": user_prompt}]}, config)

    # 3. HITL 승인 인터럽트 처리 루프
    approval_records = []
    while result.get("__interrupt__"):
        interrupt_val = result["__interrupt__"][0].value
        decisions, records = handle_human_approval(interrupt_val)
        approval_records.extend(records)
        result = invoke_with_retry(agent, Command(resume={"decisions": decisions}), config)

    # 4. 최종 판정 및 추적 정보 추출
    messages = result.get("messages", [])
    final_text = extract_text(messages[-1].content) if messages else ""
    tool_calls, token_usage = extract_trace_metrics(messages)
    called_names = [tc["name"] for tc in tool_calls]

    final_decision = determine_final_decision(approval_records, called_names)

    print(f"\n  [최종 판정] {final_decision}")
    print(f"  [호출 도구] {', '.join(called_names) if called_names else '없음'}")
    print(f"  [토큰 사용] total={token_usage['total_tokens']} (in={token_usage['input_tokens']}, out={token_usage['output_tokens']})")
    print(f"  [요약 응답]\n{final_text}\n")

    return save_trace_and_ledger(
        event=event,
        model_name=model_name,
        pre_filtered=False,
        tool_calls=tool_calls,
        approval_records=approval_records,
        final_decision=final_decision,
        summary=final_text,
        token_usage=token_usage,
    )


def save_trace_and_ledger(
    event: dict,
    model_name: str,
    pre_filtered: bool,
    tool_calls: list,
    approval_records: list,
    final_decision: str,
    summary: str,
    token_usage: dict,
) -> dict:
    """실행 추적 로그(traces/)를 저장하고 최신 장부(state_ledger.json)를 갱신합니다."""
    TRACES_DIR.mkdir(exist_ok=True)
    now = datetime.now()
    event_id = event.get("event_id", "UNKNOWN")

    trace = {
        "event_id": event_id,
        "executed_at": now.isoformat(),
        "model": model_name,
        "pre_filtered": pre_filtered,
        "final_decision": final_decision,
        "input_event": event,
        "tool_calls": tool_calls,
        "human_approvals": approval_records,
        "token_usage": token_usage,
        "agent_summary": summary,
    }

    trace_file = TRACES_DIR / f"{event_id}_{final_decision}_{now.strftime('%H%M%S')}.json"
    _save_json(trace_file, trace)

    # 도구 실행으로 갱신된 최신 장부를 다시 불러온 뒤 이벤트·거절 이력을 병합 저장
    ledger = _load_json(LEDGER_PATH)
    ledger.setdefault("processed_events", {})[event_id] = {
        "decision": final_decision,
        "cve_id": event.get("cve_id"),
        "processed_at": now.isoformat(),
        "trace_file": trace_file.name,
    }
    for rec in approval_records:
        if rec["decision"] == "reject":
            ledger.setdefault("rejected_actions", []).append(
                {
                    "event_id": event_id,
                    "tool": rec["tool"],
                    "args": rec["args"],
                    "reason": rec["reason"],
                    "rejected_at": now.isoformat(),
                }
            )
    _save_json(LEDGER_PATH, ledger)
    return trace


def main():
    parser = argparse.ArgumentParser(description="Meerkat: 1인 보안 담당자용 CVE·이상 로그 트리아지 에이전트")
    parser.add_argument("--model", choices=["dev", "prod"], default="dev", help="사용할 모델 등급 (dev=hydrogen, prod=neon)")
    parser.add_argument("--event", type=str, help="단일 이벤트 JSON 파일 경로 (미지정 시 events/ 전체 순차 실행)")
    parser.add_argument("--force", action="store_true", help="중복 사전 차단을 우회하고 강제 재분석 (개인화 검증용)")
    parser.add_argument("--reset", action="store_true", help="실행 전 장부·보고서·로그 초기화")
    args = parser.parse_args()

    if args.reset:
        reset_workspace()

    agent, model_name = build_meerkat_agent(model_tier=args.model)
    print(f"🐾 Meerkat 보안 트리아지 비서 시작 (모델: {model_name})\n")

    if args.event:
        event_files = [Path(args.event)]
    else:
        event_files = sorted(EVENTS_DIR.glob("*.json"))

    if not event_files:
        print("실행할 이벤트 파일이 없습니다.")
        return

    for path in event_files:
        process_event(path, agent, model_name, force=args.force)

    print("=" * 65)
    print("모든 이벤트 처리가 완료되었습니다. reports/ 및 traces/ 폴더를 확인하세요.")


if __name__ == "__main__":
    main()