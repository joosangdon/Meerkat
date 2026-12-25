import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from langchain_core.messages import AIMessage

# 어느 위치에서 pytest를 실행해도 상위 프로젝트 모듈을 찾을 수 있도록 경로 추가
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import main
import tools
from agent import extract_text


# 1. 0토큰 사전 중복 차단 (트러블슈팅 #2, #4 검증)
def test_pre_filter_blocks_same_event_id():
    ledger = {
        "processed_events": {
            "EVT-2026-002": {"cve_id": "CVE-2026-42019", "decision": "DRAFT"}
        }
    }
    event = {"event_id": "EVT-2026-002", "cve_id": "CVE-2026-42019"}
    reason = main.pre_filter_duplicate(event, ledger)
    assert reason is not None
    assert "EVT-2026-002" in reason


def test_pre_filter_blocks_duplicate_cve_already_handled():
    ledger = {
        "processed_events": {
            "EVT-2026-002": {"cve_id": "CVE-2026-42019", "decision": "DRAFT"}
        }
    }
    event = {"event_id": "EVT-2026-003", "cve_id": "CVE-2026-42019"}
    reason = main.pre_filter_duplicate(event, ledger)
    assert reason is not None
    assert "CVE-2026-42019" in reason


def test_pre_filter_allows_reevaluation_when_previous_was_hold():
    """과거에 HOLD였던 CVE는 인프라 스택 변경 시 재평가할 수 있어야 함."""
    ledger = {
        "processed_events": {
            "EVT-2026-001": {"cve_id": "CVE-2026-41001", "decision": "HOLD"}
        }
    }
    event = {"event_id": "EVT-2026-099", "cve_id": "CVE-2026-41001"}
    assert main.pre_filter_duplicate(event, ledger) is None


# 2. Gemini 4 리스트 블록 파서 (트러블슈팅 #1 검증)
def test_extract_text_handles_gemini4_blocks_and_strips_signature():
    raw_blocks = [
        {"type": "text", "text": "  취약점 분석 요약입니다.  ", "signature": "noisy_sig_123"},
        {"type": "thinking", "text": "내부 추론은 제외"},
        {"type": "text", "text": "패치를 권장합니다."},
    ]
    assert extract_text(raw_blocks) == "취약점 분석 요약입니다.\n패치를 권장합니다."
    assert extract_text("  단순 문자열  ") == "단순 문자열"


# 3. 결정론적 최종 판정 (트러블슈팅 #5 검증)
@pytest.mark.parametrize(
    "approval_records, called_names, expected",
    [
        (
            [{"decision": "approve"}, {"decision": "reject"}],
            ["isolate_docker_container", "block_firewall_ip"],
            "PARTIAL_APPROVED",
        ),
        ([{"decision": "reject"}], ["block_firewall_ip"], "REJECTED"),
        ([{"decision": "approve"}], ["isolate_docker_container"], "APPROVED"),
        ([], ["read_infra_profile", "save_triage_report"], "DRAFT"),
        ([], ["read_infra_profile", "check_incident_history"], "HOLD"),
    ],
)
def test_determine_final_decision(approval_records, called_names, expected):
    assert main.determine_final_decision(approval_records, called_names) == expected


# 4. 장부 자동 초기화 및 Lost Update 방지 검증
def test_save_trace_and_ledger_preserves_tool_updates(tmp_path, monkeypatch):
    ledger_path = tmp_path / "state_ledger.json"
    traces_dir = tmp_path / "traces"

    monkeypatch.setattr(tools, "LEDGER_PATH", ledger_path)
    monkeypatch.setattr(main, "LEDGER_PATH", ledger_path)
    monkeypatch.setattr(main, "TRACES_DIR", traces_dir)

    # 파일이 없는 상태에서 고위험 조치 도구가 먼저 장부에 IP 차단을 기록
    msg = tools.block_firewall_ip.invoke(
        {"ip_address": "45.133.1.99", "reason": "C2 통신 차단"}
    )
    assert "45.133.1.99" in msg

    # 이어서 main의 장부 병합 저장이 실행되어도 기존 blocked_ips가 덮어써지지 않아야 함
    main.save_trace_and_ledger(
        event={"event_id": "EVT-2026-005", "cve_id": None},
        model_name="test-model",
        pre_filtered=False,
        tool_calls=[{"name": "block_firewall_ip", "args": {"ip_address": "45.133.1.99"}}],
        approval_records=[
            {"tool": "block_firewall_ip", "args": {"ip_address": "45.133.1.99"}, "decision": "approve", "reason": "승인"},
            {"tool": "isolate_docker_container", "args": {"container_name": "meerkat-web-api"}, "decision": "reject", "reason": "서비스 영향"},
        ],
        final_decision="PARTIAL_APPROVED",
        summary="부분 승인 완료",
        token_usage={"input_tokens": 100, "output_tokens": 50, "total_tokens": 150},
    )

    saved_ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert len(saved_ledger["blocked_ips"]) == 1
    assert saved_ledger["blocked_ips"][0]["ip_address"] == "45.133.1.99"
    assert saved_ledger["processed_events"]["EVT-2026-005"]["decision"] == "PARTIAL_APPROVED"
    assert len(saved_ledger["rejected_actions"]) == 1


# 5. 보고서 저장 경로 탐색(Path Traversal) 방어 검증
def test_save_triage_report_prevents_path_traversal(tmp_path, monkeypatch):
    reports_dir = tmp_path / "reports"
    monkeypatch.setattr(tools, "REPORTS_DIR", reports_dir)

    result = tools.save_triage_report.invoke(
        {
            "cve_id": "../../evil_cve",
            "title": "경로 탈출 시도 테스트",
            "markdown_content": "## 1. 테스트",
        }
    )

    created_files = list(reports_dir.glob("*.md"))
    assert len(created_files) == 1
    assert created_files[0].resolve().parent == reports_dir.resolve()
    assert "보고서 저장 완료" in result


# 6. 토큰 집계 및 503 일시 오류 재시도 검증
def test_extract_trace_metrics_sums_usage_safely():
    messages = [
        AIMessage(
            content="step 1",
            tool_calls=[{"name": "read_infra_profile", "args": {}, "id": "call_1"}],
            usage_metadata={"input_tokens": 100, "output_tokens": 20, "total_tokens": 120},
        ),
        AIMessage(content="step 2"),  # usage_metadata가 없는 경우 방어 확인
    ]
    tool_calls, usage = main.extract_trace_metrics(messages)
    assert [tc["name"] for tc in tool_calls] == ["read_infra_profile"]
    assert usage == {"input_tokens": 100, "output_tokens": 20, "total_tokens": 120}


def test_invoke_with_retry_recovers_on_503(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda _: None)
    fake_agent = MagicMock()
    fake_agent.invoke.side_effect = [Exception("503 Service Unavailable"), {"ok": True}]

    result = main.invoke_with_retry(fake_agent, {}, {}, max_retries=2)
    assert result == {"ok": True}
    assert fake_agent.invoke.call_count == 2