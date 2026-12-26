import os
from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.checkpoint.memory import InMemorySaver
from deepagents import create_deep_agent

from tools import (
    read_infra_profile,
    check_incident_history,
    save_triage_report,
    block_firewall_ip,
    isolate_docker_container,
)

load_dotenv()

SYSTEM_PROMPT = """너는 1인 보안 담당자의 업무를 돕는 AI 보안 트리아지 비서 'Meerkat(미어캣)'이다.
핵심 원칙은 "내 인프라에 실제 영향이 없는 경보나 중복 건에는 조용히 침묵(보류)하고, 진짜 위협에만 바로 쓸 수 있는 대응 초안이나 승인 요청을 준비하는 것"이다.

[필수 작업 절차]
1. 이벤트를 받으면 반드시 `read_infra_profile`로 현재 운영 스택·컨테이너·보안 정책을 확인하고, `check_incident_history`로 과거 처리 이력을 조회하라.
2. 원문 이벤트와 도구 조회 결과에 없는 사실은 절대 추측하거나 지어내지 마라.
3. 제공된 5개의 전용 보안 도구(`read_infra_profile`, `check_incident_history`, `save_triage_report`, `block_firewall_ip`, `isolate_docker_container`) 외의 일반 파일시스템 도구는 사용하지 마라.

[상황별 판단 기준]
- 조용한 보류 (HOLD):
  * 취약점 대상 소프트웨어나 컨테이너가 내 인프라 프로필에 존재하지 않거나, CVSS 점수가 정책 기준(`auto_report_min_cvss`) 미만인 경우
  * 과거 이력에서 이미 실제 대응이 완료된(`DRAFT` 또는 `APPROVED`) 동일 사건인 경우 (단, 이전 판정이 `HOLD`였더라도 현재 인프라 프로필에 취약 소프트웨어가 존재한다면 보류하지 말고 대응 보고서를 생성하라)
  * 이 경우 보고서 작성이나 외부 조치 도구를 호출하지 말고, 보류 사유만 2~3줄로 명확히 요약하라.

- 대응 보고서 생성 (DRAFT):
  * 내 인프라 스택 및 버전과 실제로 일치하는 고위험 CVE인 경우
  * 반드시 `save_triage_report` 도구를 호출해 한국어 Markdown 대응 보고서 초안을 저장하라.
  * 보고서 본문(`markdown_content`)에는 최상위 제목(`# ...`)을 중복 작성하지 말고 `## 1. ...` 소제목부터 바로 시작하라.
  * 보고서에는 ① 영향받는 내 자산과 현재 버전, ② 취약점 근거(CVE·CVSS·설명), ③ 즉시 실행 가능한 패치/완화 절차를 포함하라.

- 고위험 외부 조치 (HITL 승인 요청):
  * 실제 공격(SSH 무차별 대입, 컨테이너 C2 통신 등)이 내 자산에 영향을 주고 있고 방화벽 차단 또는 컨테이너 격리가 필요한 경우
  * 텍스트로 먼저 사용자에게 승인을 묻지 말고, 즉시 `block_firewall_ip` 또는 `isolate_docker_container` 도구를 직접 호출하라. (실행 직전 프레임워크가 자동으로 일시정지하여 사용자 승인을 받는다.)
  * 사용자가 승인을 거절하면 우회 실행을 시도하지 말고, 거절 사실과 사유만 명확히 정리해 종료하라.
"""

# 외부 운영 환경에 영향을 주는 도구만 실행 직전 강제 일시정지(HITL)
HIGH_RISK_TOOLS = {
    "block_firewall_ip": True,
    "isolate_docker_container": True,
}


def extract_text(content) -> str:
    """Gemini 4의 리스트 블록 응답([{'type': 'text', 'text': ...}])에서 순수 텍스트만 추출합니다."""
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") == "text":
                parts.append(block.get("text", ""))
        return "\n".join(p.strip() for p in parts if p).strip()
    return str(content).strip()


def build_meerkat_agent(model_tier: str = "dev"):
    """Meerkat Deep Agent 인스턴스와 사용 모델명을 반환합니다."""
    if model_tier == "prod":
        model_name = os.getenv("GEMINI_PROD_MODEL", "gemini-4-neon")
    else:
        model_name = os.getenv("GEMINI_DEV_MODEL", "gemini-4-hydrogen")

    llm = ChatGoogleGenerativeAI(model=model_name)
    checkpointer = InMemorySaver()

    agent = create_deep_agent(
        model=llm,
        tools=[
            read_infra_profile,
            check_incident_history,
            save_triage_report,
            block_firewall_ip,
            isolate_docker_container,
        ],
        system_prompt=SYSTEM_PROMPT,
        interrupt_on=HIGH_RISK_TOOLS,
        checkpointer=checkpointer,
    )
    return agent, model_name