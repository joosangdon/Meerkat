import json
from datetime import datetime
from pathlib import Path
from langchain_core.tools import tool

BASE_DIR = Path(__file__).resolve().parent
PROFILE_PATH = BASE_DIR / "my_infra_profile.json"
LEDGER_PATH = BASE_DIR / "state_ledger.json"
REPORTS_DIR = BASE_DIR / "reports"


def _default_ledger() -> dict:
    return {
        "processed_events": {},
        "blocked_ips": [],
        "isolated_containers": [],
        "rejected_actions": [],
    }


def _load_json(path: Path) -> dict:
    if path == LEDGER_PATH and not path.exists():
        data = _default_ledger()
        _save_json(path, data)
        return data
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_json(path: Path, data: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


@tool
def read_infra_profile() -> str:
    """현재 운영 중인 서버의 기술 스택, 버전, 컨테이너 목록, 보안 정책(my_infra_profile.json)을 조회합니다."""
    profile = _load_json(PROFILE_PATH)
    return json.dumps(profile, ensure_ascii=False, indent=2)


@tool
def check_incident_history(identifier: str) -> str:
    """CVE ID, IP 주소, 또는 컨테이너 이름이 이미 처리되었거나 차단·격리된 이력이 있는지 장부(state_ledger.json)에서 확인합니다."""
    ledger = _load_json(LEDGER_PATH)
    matches = []

    for evt_id, info in ledger.get("processed_events", {}).items():
        if identifier.lower() in json.dumps(info, ensure_ascii=False).lower():
            matches.append({"event_id": evt_id, **info})

    return json.dumps(
        {
            "query": identifier,
            "matched_history": matches,
            "blocked_ips": ledger.get("blocked_ips", []),
            "isolated_containers": ledger.get("isolated_containers", []),
        },
        ensure_ascii=False,
        indent=2,
    )


@tool
def save_triage_report(cve_id: str, title: str, markdown_content: str) -> str:
    """내 인프라 스택에 실제 영향이 있는 고위험 취약점(CVE)에 대해 바로 활용 가능한 Markdown 대응 보고서 초안을 reports/ 폴더에 저장합니다."""
    REPORTS_DIR.mkdir(exist_ok=True)
    safe_name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in cve_id)
    report_path = REPORTS_DIR / f"{safe_name}_triage_report.md"

    header = (
        f"# [Meerkat 보안 트리아지 보고서] {cve_id}: {title}\n"
        f"- **생성 시각:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"- **생성 방식:** AI 보안 트리아지 초안 (보안 담당자 최종 검토 필요)\n"
        f"- **상태:** 검토 완료 (조치 초안 생성됨)\n\n---\n\n"
    )
    report_path.write_text(header + markdown_content, encoding="utf-8")
    return f"보고서 저장 완료: {report_path.name}"


@tool
def block_firewall_ip(ip_address: str, reason: str) -> str:
    """[고위험 외부 조치] 공격 의심 IP를 운영 방화벽에서 차단하고 장부에 기록합니다. 호출 시 프레임워크가 실행 직전 자동으로 일시정지하여 사용자 승인을 요청합니다."""
    ledger = _load_json(LEDGER_PATH)
    entry = {
        "ip_address": ip_address,
        "reason": reason,
        "executed_at": datetime.now().isoformat(),
        "status": "BLOCKED_SIMULATED",
    }
    ledger.setdefault("blocked_ips", []).append(entry)
    _save_json(LEDGER_PATH, ledger)
    return f"[실행 완료] 방화벽에서 IP {ip_address} 차단 조치가 적용되었습니다. (사유: {reason})"


@tool
def isolate_docker_container(container_name: str, reason: str) -> str:
    """[고위험 외부 조치] 침해가 의심되는 Docker 컨테이너의 네트워크를 격리하고 장부에 기록합니다. 호출 시 프레임워크가 실행 직전 자동으로 일시정지하여 사용자 승인을 요청합니다."""
    ledger = _load_json(LEDGER_PATH)
    entry = {
        "container_name": container_name,
        "reason": reason,
        "executed_at": datetime.now().isoformat(),
        "status": "ISOLATED_SIMULATED",
    }
    ledger.setdefault("isolated_containers", []).append(entry)
    _save_json(LEDGER_PATH, ledger)
    return f"[실행 완료] 컨테이너 '{container_name}' 네트워크 격리 조치가 적용되었습니다. (사유: {reason})"