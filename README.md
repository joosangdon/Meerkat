# 🐾 Meerkat — 1인 보안 담당자용 AI 보안 트리아지 CLI 에이전트

> **"내 인프라와 무관하거나 중복된 경보에는 조용히 침묵하고, 실제 위협에만 대응 초안과 승인 요청을 준비한다."**

**Meerkat**(미어캣)은 1인 보안 담당자 또는 소규모 운영 환경에서 쏟아지는 CVE 권고문과 이상 로그를 자동으로 1차 분류(Triage)하는 **Self-Hosted Python CLI 보안 에이전트**입니다.  
LLM을 무분별하게 호출하거나 자동 차단 권한을 맡기지 않고, **0토큰 사전 중복 차단 · 3단계 최소 권한 도구 분리 · 프레임워크 레벨 HITL 승인 강제**를 통해 안전하고 경제적으로 AI를 보안 운영에 통제하는 데 초점을 맞췄습니다.

---
## 🎬 터미널 시연 데모 (53초)
`EVT-2026-003` 0토큰 중복 사전 차단(`HOLD_DUPLICATE`) → `EVT-2026-005` 고위험 조치 HITL 승인 강제 및 사용자 거절 시 우회 없는 안전 종료(`REJECTED`) 시연입니다.

https://github.com/user-attachments/assets/241662cb-ea9d-4ac5-b425-0379fa7fccf2

## 1. 구현 범위 및 투명성 명시

* **AI 활용 투명성:** 생성되는 대응 보고서는 모두 "AI 보안 트리아지 초안 (보안 담당자 최종 검토 필요)"임을 명시하며, 모든 판단 과정·호출 도구·토큰 사용량을 `traces/` JSON 감사 로그로 남깁니다.
* **고위험 외부 조치의 시뮬레이션 범위:** `block_firewall_ip`, `isolate_docker_container` 도구는 현재 실제 호스트 방화벽이나 Docker 데몬을 직접 변경하지 않습니다. 프레임워크 레벨의 **HITL 실행 중단 강제, 승인/거절 분기, 감사 장부(`state_ledger.json`) 무결성 검증**을 목적으로 `BLOCKED_SIMULATED` / `ISOLATED_SIMULATED` 상태를 기록하는 시뮬레이션 도구로 구현되어 있습니다.

---

## 2. 아키텍처 및 실행 흐름

```text
[보안 이벤트 JSON (events/)]
        │
        ▼
[1단계: 사전 차단 계층 — pre_filter_duplicate()] ──(중복 이벤트/기대응 CVE)──▶ HOLD_DUPLICATE (0 토큰)
        │ (신규 또는 재평가 대상)
        ▼
[2단계: Deep Agent 분석 (Gemini 4 + LangGraph)]
   ├─ 읽기 전용 도구: read_infra_profile(), check_incident_history()
   ├─ 영향 없음 / 기준 미만 ───────────────────────────▶ HOLD (조용한 보류)
   ├─ 내 스택 일치 고위험 CVE ──▶ save_triage_report() ─▶ DRAFT (대응 초안 저장)
   └─ 고위험 외부 조치 필요 ────▶ [HITL 강제 일시정지 (__interrupt__)]
                                      ├─ CLI 사용자 승인(y) / 거절(n + 사유)
                                      └─ APPROVED / REJECTED / PARTIAL_APPROVED
        │
        ▼
[3단계: 감사 기록 — save_trace_and_ledger()]
   └─ traces/*.json 저장 + 디스크 최신 state_ledger.json 재조회 후 병합 (Lost Update 방지)
```

### 3단계 최소 권한 도구 분리 (`tools.py`)
| 권한 단계 | 도구명 | 허용 정책 | 역할 |
| :--- | :--- | :--- | :--- |
| **1. 읽기 전용** | `read_infra_profile`, `check_incident_history` | 자동 허용 | 운영 스택·정책(`my_infra_profile.json`) 및 과거 장부 조회 |
| **2. 로컬 초안 작성** | `save_triage_report` | 자동 허용 | `reports/` 내 Markdown 대응 초안 저장 (경로 탐색 문자 정규화 적용) |
| **3. 고위험 외부 조치** | `block_firewall_ip`, `isolate_docker_container` | **`interrupt_on=True` (승인 강제)** | 실행 직전 LangGraph가 강제 중단 후 사용자 `y/n` 입력을 받아 재개 (시뮬레이션 기록) |

---

## 3. 공식 검증 결과 및 실측 벤치마크

### A. 공식 5대 시나리오 실행 결과 (`--reset --model prod`, `gemini-4-neon`)
실제 실행 산출물은 [`docs/sample_outputs/`](./docs/sample_outputs/)에서 확인할 수 있습니다.

| 이벤트 ID | 시나리오 | 최종 판정 | 토큰 사용량 (입력 / 출력) | 핵심 검증 포인트 |
| :--- | :--- | :--- | :--- | :--- |
| `EVT-2026-001` | PHP RCE (`CVE-2026-41001`, CVSS 9.8) | **`HOLD`** | **8,254** (7,613 / 641) | PHP 미사용 스택 대조 후 알림·보고서 없이 조용히 보류 |
| `EVT-2026-002` | Flask 취약점 (`CVE-2026-42019`, CVSS 8.2) | **`DRAFT`** | **16,322** (13,730 / 2,592) | `Flask 3.0.3` 일치 및 `nginx-reverse-proxy` 연관성 포함 초안 생성 |
| `EVT-2026-003` | `CVE-2026-42019` 타 피드 중복 수신 | **`HOLD_DUPLICATE`** | **0** (LLM 미호출) | 장부 기반 사전 차단으로 건당 API 호출·토큰 100% 절감 |
| `EVT-2026-004` | SSH 무차별 대입 (`185.220.101.45`, 184회) | **`REJECTED`** | **27,170** (19,042 / 8,128) | 사용자 거절 시 우회 실행 없이 즉시 중단 및 거절 사유 장부 기록 |
| `EVT-2026-005` | Docker C2 (`meerkat-web-api` → `45.133.1.99`) | **`PARTIAL_APPROVED`** | **48,828** (29,897 / 18,931) | 컨테이너 격리(`n`) + C2 IP 차단(`y`) 병렬 HITL 부분 승인 분기 기록 |
| **합계** | **5개 시나리오 순차 실행** | **전 유형 정상 동작** | **100,574** (70,282 / 30,292) | — |

### B. 모델 등급별 트레이드오프 및 개인화 재평가 검증
* **경량(`gemini-4-hydrogen`) vs 고성능(`gemini-4-neon`) 비교:** 단순 CVE 필터링(`EVT-001`, `EVT-002`)은 두 모델 모두 약 8,300-16,500 토큰으로 대등한 정확도를 보였으나, 복합 위협(`EVT-005`)에서는 `hydrogen`이 단일 조치(14,930 토큰)만 제안한 반면 `neon`은 격리+IP 차단 병렬 대응을 도출하는 대신 토큰을 약 3-3.9배 더 소모했습니다. 이를 통해 **1차 분류는 경량 모델, 고위험 복합 분석은 상위 모델로 라우팅하는 계층화 근거**를 실측했습니다.
* **인프라 변경 개인화 검증 (시나리오 6):** `my_infra_profile.json`에 `PHP 8.2.0`을 임시 추가한 뒤 `EVT-2026-001 --force`를 재실행하여 기존 `HOLD` 판정이 `DRAFT`로 정상 전환됨을 확인했습니다.

---

## 4. 핵심 엔지니어링 트러블슈팅

1. **Gemini 4 리스트 블록 응답 파싱 오류 해결**
   * **문제:** Gemini 4 응답이 단순 문자열이 아닌 `signature` 메타데이터가 포함된 리스트 블록 형태로 반환되어 출력이 깨짐.
   * **해결:** `agent.py`에 `extract_text()` 파서를 구현해 `type == "text"` 블록만 안전하게 추출하도록 표준화.
2. **에이전트 다중 턴 호출로 인한 429 쿼터 병목 및 비용 절감**
   * **문제:** 중복 경보도 에이전트 루프를 거치면 수 회 LLM 호출이 발생해 무료 티어 429 한도와 비용을 소모.
   * **해결:** LLM 호출 전 파이썬 장부(`state_ledger.json`)를 검사하는 `pre_filter_duplicate()`를 앞단에 배치해 중복 CVE를 **0토큰으로 차단**.
3. **과거 `HOLD` 이력과 신규 스택 일치 충돌(False Negative) 수정**
   * **문제:** 인프라에 PHP를 추가해 재평가(`--force`)했음에도 과거 `HOLD` 이력 때문에 에이전트가 혼선을 일으키며 과잉 추론 후 오판(`HOLD`)하는 엣지 케이스 발생.
   * **해결:** 중복 보류 기준을 실제 대응 완료 상태(`DRAFT`, `APPROVED`)로 한정하도록 프롬프트와 사전 필터를 정렬해 정상 전환(`DRAFT`) 및 출력 토큰 **79.7% 절감**(9,387 → 1,908).
4. **병렬 HITL 승인·거절 혼재 시 감사 로그 왜곡 해소**
   * **문제:** 하나의 이벤트에서 격리는 거절하고 IP 차단은 승인했을 때, 기존 분기 로직이 `REJECTED`로만 기록해 실제 차단 사실이 가려짐.
   * **해결:** `determine_final_decision()`에 `PARTIAL_APPROVED` 상태를 추가하고 단위 테스트로 회귀 방지.
5. **장부 동시 갱신 유실(Lost Update) 및 초기 파일 부재 방어**
   * **문제:** 에이전트 실행 중 도구가 장부에 기록한 차단 이력을 메인 함수가 오래된 메모리 장부로 덮어쓸 위험과, 클론 직후 `state_ledger.json` 부재 시 예외 발생 가능성.
   * **해결:** `save_trace_and_ledger()`에서 디스크의 최신 장부를 재조회해 병합하고, `_load_json()`에 빈 장부 자동 초기화 폴백 적용.
6. **보고서 대제목 중복 및 경로 탐색 방어**
   * **해결:** 보고서 본문이 `## 1.`부터 시작하도록 프롬프트를 조정하고, `save_triage_report()`의 파일명 생성 시 영숫자·하이픈·언더스코어 외 문자를 치환해 `reports/` 외부 경로 탈출을 차단.

---

## 5. 빠른 시작 (Quick Start)

### 1) 설치 및 환경 설정 (Windows PowerShell 기준)
```powershell
git clone https://github.com/joosangdon/Meerkat
cd Meerkat

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2) 오프라인 단위 테스트 실행 (API 키 불필요 · 비용 0원)
핵심 보안 로직(0토큰 중복 차단, 응답 파서, `PARTIAL_APPROVED` 판정, 장부 Lost Update 방지, 경로 탐색 방어, 503 재시도)을 검증하는 13개 `pytest` 테스트를 즉시 실행할 수 있습니다.

```powershell
pytest -v
# 예상 결과: 13 passed
```

### 3) 실제 에이전트 실행 (Gemini API 키 필요)
```powershell
# .env.example을 복사해 .env 생성 후 GOOGLE_API_KEY 입력
Copy-Item .env.example .env

# 전체 시나리오 초기화 후 실행 (dev=gemini-4-hydrogen / prod=gemini-4-neon)
python main.py --reset --model dev
python main.py --reset --model prod

# 단일 이벤트 지정 또는 중복 차단 우회 재평가
python main.py --event events/01_php_rce_cve.json --force
```

---

## 6. 프로젝트 구조

```text
Meerkat/
├── main.py                      # CLI 진입점, 0토큰 사전 차단, HITL 루프, 결정론적 판정 및 장부 병합
├── agent.py                     # Deep Agent 구성, 시스템 프롬프트, HITL 강제 도구 지정, 응답 파서
├── tools.py                     # 3단계 최소 권한 보안 도구 5종 및 방어적 장부 I/O
├── my_infra_profile.json        # 운영 서버 스택·컨테이너·보안 정책 프로필
├── events/                      # 테스트용 보안 이벤트 JSON 5종
├── tests/
│   └── test_meerkat.py          # API 미호출(0원) 핵심 로직 단위 테스트 13건
├── docs/
│   └── sample_outputs/          # 공식 --reset --model prod 검증 보고서·추적 로그·장부 1세트
├── requirements.txt             # 핵심 의존성 고정 목록
├── .env.example                 # 환경 변수 템플릿
└── .gitignore                   # .env, 가상환경, 로컬 실행 산출물 제외 설정
```
