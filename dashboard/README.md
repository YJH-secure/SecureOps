# SecureOps D ReportStore Dashboard

D ReportStore의 JSON v1.2 보고서를 읽기 전용으로 조회하는
정적 HTML Dashboard입니다.

## 기능

- 대상 서버별 진단 이력 조회
- 진단 상태 집계 및 이행률 표시
- CVSS pending, null, 0.0 구분
- 동일 대상의 이전/이후 진단 결과 비교
- C FILE-01 상세 근거 선택적 표시
- 원본 JSON 선택적 표시
- 합성 MOCK 시연 지원

## 실행 환경

- Python 3.14.2 검증 완료
- jsonschema 4.25.1 테스트 환경
- Microsoft Edge 브라우저 UI 검증 완료
- D Core 기준: 0cab3a247d2143fc5556e37f6651440e109eef70

## 합성 MOCK 시연

저장소 루트에서 PowerShell을 실행합니다.

    $env:PYTHONPATH = (Get-Location).Path
    Set-Location dashboard
    python -B -X utf8 demo_dashboard.py
    Start-Process ".\dist\index.html"

생성된 HTML은 합성 MOCK 자료이며 실제 운영 결과가 아닙니다.

## 승인된 ReportStore 사본 조회

    python -B -X utf8 reportstore_dashboard.py --store-copy "<copy-path>" --target "<target-id>" --output ".\dist\review.html"

- --target을 반복하여 여러 대상을 지정할 수 있습니다.
- --scan-id로 특정 진단을 선택할 수 있습니다.
- --include-c-details로 C 상세 근거를 포함할 수 있습니다.
- --include-original로 전체 원본 JSON을 포함할 수 있습니다.
- 두 포함 옵션은 기본적으로 비활성화됩니다.
- 출력 파일은 입력 저장소 외부에 생성해야 합니다.

기본 출력에도 내부 식별자가 포함될 수 있으므로 공유 전에
비식별 처리 및 접근 범위를 확인해야 합니다.

## 자동화 테스트

저장소 루트에서 실행합니다.

    $env:PYTHONPATH = (Get-Location).Path
    Set-Location dashboard
    python -B -X utf8 -m unittest -v test_reportstore_dashboard

## 검증 이력

2026-11-29 별도 격리 최종 후보 기준:

- 기존 D 자동화: 10 PASS
- C 상세 생성기: 8 PASS
- 기존 D Edge UI: 11항목 PASS
- C 상세 Edge UI: 6항목 PASS
- v02 보충 Edge UI: 3항목 PASS

실제 Ubuntu/Rocky 과거 E2E 회수 보고서 사본 검증:

- 기본 데이터 대조: 57 PASS
- C 상세 데이터 대조: 38 PASS
- 입력 보고서 원본 해시 보존
- C 담당 독립 교차검증 완료

## 책임 및 운영 범위

Dashboard는 읽기 전용 조회 기능입니다.

D Core, JSON v1.2 및 ReportStore의 기존 계약을 변경하지 않습니다.
A/B/C/E 모듈의 실행 또는 보안 조치를 수행하지 않습니다.

실제 보고서 사본 조회와 운영 ReportStore 실시간 연결은
서로 다른 검증 범위입니다.

실제 SSH, VM, 운영 API 연결은 본 Dashboard 검증 범위에
포함되지 않습니다.

실제 보고서 원본과 민감한 검증 증거는 Git 저장소에 포함하지 않습니다.

## C 상세 및 전체 회귀 검증

저장소 루트에서 PowerShell을 실행합니다.

    $env:PYTHONPATH = (Get-Location).Path
    $env:PYTHONUTF8 = "1"
    $env:PYTHONDONTWRITEBYTECODE = "1"
    Set-Location dashboard

C 테스트는 PYTHONPATH를 단일 저장소 루트로 유지하고
verification-tests 경로를 Python sys.path에 추가하여 실행합니다.

    import sys
    import unittest
    from pathlib import Path

    sys.path.insert(0, str(Path.cwd()))
    sys.path.insert(0, str(Path.cwd().parent / "verification-tests"))

    unittest.main(module=None, argv=[
        "unittest", "-v",
        "test_reportstore_dashboard",
        "test_c_dashboard_candidate.CDetailExporterTests"
    ])

Edge 검증은 SECUREOPS_DASH_EDGE에 설치된 Edge 실행 파일을
지정한 후 수행합니다.

    python -B -X utf8 test_reportstore_dashboard.py

C 브라우저 테스트는 위 Python 로더에서 다음 선택자를 사용합니다.

- test_c_dashboard_candidate.CDetailBrowserTests
- test_c_dashboard_v02_additional.V02AdditionalChecks

## CSS 의존성

기존 검증된 생성기와 CSS의 바이트를 유지하기 위해 다음
상대 경로를 보존합니다.

    SecureOps_D_Dashboard_MVP_Day1_20261123_091848/dashboard.css

해당 디렉터리에는 필요한 CSS만 포함합니다.

## 신규 Git Worktree 회귀 검증

2026-11-29 / main 0cab3a2 기준:

- D 자동화 10건 PASS
- C 상세 생성기 8건 PASS
- D Edge UI 11항목 PASS
- C 상세 Edge UI 6건 PASS
- v02 보충 Edge UI 3건 PASS
- 모든 최종 실행 종료 코드 0

최초 실행에서 CSS 누락 및 다중 PYTHONPATH 설정 오류가
발생했으나 의존성 복원과 실행 환경 수정으로 해결했습니다.
제품 로직과 테스트 기대값은 변경하지 않았습니다.
