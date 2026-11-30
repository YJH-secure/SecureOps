# SecureOps — 기본 프로젝트 최종 수행 현황

- 훈련 과정: KT 클라우드 사이버보안 부트캠프 / 1조 람쥐단
- 개발 기간: 2026.11.04 ~ 2026.11.30 (개발 동결)
- 최종 발표: 2026.12.01
- 팀 자체 평가: **7.5 / 10** (팀의 자체 평가이며 외부 평가 점수 아님)
- 코드 동결 기준 main: `0cab3a247d2143fc5556e37f6651440e109eef70`
- 자료 기준: 팀원 A~E 최종 마감 보고 및 제출 증거, 최종 발표 v9, 공개 PR 상태. 본 문서는 최종 현황 정리이며 신규 테스트 실행 보고가 아니다.

## 1. 프로젝트 범위와 운영 구조

가상 쇼핑몰의 보안 운영을 가정하고 Linux 서버의 설정 진단, 결과 검증·저장, 위험도 평가 및 승인형 조치를 하나의 운영 흐름으로 연결하는 것을 목표로 했다.

```mermaid
flowchart LR
    M["보안 관리자"] --> A["A: 인프라 / 읽기 전용 수집"]
    A --> B["B: 계정·인증 진단"]
    A --> C["C: 시스템·서비스 진단"]
    B --> D["D: 결과 검증·저장"]
    C --> D
    D --> V["Dashboard / 결과 조회"]
    D --> P["관리자 조치 승인"]
    P --> E["E: 백업·조치"]
    E --> R["재진단 / 필요 시 복구"]
    R --> D
```

위 그림은 목표 운영 구조다. 각 연결의 실제 검증 범위는 다음 표를 참조한다. 전체 운영 흐름이 공통 프로젝트 VM에서 완료되었다는 의미가 아니다.

## 2. 최종 성과 및 검증 범위

| 영역 | 확보한 결과 | 검증 경계 |
| --- | --- | --- |
| A: 네트워크 | VMware·GNS3·OPNsense 망 분리 및 접근통제, DNS 제한 경로 질의, FTPS 전송·무결성·영속화 | 팀원 실환경 증거 기준. DNS VM 최신 보고상 종료 상태; 비허용 출발지·일부 거부 시험은 별도 미실측 |
| A/C: WEB·DB·WAF | 로컬 웹 정상 응답, DB 조회, WAF 시험용 표식 차단 및 후속 정상 응답 | 동일 Rocky VM 루프백 및 DB 로컬 소켓; 망간 WEB→DB, HTTPS, CRS 및 일반 공격 방어 미검증 |
| B: 계정·인증 | SSH-01/02, ACC-01/02 진단 구현, 읽기 전용 수집기 및 신뢰성 검증, S2 설치·S3 사전 대조 | 신규 Central S4 미실행; SSH-01 조치 전 실환경 결과 확보, 공통 VM 조치·after 미실행 |
| C: 시스템·서비스 | FILE-01/SVC-01/FW-01/LOG-01 구현·실제 실행 증거 | SVC needs_review, FW·LOG 권한 관련 error 보존. 실행 성공과 보안 적합 여부 구분 |
| 실제 개별 중앙 진단 | Ubuntu·Rocky FILE-01 중앙 진단·저장·재조회 영상 및 증거 확보; 11/16 SSH-01 개별 중앙 E2E 과거 기록 보존 | 대상·항목별 별도 검증. 신규 A/B/D S4나 전체 8종 동시 운영 검증과 구분 |
| D: 결과 관리 | JSON v1.2 검증, CVSS v3.1 Base 계산기, ReportStore 저장·재조회, Central v0.3 격리 검증 및 배포 사전 검사 | 실제 S4는 운영 인증 적용 및 실행별 승인 기록 발급 전 개발 동결 |
| E: 승인형 조치 | 승인·백업·조치·재진단·복구 구조; FILE-01 개인 VMware 실제 조치·재진단·실패 복구 증거 | 개인 시험 환경과 공통 VM 구분. 공통 VM SSH-01 실제 조치 및 재진단 미실행 |
| Dashboard | 실제 Ubuntu/Rocky 보고서 사본 조회, MOCK 전후 비교, C 상세 근거 조회 | 읽기 전용 정적 화면. 실시간 운영 API 연동 미완료 |
| WebLab | 별도 격리 환경의 SQL Injection, HTML Injection/XSS 위험, 파일 업로드 검증 구조 분석 보고서 3건 | 원본 앱 패치 완료, XSS 실행 및 업로드 제한 우회 성공을 주장하지 않음. WAF 실증과 별개 |

### 검증 근거의 대표 수치

- DNS 제한 경로 기능 검증: 6/6 PASS (A 최종 보고 및 로그).
- A/B/D 격리 통합: 21 PASS, Linux 공식 runner: 19/19 PASS (B/D 최종 보고).
- B 단위 회귀: 203 OK (MOCK, 별도 정책 검증 브랜치 포함).
- Central 격리 사전 검증: 실제 Central 환경 import 20/20, schema 3/3, 운영 서명 공급자 후보 검사 9/9 (D 최종 보고; 실제 S4 미실행).
- E 회귀: 고정 커밋 기준 353 PASS (E 최종 보고; 실제 조치 횟수와 구분).
- CVSS 계산기는 FIRST 공식 사례 5건 대조 결과 일치 (D 검증 보고).

서로 다른 버전·환경·검증 범위의 시험 수치는 중복 합산하지 않는다. 원본 로그·보고서·비공개 증거는 팀 내부에 별도 보존하며 공개 저장소에 재업로드하지 않는다. WEB 실행 당시 manifest의 진행 기록 파일 1건 불일치 예외는 원본과 함께 보존한다. 이를 무결성 전건 통과로 표현하지 않는다.

## 3. 진단 기준과 위험도 평가의 분리

| 구분 | 의미 | 완료 범위 |
| --- | --- | --- |
| KISA 가이드 참고 진단 정책 | 보안 설정 적합 여부 판정, 결과 5상태 구분 | 8개 항목 기준 수립 및 구현 |
| SecureOps 자체 초기 우선순위 v1.1 | 항목별 High/Medium 초기 분류 | 상 4개·중 4개, 하 미배정. KISA 공식 등급 아님 |
| CVSS v3.1 Base | 취약 사례의 기술적 심각도 0.0~10.0 | 공식 계산·등급·Vector 저장 구현 및 검증 |
| 운영 조치 우선순위 | 자산 중요도, 망 위치, 노출, 보완통제 및 업무 영향 | 별도 관리 방향 수립; 종합 산정 공식·자동화 미확정 |

- 진단 상태: `pass / vulnerable / error / needs_review / not_applicable`.
- CVSS 평가 상태: `scored / pending / not_applicable`. 근거가 부족한 경우 점수 및 등급을 `null`로 유지한다.
- CVSS Base에는 자산 중요도나 망 위치를 임의 가산·차감하지 않는다. 이전 High/Medium을 CVSS 수치로 자동 변환하지 않는다.
- 조치 승인 여부와 실제 실행의 안전성은 진단 결과·점수와 별개로 검토한다.

정책 원문: [진단 기준표 v1.1](security-policy/vulnerability-checklist-v1.1.md) · [CVSS 평가 정책 v1.2](security-policy/cvss-scoring-policy-v1.2.md) · [JSON v1.2 계약](architecture/json-result-contract-v1.2.md).

## 4. GitHub 최종 개발 결과 찾기

동결 코드의 main 반영분과 별도 기능 브랜치의 미병합 제출본을 구분한다. 다음 링크는 주요 검토 경로이며, 팀원별 모든 증거가 GitHub에 공개되었다는 뜻은 아니다.

| 담당 | 주요 PR |
| --- | --- |
| A 인프라 / 수집 | [#9 인프라 문서](https://github.com/YJH-secure/SecureOps/pull/9), [#40 A SSH 연결](https://github.com/YJH-secure/SecureOps/pull/40) |
| B 계정·인증 | [#33 SSH-02](https://github.com/YJH-secure/SecureOps/pull/33), [#36 ACC-01/02](https://github.com/YJH-secure/SecureOps/pull/36), [#44 수집기](https://github.com/YJH-secure/SecureOps/pull/44) |
| C 시스템·서비스 | [#34 LOG-01 보완](https://github.com/YJH-secure/SecureOps/pull/34), [#50 WEB·DB·WAF 파일럿](https://github.com/YJH-secure/SecureOps/pull/50) |
| D 결과 통합 | [#42 C 수신 어댑터](https://github.com/YJH-secure/SecureOps/pull/42), [#45 A/B/D wrapper](https://github.com/YJH-secure/SecureOps/pull/45), [#47 B 수신 어댑터](https://github.com/YJH-secure/SecureOps/pull/47), [#48 Dashboard](https://github.com/YJH-secure/SecureOps/pull/48) |
| E 승인형 조치 | [#23 v1.2 연동](https://github.com/YJH-secure/SecureOps/pull/23), [#35 확장 구조](https://github.com/YJH-secure/SecureOps/pull/35), [#43 FILE-01 MOCK](https://github.com/YJH-secure/SecureOps/pull/43), [#49 실제 파일럿](https://github.com/YJH-secure/SecureOps/pull/49) |
| 교차 검증 및 문서 | [#26 SSH-01 중앙 실행](https://github.com/YJH-secure/SecureOps/pull/26), [#38 진행 현황](https://github.com/YJH-secure/SecureOps/pull/38), [#46 D/E 격리 검증](https://github.com/YJH-secure/SecureOps/pull/46) |

최신 #45~#50은 최종 점검 시점에 Open/Draft/미병합이다. 각 PR의 base/head 및 의존성은 해당 PR에서 확인한다. 원격 제출과 main 병합 및 전체 실환경 검증은 서로 다른 상태다.

## 5. 미완료 항목 및 후속 계획

| 우선순위 | 후속 목표 | 완료 판단 기준 |
| --- | --- | --- |
| 1 | 신규 Central S4 실환경 통합 | 운영 인증·실행별 승인 검증을 완료하고 승인된 대상의 실제 진단·저장·재조회 증거 확보 |
| 2 | 공통 VM 승인형 조치·재진단 | 조치 전후 및 필요 시 복구 상태를 승인된 시험 환경에서 증명 |
| 3 | 보안 인프라 확장 | WEB→DB 망간 연동, IDS, HTTPS 및 WAF 적용 범위 확대를 독립적으로 검증 |
| 4 | 운영 자동화 | 정기 점검, 운영 우선순위 정책 및 실시간 Dashboard 연동 검증 |

팀장 조건부 작업 승인은 확보했으나 시스템 내부 운영 인증과 실행별 승인 발급은 완료되지 않았다. 승인 절차의 우회나 가상 증거 생성 없이 개발 동결을 유지했다.

## 6. 제출 및 이력 보존

최종 결과보고서 PPT v9, 음성 포함 기능 시연 MP4, WebLab 분석 보고서 3건은 교육 과정의 별도 제출 자료로 준비했다. 공개 저장소에는 비공개 원본 증거, 인증 정보, 개인키 및 실제 계정 정보를 새로 게시하지 않는다.

기존 [진행 현황](project-status.md)과 [통합 게이트](integration-checklist.md)는 당시 기록으로 보존한다. 최종 완료 범위는 이 문서 기준으로 해석하되, 기존 정책·승인·인터페이스는 임의로 변경하지 않는다.
