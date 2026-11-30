# SecureOps

### Linux 서버 취약점 자동 진단 및 보안 조치 관리 시스템

**KT 클라우드 사이버보안 부트캠프 · 1조 람쥐단 · 6인 팀 프로젝트**

개발 기간: 2026.11.04 ~ 2026.11.30 | 최종 발표: 2026.12.01

> **기본 프로젝트 개발 동결 (2026-11-30).** 주요 기능의 구현 및 개별 검증 근거를 확보했다. 신규 Central S4 실환경 통합과 공통 VM의 SSH-01 실제 조치는 미실행 상태다. 최신 기능의 일부는 별도 Draft PR에 보존되어 있으며 main만으로 전체 결과를 재현할 수 있는 상태는 아니다.
>
> **[최종 수행 현황 및 검증 범위](docs/final-project-status-20261201.md)** · [주요 Pull Requests](https://github.com/YJH-secure/SecureOps/pulls) · 팀 자체 평가 **7.5/10**

## 1. 프로젝트 소개

가상 쇼핑몰 S사를 중심으로, 여러 Linux 서버의 보안 설정을 일관된 기준으로 점검하고 결과를 한곳에서 관리하는 보안 운영 시스템을 설계했다.

SecureOps의 목표는 취약점 발견에서 끝나는 것이 아니라, 기술적 심각도 평가와 관리자 승인, 안전한 변경, 재진단 및 필요 시 복구까지 연결하는 것이다.

- **진단:** 읽기 전용 수집 및 계정·인증·시스템·서비스 점검
- **관리:** 공통 JSON v1.2, CVSS v3.1, 결과 저장·조회 및 Dashboard
- **조치:** 승인된 범위의 변경, 백업, 재진단, 실패 시 복구
- **신뢰성:** 증거 보존, 오류 상태 구분, 독립 교차 검증

## 2. 시스템 구조

```mermaid
flowchart LR
    M["보안 관리자"] --> A["A · 중앙 수집"]
    A --> B["B · 계정 진단"]
    A --> C["C · 시스템 진단"]
    B --> D["D · 검증 / 평가 / 저장"]
    C --> D
    D --> V["Dashboard"]
    D --> P["관리자 승인"]
    P --> E["E · 백업 / 조치"]
    E --> R["재진단 / 필요 시 복구"]
    R --> D
```

*목표 운영 흐름이며 모든 연결이 실제 공통 VM에서 검증 완료되었다는 의미는 아니다.*

실습 인프라는 VMware의 Linux VM과 GNS3 네트워크, OPNsense를 활용해 관리망·DMZ·내부망·외부 시험망을 분리했다. WebLab은 별도의 격리 실습 환경이다.

**기술 환경:** Ubuntu 24.04.5 LTS, Rocky Linux 9.8, Python, Bash, SSH, JSON Schema, Git/GitHub, VMware, GNS3, OPNsense, Apache, MariaDB, FTPS, ModSecurity.

## 3. 최종 구현 및 검증 결과

| 영역 | 확보한 성과 | 검증 범위 |
| --- | --- | --- |
| 인프라 | 망 분리, DNS 6/6, FTPS 실제 전송·무결성·영속화 | 실습 VM |
| WEB·DB·WAF | 정상 웹 응답, DB 조회, 시험용 WAF 차단 | 동일 VM 로컬 검증 |
| B/C 진단 | 계정·인증 4종, 시스템·서비스 4종 | 구현 및 항목별 검증 |
| 중앙 진단 | Ubuntu·Rocky FILE-01 진단·저장·재조회 | 실제 개별 E2E |
| 결과 통합 | JSON v1.2, CVSS v3.1, ReportStore, Central v0.3 | 구현 및 격리 통합·사전 검증 |
| 보안 조치 | FILE-01 실제 조치·재진단·롤백 | 개인 VMware 시험 |
| Dashboard | 보고서 사본 조회, MOCK 전후 비교 | 읽기 전용 UI |
| WebLab | 웹 취약점 분석 보고서 3건 | 별도 격리 분석 환경 |

*팀원 제출 증거와 최종 마감 보고 기준. 각 항목의 상세 한계는 [최종 수행 현황](docs/final-project-status-20261201.md)에 명시한다.*

## 4. 진단과 위험도 평가

| 구분 | 평가 목적 | 구현 상태 |
| --- | --- | --- |
| KISA 가이드 참고 진단 정책 | 서버 보안 설정의 적합성 | 8개 항목 구현 |
| SecureOps v1.1 초기 우선순위 | 항목별 초기 중요도 | 상 4개·중 4개, 하 미배정 |
| CVSS v3.1 Base | 기술적 심각도 0.0~10.0 | 계산·등급·Vector 저장 검증 |
| 운영 조치 우선순위 | 자산 중요도·망 위치·노출·업무 영향 | 정책 방향 수립, 자동 산정 미완료 |

진단 상태와 CVSS 평가 상태는 서로 다르다. 미평가 CVSS는 `null`로 보존하며, 자체 초기 등급을 공식 CVSS 점수로 환산하지 않는다. 운영 환경의 중요도는 CVSS Base Score 자체에 가산하지 않는다.

- [취약점 점검 기준표 v1.1](docs/security-policy/vulnerability-checklist-v1.1.md)
- [CVSS v3.1 평가 정책 v1.2](docs/security-policy/cvss-scoring-policy-v1.2.md)
- [JSON v1.2 결과 계약](docs/architecture/json-result-contract-v1.2.md)

## 5. 팀 구성 및 역할

| 담당자 | 역할 | 주요 기여 |
| --- | --- | --- |
| 양지혁 (팀장) | 보안 아키텍처·총괄 | 요구사항·공통 정책·통합 검증·WebLab 분석 |
| 김민우 (A) | 서버·네트워크 | 가상화·망 분리·서비스 구축·수집 기반 |
| 최종욱 (B) | 계정·인증 | SSH·비밀번호·계정 잠금 진단 |
| 김서후 (C) | 시스템·서비스 | 파일·서비스·방화벽·로그 진단 및 교차 검증 |
| 조효민 (D) | 통합·위험도 | JSON 검증·CVSS·ReportStore·Central·Dashboard |
| 박태준 (E) | 조치·재진단 | 승인·백업·조치·재검증·복구 |

## 6. 코드 및 문서 탐색

```text
SecureOps/
├── docs/                  # 설계, 정책 및 프로젝트 기록
├── infrastructure/        # 인프라 자료
├── checks/                # 계정·시스템 진단
├── core/                  # 결과 검증 및 관리
├── remediation/           # 승인형 조치
├── tests/                 # 검증 코드 및 fixture
└── reports/               # 보고서 관련 자료
```

위는 기존 main의 주요 디렉터리 안내다. 최신 기능은 아래 PR 및 [최종 현황의 담당별 PR 목록](docs/final-project-status-20261201.md#4-github-최종-개발-결과-찾기)에서 확인할 수 있다.

| 주요 기능 | 제출 경로 |
| --- | --- |
| A/B/D 통합 | [#45](https://github.com/YJH-secure/SecureOps/pull/45), [#47](https://github.com/YJH-secure/SecureOps/pull/47) |
| D/E 격리 통합 | [#46](https://github.com/YJH-secure/SecureOps/pull/46) |
| Dashboard | [#48](https://github.com/YJH-secure/SecureOps/pull/48) |
| FILE-01 실제 파일럿 | [#49](https://github.com/YJH-secure/SecureOps/pull/49) |
| WEB·DB·WAF 파일럿 | [#50](https://github.com/YJH-secure/SecureOps/pull/50) |

위 최신 PR은 최종 점검 기준 Draft·미병합이다. 코드 동결 기준 main은 [0cab3a24](https://github.com/YJH-secure/SecureOps/commit/0cab3a247d2143fc5556e37f6651440e109eef70)이며, 이후 문서 변경과 코드 변경은 구분한다.

### 기존 개발 정책 및 역사적 기록

- [JSON v1.1 결과 계약](docs/architecture/json-result-contract-v1.1.md), [Schema](docs/architecture/json-result-schema-v1.1.schema.json), [MOCK fixture](tests/fixtures/sample-result-v1.1-MOCK.json)
- [JSON 검토 가이드 v1.1](docs/architecture/AI_JSON_REVIEW_GUIDE_v1.1.md), [보안 정책 검토 가이드](docs/security-policy/AI_SECURITY_POLICY_REVIEW_GUIDE_v1.1.md)
- [기존 프로젝트 진행 현황](docs/project-status.md), [기존 통합 체크리스트](docs/integration-checklist.md), [인프라 구축 문서 PR #9](https://github.com/YJH-secure/SecureOps/pull/9)

v1.1은 레거시 호환용으로 보존하고 신규 결과는 v1.2 계약을 따른다. 기존 기록의 날짜별 상태와 11/30 최종 상태를 혼동하지 않는다.

## 7. 남은 과제 및 향후 계획

1. 실제 Central S4 통합과 운영 인증 체계 적용
2. 공통 VM의 승인형 실제 조치·재진단 검증
3. DMZ→내부망 WEB→DB, IDS 및 WAF 검증 범위 확대
4. 정기 진단, 운영 우선순위 자동 산정 및 실시간 Dashboard 연동

팀장 조건부 승인과 시스템의 실행별 승인 검증은 구분한다. 신규 S4는 운영 인증 적용 및 승인 기록 발급 전 개발 동결되어 미실행 상태다.

## 8. 프로젝트 산출물 및 안전 원칙

최종 결과보고서 PPT v9, 음성 포함 기능 시연 영상, WebLab 분석 보고서 3건은 교육 과정의 별도 제출 자료로 준비했다. 공개 저장소의 주요 문서와 PR은 개발·검증 근거를 확인하는 용도다.

- 기능 브랜치와 PR 기반 협업; 검토 없이 코드 병합하지 않음
- 실환경·MOCK·미실행 및 진단 성공·보안 적합 판정 구분
- 승인된 격리 환경에서만 진단 및 검증
- 인증 정보, 개인키, 비공개 원본 증거 및 실제 계정 정보 공개 금지

**SecureOps Team | KT 클라우드 사이버보안 부트캠프**
