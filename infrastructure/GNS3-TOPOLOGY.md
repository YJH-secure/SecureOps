# SecureOps GNS3 토폴로지 v1.0 (최종 프로젝트 착수안)

**작성:** 김민우 (A · 서버·네트워크 인프라) · 2026-11-19  
**기준:** `NETWORK-PLAN.md` v0.3(2026-11-12 6대 구성 채택, 11-13 WEB→DB 설계 예외 승인)을 실제 구축용으로 구체화했다.  
**상태:** **1단계 완료(11/19), 2단계 완료(11/20, 결과 수용), 3-A 완료(11/23, OPNsense, 10장), 3-B 완료(11/23, 복제본 MAC·UUID 분리·IP 변경, 12장).** 3-C-1 완료(11/24, 관리·DMZ 연결·시험, 13장). **Ubuntu FILE-01 첫 실제 중앙 E2E 완료(11/25, 14장).** **Rocky FILE-01 실제 중앙 E2E 완료(11/26, 15장).** **3-C-2 내부·외부망 완료(11/27, 16장).** **rocky-int DB·FTP, rocky-b DNS 1단계 완료(11/29, 루프백 범위, 17장).** WEB→DB·WAF·IDS는 미구축.

## 승인 현황 (2026-11-19 팀장 회신)

| 항목 | 결정 |
| --- | --- |
| 방향 | 원본 VM과 팀장 PC E2E 환경은 유지하고, GNS3 작업은 복제본·신규 VM에서만 진행하는 방향에 **동의**. 단계별로 검증한 뒤 다음 단계를 승인 |
| D1 (GNS3 VM 미사용) | Windows 로컬 GNS3 + VMware VM 연동 방식으로 **우선 검증하도록 승인**. 조건: VBS를 해제하지 않고 기존 VM 설정을 바꾸지 않음 |
| 1단계 | **승인 → 완료(11/19), 결과 접수.** GNS3 2.2.61 설치, VMware 26에서 VM 3대 인식(R2 해소), VPCS ping·Wireshark ICMP 확인, 설치 전후 기존 VM NIC·VMware 망 설정 차이 0건. 증거 `evidence/gns3-host/gns3-host-*-261119.png` 9장 |
| 2단계 | **승인(11/19, 11/20 실행).** 범위: 원본 백업(파일별 SHA-256, VM별 ZIP 3개, 압축 무결성, 1개 복원 시험), Full Clone, 복제본 망 분리, 원본 재검증. 조건: ① 정상 종료·종료 시각 사전 공유·진행 중 SSH/E2E 없음 확인 ② 스냅샷·관련 디스크 누락 없음 ③ 인증정보 포함 백업·복제본은 접근 제한 로컬 저장소, GitHub·공유 금지 ④ 원본과 다른 경로, 복제본 NIC 전원 켤 때 연결 안 함(VMnet8 연결 금지) ⑤ 원본 재기동 후 NIC·스냅샷·SSH 동일 확인 ⑥ 복제본만 정리(원본 삭제·덮어쓰기 금지). **범위 밖:** 복제본 부팅, GNS3 연결, 신규 IP, 방화벽 **→ 완료(11/20 10:59 종료 시작, 11:33 원본 재가동), 결과 수용(11/20).** 상세 9장 |
| 3단계 | 2단계 검증 후 **별도 승인** (복제본 부팅·GNS3 연결·신규 IP 포함, OPNsense 설치, 방화벽 정책 적용) **(11/20 팀장)** 복제본 3대는 전원 OFF·NIC 자동 연결 해제를 유지하고, 남아 있는 VMnet8 지정·원본 MAC은 3단계에서 별도 승인된 네트워크·MAC 처리 후 부팅한다. OPNsense 구축·IP 변경은 **아직 승인 안 됨** |
| D3 (IP 대역) | 관리 `10.40` / DMZ `10.20` / 내부 `10.30` / 시험 `10.10` 설계 방향 **유지** |
| R2 (연동 실패 시) | VMnet 대체안으로 **바로 전환하지 않는다.** 오류 증거와 대체안의 영향을 먼저 보고 |
| R5 (SSH-01 문맥) | B(최종욱)·D(조효민)와 직접 협의. 기존 `targets.json`·수집기 설정은 덮어쓰지 않고, 실제 접속 문맥을 검증한 뒤 GNS3 전용 설정안 제출 → 팀장 승인 후 적용 |
| R7 (GUI 접근) | WAN 임시 개방은 **승인하지 않음.** 관리망에서 접근하는 대안을 먼저 검토 |

## 0. 11/19 점검 결과 (사용자 PC, 읽기 전용 확인)

VM을 켜거나 설정을 바꾸지 않고 `vmrun`·VMX 파일·Windows 정보만 읽었다.

| 항목 | 결과 | 의미 |
| --- | --- | --- |
| 실행 중인 VM | **3대 모두 실행 중** (`vmrun list`) | 복제(7장 2단계) 전에는 3대를 정상 종료해야 한다 |
| `central-mgmt` | 2 vCPU · 4GB · NIC e1000 · VMnet8 / 스냅샷 `00-initial-setup` → `01-ssh-security-configured` | 정상 |
| `ubuntu-a` | 2 vCPU · 4GB · NIC e1000 · VMnet8 / 스냅샷 `00` → `01` → `01-ssh-security-configured-passwd` | 정상 (일반 복구 기준 `-passwd`) |
| `rocky-b` | 2 vCPU · 2GB · NIC **vmxnet3** · VMnet8 / 스냅샷 `00` → `01` | 정상 |
| VM 폴더 크기 | 6.6GB / 9.6GB / 10.6GB (합계 약 27GB) | 복제·백업 공간 계산 근거 |
| SSH-01 수집기 | 사용자 PC VM에는 **없음** (`02-pre-ssh01-collector-20261116` 스냅샷도 없음) | 수집기는 팀장 PC VM에만 있다 |
| VMware Workstation | 26.0.0 설치됨 | GNS3 연동 버전 호환은 설치 후 확인 필요 (6장 R2) |
| GNS3 / GNS3 VM | **설치 안 됨** | 실행 상태 점검 대상 없음 → 설치부터 필요 |
| Windows VBS(가상화 기반 보안) | **실행 중** | VMware가 Hyper-V 위에서 동작 → GNS3 VM 안에서 중첩 가상화(KVM)가 사실상 불가 (6장 R1) |
| 가상 네트워크 | VMnet1 `192.168.54.0/24`, VMnet8 `192.168.10.0/24` | 추가 VMnet 없음 |
| 호스트 자원 | RAM 31.9GB, i7-12700KF 12코어/20스레드 | 시험 중에는 다른 프로그램 사용을 제한한다 |
| 디스크 | C 여유 **87GB**(11/12 130GB에서 감소), E 여유 1,447GB | 신규 VM·복제본·백업은 **E 드라이브** |

> 팀장 PC VM(수집기 설치본)의 상태는 이번에 확인하지 못했다. 팀장 PC VM은 **건드리지 않는 기준 환경**으로 둔다(4장).

## 1. 결정 사항 요약 (제안)

| # | 제안 | 이유 |
| --- | --- | --- |
| D1 | **GNS3 VM은 쓰지 않는다.** GNS3(Windows 로컬 서버) + VMware VM 노드 + GNS3 내장 스위치로 구성 | VBS 때문에 GNS3 VM 안에서 KVM 가속이 안 된다. 모든 장비를 VMware VM으로 두면 중첩 가상화가 필요 없고 RAM 4GB도 아낀다 |
| D2 | **기존 VM 3대는 원본을 그대로 두고, 전체 복제(Full Clone)본을 GNS3에 쓴다** | 원본(VMnet8)과 SSH-01 E2E 환경이 전혀 바뀌지 않는다. 문제가 생기면 복제본만 버리면 된다 |
| D3 | IP 대역은 v0.3 값을 **그대로 확정** (관리 `10.40` / DMZ `10.20` / 내부 `10.30` / 외부 시험 `10.10`) | 이미 팀 문서·발표 자료에 쓴 값이라 혼동이 없다. 현재 `192.168.10.0/24`와 겹치지 않는다 |
| D4 | 방화벽 기본 정책은 **모두 차단, 허용 목록 방식** | v0.3 4장 원칙 유지 |
| D5 | Suricata는 **IDS(탐지)만** 먼저, IPS는 자원·일정 검토 후 | 팀장 지시. 오탐 시 서비스가 끊기는 위험이 없다 |

## 2. 토폴로지 v1.0

```
                     [Windows 호스트 · VMware NAT VMnet8 192.168.10.0/24 · GW .2]
                                         |
                                (GNS3 Cloud 또는 직접 연결, R4)
                                         | WAN  vmx0  192.168.10.100 (고정, 확정 전)
                              +----------+-----------+
                              |      OPNsense        |  Suricata IDS (WAN·OPT1·OPT3 감시)
                              |  GW for all zones    |
                              +--+------+------+-----+
            LAN vmx1 10.40.0.1   |      |      |   OPT3 vmx4 10.10.0.1
           +---------------------+      |      +----------------------+
           |                 OPT1 vmx2  |  OPT2 vmx3                  |
           |                 10.20.0.1  |  10.30.0.1                  |
     [SW-MGMT]                 [SW-DMZ]  [SW-INT]                [SW-EXT]
           |                  /       \        \                      |
   central-mgmt-g      ubuntu-a-g   rocky-b-g  rocky-int        kali (시험 시만)
   10.40.0.10          10.20.0.10   10.20.0.20 10.30.0.10        10.10.0.10
   진단·조치 출발지      웹+WAF        DNS        DB+FTP            외부 접근 시험
```

- `-g`는 GNS3용 복제본(D2). 원본 VM 이름·스냅샷은 그대로 둔다.
- SW-*는 GNS3 내장 Ethernet switch(추가 VM 없음).
- 모든 구간의 기본 게이트웨이는 OPNsense 해당 인터페이스 `.1`.

## 3. VM·IP·서비스 목록

| 구간 | 노드 | OS | vCPU·RAM | 디스크 | IP / GW | 서비스 (예정) | 진단 대상 | 구분 | 담당 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 경계 | OPNsense | OPNsense (FreeBSD) | 2 · 4GB | 32GB (E) | WAN `192.168.10.100`, 각 구간 `.1` | 방화벽, NAT, Suricata IDS, Unbound DNS(구축 초기), syslog 송신 | 아님 | 신규 | A |
| 관리 | `central-mgmt-g` | Ubuntu 24.04.5 Server | 2 · 4GB | 복제 약 7GB (E) | `10.40.0.10/24` / `10.40.0.1` | 중앙 실행기, 결과 저장(D), 승인·조치(E), syslog 수신(예정) | 아님 (진단 주체) | 복제 | A (설정), 팀장·B·D·E (기능) |
| DMZ | `ubuntu-a-g` | Ubuntu 24.04.5 Desktop | 2 · 4GB | 복제 약 10GB (E) | `10.20.0.10/24` / `10.20.0.1` | 웹(Apache/Nginx 미정) + ModSecurity, SSH | 예 | 복제 | 팀장 (WEB), A (망) |
| DMZ | `rocky-b-g` | Rocky 9.8 Desktop | 2 · 2GB | 복제 약 11GB (E) | `10.20.0.20/24` / `10.20.0.1` | DNS(BIND 후보, 재귀 제한), SSH | 예 | 복제 | C |
| 내부 | `rocky-int` | Rocky 9 Server (최소 설치) | 2 · 2GB | 30GB (E) | `10.30.0.10/24` / `10.30.0.1` | DB(MariaDB 후보) + FTP(vsftpd 후보), SSH | 예 (신규 등록 필요) | 신규 | C (서비스), A (설치·망) |
| 외부 시험 | Kali | Kali Linux | 2 · 4GB | 40GB (E) | `10.10.0.10/24` / `10.10.0.1` | 접근·IDS 탐지 시험 도구 | 아님 | 신규, 시험 시만 가동 | A + 팀장 |

**서비스 포트 (C 확정 전 초안):** 웹 TCP 80/443, DNS UDP·TCP 53, DB TCP 3306, FTP TCP 21 + 패시브 포트 범위(설치 시 확정, 예: 30000–30100), SSH TCP 22, syslog UDP 514.

## 4. 예상 자원 사용량

| 노드 | RAM | 동시 가동 (평시) | 동시 가동 (Kali 시험) |
| --- | --- | --- | --- |
| OPNsense (Suricata 포함) | 4GB | O | O |
| `central-mgmt-g` | 4GB | O | O |
| `ubuntu-a-g` | 4GB | O | O |
| `rocky-b-g` | 2GB | O | O |
| `rocky-int` | 2GB | O | O |
| Kali | 4GB | - | O |
| GNS3 프로그램·uBridge·내장 스위치 | 약 0.5GB | O | O |
| **합계** | | **약 16.5GB** | **약 20.5GB** |

- 호스트 31.9GB 기준 평시 약 15GB, 시험 시 약 11GB가 Windows 몫으로 남는다. **시험 중에는 다른 프로그램 사용을 제한한다.**
- vCPU 합계 10~12개 / 호스트 20스레드: 여유 있음.
- 디스크(E): 신규 VM 최대 102GB(OPNsense 32 + rocky-int 30 + Kali 40) + 복제본 약 27GB + 원본 백업 ZIP 약 27GB 이하 = **약 160GB 이하**. E 여유 1,447GB로 충분. C(여유 87GB)에는 새로 만들지 않는다.
- 원본 VM(VMnet8)과 GNS3 복제본은 RAM 때문에 **동시에 켜지 않는다.**

## 5. OPNsense 인터페이스와 방화벽 정책 초안

### 5-1. 인터페이스

| OPNsense 이름 | NIC (vmxnet3) | 연결 | 주소 | 비고 |
| --- | --- | --- | --- | --- |
| WAN | `vmx0` | VMnet8 (NAT) | `192.168.10.100/24`, GW `192.168.10.2` | 고정 IP. 기존 `.10/.20/.30`·DHCP 범위와 겹치지 않는지 설치 시 확인 |
| LAN (관리) | `vmx1` | SW-MGMT | `10.40.0.1/24` | 관리 GUI·SSH는 이 구간에서만 |
| OPT1 (DMZ) | `vmx2` | SW-DMZ | `10.20.0.1/24` | |
| OPT2 (내부) | `vmx3` | SW-INT | `10.30.0.1/24` | |
| OPT3 (외부 시험) | `vmx4` | SW-EXT | `10.10.0.1/24` | 인터넷 경로 없음 |

- NIC 이름은 설치 후 콘솔의 인터페이스 할당 화면에서 확정한다.
- OPNsense 기본값 중 **LAN의 "LAN net → any 허용" 규칙은 삭제**하고 아래 허용 규칙으로 바꾼다(관리 GUI 접근은 기본 Anti-lockout 규칙이 유지).

### 5-2. 별칭(Alias)

| 별칭 | 값 |
| --- | --- |
| `H_CENTRAL` | `10.40.0.10` |
| `H_WEB` | `10.20.0.10` |
| `H_DNS` | `10.20.0.20` |
| `H_DBFTP` | `10.30.0.10` |
| `NET_PRIVATE` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| `P_FTP` | 21, 패시브 범위 (C 확정 후) |

### 5-3. 규칙 (위에서부터 먼저 적용, 들어오는 인터페이스 기준)

모든 허용·차단 규칙에 **로그를 켠다**(증거용). 각 인터페이스 맨 아래는 기본 차단.

| # | 인터페이스 | 동작 | 프로토콜 | 출발 | 도착 : 포트 | v0.3 대응 | 적용 시점 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | LAN | 허용 | TCP | `H_CENTRAL` | DMZ net, OPT2 net : 22 | #1 | 1단계 |
| L2 | LAN | 허용 | TCP | `H_CENTRAL` | This Firewall : 443, 22 | #2 | 1단계 |
| L3 | LAN | 허용 | UDP·TCP | LAN net | This Firewall : 53, 123 | 구축용 DNS·NTP | 1단계 |
| L4 | LAN | 허용 | UDP·TCP | LAN net | `H_DNS` : 53 | #6 | DNS 구축 후 |
| L5 | LAN | 허용 | TCP | LAN net | `H_DBFTP` : `P_FTP` | #7 | FTP 구축 후 |
| L6 | LAN | 허용 | TCP | LAN net | !`NET_PRIVATE` : 80, 443 | #11 (업데이트) | 1단계 |
| D1 | OPT1 | 허용 | TCP | `H_WEB` | `H_DBFTP` : 3306 | #8-1 (설계 예외) | **별도 승인 후, 그전까지 비활성** |
| D2 | OPT1 | 허용 | UDP·TCP | OPT1 net | This Firewall : 53, 123 | DNS 전달·NTP | 1단계 |
| D3 | OPT1 | 허용 | TCP | OPT1 net | !`NET_PRIVATE` : 80, 443 | #11 | 1단계 (구축 후 끌 수 있음) |
| D4 | OPT1 | 차단(로그) | any | OPT1 net | LAN net, OPT2 net, This Firewall | #8, #9 | 1단계 |
| I1 | OPT2 | 허용 | UDP·TCP | OPT2 net | `H_DNS` : 53 | #6 | DNS 구축 후 |
| I2 | OPT2 | 허용 | UDP·TCP | OPT2 net | This Firewall : 53, 123 | 구축용 | 1단계 |
| I3 | OPT2 | 허용 | TCP | OPT2 net | !`NET_PRIVATE` : 80, 443 | #11 | 1단계 (구축 후 끌 수 있음) |
| I4 | OPT2 | 차단(로그) | any | OPT2 net | LAN net, OPT1 net, This Firewall | #9 | 1단계 |
| E1 | OPT3 | 허용 | TCP | OPT3 net | `H_WEB` : 80, 443 | #3 | 웹 구축 후 |
| E2 | OPT3 | 허용 | UDP·TCP | OPT3 net | `H_DNS` : 53 | #4 (권한 응답만, 재귀 거부는 `rocky-b` 설정) | DNS 구축 후 |
| E3 | OPT3 | 차단(로그) | any | OPT3 net | any (관리·내부·OPNsense·인터넷) | #5 | 1단계 |
| W1 | WAN | 차단 | any | any | any | 기본 | 기본값 유지 |
| S1 | (OPNsense 자체) | 송신 | UDP | This Firewall | `H_CENTRAL` : 514 | #10 syslog | `central-mgmt` 수신 설정 승인 후 |

- **NAT:** WAN 아웃바운드 자동 NAT만 사용(업데이트용). 포트 포워딩은 만들지 않는다.
- **DNS:** 구축 초기에는 모든 서버가 OPNsense(Unbound, 각 구간 `.1`)를 DNS로 쓴다. C가 `rocky-b` DNS를 구축하면 L4·I1·E2를 켜고 서버 DNS 설정을 바꾼다.
- **같은 구간 안의 통신은 OPNsense를 지나지 않는다** (예: `ubuntu-a` ↔ `rocky-b`, 둘 다 DMZ). 이 구간은 호스트 방화벽(FW-01 진단 범위)으로 보완한다(6장 R6).

### 5-4. Suricata (IDS)

| 항목 | 초안 |
| --- | --- |
| 모드 | IDS(탐지만). IPS 차단은 자원·오탐 확인 후 결정 |
| 감시 인터페이스 | OPT3(외부 시험) → OPT1(DMZ) → WAN 순서로 켠다. 처리량 부족 시 줄인다 |
| 규칙 | ET Open 중 scan·web·attack_response 등 최소 범주부터 |
| 탐지 성공 시험 (11/20~) | ① Kali에서 DMZ 웹으로 `nmap` 스캔 → ET SCAN 경보 ② DMZ 서버에서 공개 IDS 시험 페이지 요청 → attack_response 경보 (구체 명령은 시험 문서에 따로) |
| 로그 | OPNsense 경보 화면 캡처 + `central-mgmt`로 syslog 전송(S1) |

## 6. 문제점·위험과 대응

| # | 문제·위험 | 영향 | 대응 |
| --- | --- | --- | --- |
| R1 | Windows VBS(Hyper-V)가 켜져 있어 GNS3 VM 안 중첩 가상화가 사실상 불가 | GNS3 VM에 OPNsense를 QEMU로 올리면 매우 느림 | D1: GNS3 VM을 쓰지 않고 모든 노드를 VMware VM으로. VBS를 끄는 것은 보안 설정 변경이라 하지 않는다 |
| R2 | VMware Workstation 26.0.0과 GNS3의 연동 호환이 확인되지 않음 | GNS3가 VMware VM을 인식·제어하지 못할 수 있음 | 설치 직후 GNS3 VMware 설정에서 VM 목록 인식 확인. 실패하면 **대체안: GNS3 없이 VMware 사용자 정의 VMnet(호스트 전용)으로 같은 구간 분리**(정책·IP 동일). 대체안 사용 여부는 팀장 결정 |
| R3 | GNS3가 VM의 NIC 설정을 자기 vmnet으로 바꿈. 어댑터 종류가 바뀌면 리눅스 인터페이스 이름이 바뀜(`rocky-b`는 vmxnet3 → `ens160`, Ubuntu는 e1000 → `ens33`) | IP 설정이 안 붙어 SSH 불가 | 원본이 아닌 복제본만 GNS3에 등록(D2). 노드별 어댑터 종류를 원본과 같게 지정(Ubuntu e1000, Rocky vmxnet3). 복제 시 MAC이 바뀌므로 netplan/nmcli가 MAC에 묶여 있는지 확인 |
| R4 | WAN을 VMnet8에 붙이는 방식(GNS3 Cloud 노드 vs GNS3가 관리하지 않는 NIC) 미확정 | 인터넷(패키지 업데이트) 경로 | 설치 후 두 방식 중 동작하는 것을 선택. 인터넷이 꼭 필요한 기간은 패키지 설치 때뿐 |
| R5 | **`central-mgmt` IP가 `192.168.10.10` → `10.40.0.10`으로 바뀜.** `ssh01_context`(`targets.json`)와 수집기 `ROOT_CONTEXT`에 `192.168.10.10`이 글자로 들어 있음 | GNS3 환경에서 SSH-01 실행 시 `context mismatch`로 거부 | 원본 환경은 그대로라 기존 E2E는 영향 없음. **B 확인(11/19):** `UseDNS no`이면 `host=`·`addr=`에 둘 다 출발지 IP를 넣는 방식이 GNS3에서도 맞고, 문맥 값은 실행 시 지정하는 값이라 B 코드·테스트·결과 JSON 형식은 영향 없음. 실행기 `ssh01_context`와 수집기 `ROOT_CONTEXT`를 환경별 설정으로 분리. 값은 7장 5단계 실측 후 확정 → GNS3 전용 설정안 → 팀장 승인. 분리 방식·실행 이력 기록은 D와 협의 |
| R6 | 같은 구간 안(DMZ의 웹 ↔ DNS)은 OPNsense가 통제하지 못함 | 웹이 뚫리면 같은 DMZ의 DNS로 이동 가능 | 발표·문서에 한계로 명시하고 호스트 방화벽으로 보완. 필요하면 DMZ를 둘로 나누는 안은 v1.1에서 검토 |
| R7 | 관리 GUI 접근 경로: 관리망에 브라우저가 있는 PC가 없음(`central-mgmt`는 Server 에디션) | OPNsense 웹 설정이 불편 | 초기 설정은 OPNsense 콘솔 메뉴, GUI는 구축 기간에만 호스트(`192.168.10.1`)에서 WAN 주소 443 접근을 출발지 1개로 허용하는 임시 규칙 → Kali 시험 전 삭제. 팀장 승인 필요 |
| R8 | 호스트 RAM 여유 부족 | VM이 느려지거나 시작 실패 | 4장. 시험 중에는 다른 프로그램 사용을 제한하고, Kali는 시험 때만 켠다 |
| R9 | C 드라이브 여유 87GB로 감소 | 복제·백업 시 공간 부족 | 신규·복제·백업 모두 E 드라이브 |
| R10 | 사용자 PC VM과 팀장 PC VM 상태가 다름(수집기 유무) | GNS3 환경에서 SSH-01 E2E 재현 기준 혼동 | GNS3 환경은 사용자 PC 복제본 기준(수집기 없음). 수집기 설치는 팀장 절차로 따로(R5와 함께 결정) |
| R11 | Rocky·Ubuntu Desktop 기본 서비스(cups·avahi)가 DMZ에 생김 | SVC-01 결과 변화 | v0.3 6장대로 B·C와 의도 여부 정리 |

## 7. 구축·전환 순서 (기존 SSH-01 E2E 무영향)

핵심: **원본 VM 3대와 팀장 PC VM은 끝까지 바꾸지 않는다.** GNS3 작업은 새 VM과 복제본에서만 한다.

| 단계 | 일정 | 내용 | VM·운영 환경 변경 | 승인 | 검증·증거 | 복구 |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 11/19 | 이 문서, 점검 결과 보고 | 없음 | - | 본 문서 0장 | - |
| 1 | 11/19~20 | 사용자 PC에 GNS3(올인원, 로컬 서버만)·Wireshark 설치, VMware 연동 확인 | 호스트 프로그램 설치, 사용자 정의 VMnet 생성 | 팀장 | GNS3 VMware 설정에서 VM 인식 화면 | 프로그램 제거 |
| 2 | 11/20 | 원본 3대 ZIP 백업(E)·SHA-256, **전체 복제**(현재 상태 → E, 이름 `-g`) | 원본은 읽기만(꺼진 상태에서 복제) | 팀장 | 해시, 복제본 목록 | 복제본 삭제 |
| 3 | 11/20 | OPNsense 신규 설치(E), 인터페이스 5개·별칭·1단계 규칙 | 신규 VM만 | 팀장 | 인터페이스 화면, 규칙 화면, 설치 직후 스냅샷 `00-initial-setup` | 스냅샷 복귀·VM 삭제 |
| 4 | 11/20 | GNS3 프로젝트에 OPNsense·스위치·복제본 연결, 복제본 IP 변경(netplan·nmcli), 중앙 `~/.ssh/config` HostName·`known_hosts`(지문 대조 후) | 복제본만 | 팀장 | 구간별 `ping`·`ip route`, Wireshark 캡처 | 복제본 스냅샷 복귀 |
| 5 | 11/20 | `central-mgmt-g` → DMZ SSH 재검증(HANDOFF 2-4 출발지·키 지문, 2-5 `sshd -T`, `sudo -l`), 허용·차단 시험(L1 허용, D4·E3 차단) | 없음 | - | SSH 성공·차단 캡처, OPNsense 방화벽 로그 | - |
| 6 | 11/21~ | `rocky-int` 신규 설치, 진단 대상 등록(계정·키·sudoers v0) | 신규 VM | 팀장 | README 5장 절차 재사용 | 스냅샷 복귀 |
| 7 | 11/21~25 | C 서비스(DNS·DB·FTP)·팀장 웹 구축 지원, 규칙 L4·L5·I1·E1·E2 활성화, D1(WEB→DB)은 승인 후 | 복제본·신규 VM | 팀장 (D1은 별도) | 서비스별 허용·차단 시험 | 규칙 비활성화, 스냅샷 |
| 8 | 11/22~25 | Suricata IDS, syslog(S1), Kali 외부 시험 | OPNsense, `central-mgmt-g`, Kali 신규 | 팀장 | 경보 화면, 수신 로그 | 기능 끄기, 스냅샷 |

- **진행 현황 (11/20):** 1단계 11/19 완료, 2단계 11/20 완료(9장). 위 표의 일정은 최초 계획이며, 3단계 이후 일정은 3단계 실행안 승인에 따라 다시 정한다.
- 각 단계 시작 전 대상 VM이 꺼진 상태에서 스냅샷을 만든다. 이름은 `NN-<내용>-YYMMDD`(예: `03-gns3-ip-changed-261120`).
- 기존 E2E가 필요할 때는 GNS3 노드를 모두 끄고 원본 VM(VMnet8)을 켜면 그대로 재현된다.
- sudoers·계정·키는 이행 중에 바꾸지 않는다. 복제본에서 바뀌는 것은 IP와 SSH 접속 설정뿐이다.

**5단계 SSH-01 문맥 실측 항목 (B 요청, R5)** — `central-mgmt-g`에서 대상 복제본마다 실행

| 확인 | 명령 (대상에서) | 기대 |
| --- | --- | --- |
| 대상이 보는 출발지 | `echo $SSH_CONNECTION`의 첫 번째 값 | `10.40.0.10` (OPNsense가 구간 사이 NAT를 하지 않음) |
| DNS 역조회 | `sudo sshd -T \| grep -i usedns` | `usedns no` (yes면 `host=`에 역방향 DNS 이름이 들어가야 함) |
| 문맥 적용 결과 | `sudo sshd -T -C user=root,host=<출발지 IP>,addr=<출발지 IP> \| grep -i permitrootlogin` | 원본 환경과 같은 값 |

- `sshd -T -C …`는 현재 scan sudo 허용 범위 밖이므로 `user1`로 확인한다(11/12 2-5와 같은 방식).
- 대상에 `Match Address`/`Host` 같은 접속 위치 조건이 새로 생기면 B에 미리 공유한다. B 판정은 문맥 주소 외의 주소에서 나올 수 있는 값까지 계산하므로 문맥을 여러 개 둘 필요는 없다. "관리망에서만 root 허용" 같은 예외는 현재 기준(no만 pass)에서는 `vulnerable`이며, 예외 인정은 정책 변경(팀장 승인)이다.

## 8. 협업 연결

| 담당 | A가 제공 | A가 받아야 할 것 |
| --- | --- | --- |
| B·D | GNS3 환경 IP·별칭표, 중앙 → 대상 SSH 재검증 결과 | GNS3용 `targets.json`·`ssh01_context` 처리 방식(R5) |
| C | 구간·포트 허용 규칙, 서버 접속 환경 | 서비스별 확정 포트(특히 FTP 패시브 범위), 로그 기준 |
| E | 단계별 스냅샷 이름·복구 방법(7장) | 조치 시험 시 사용할 스냅샷 기준 |
| 팀장 | 단계별 승인 요청, 진행 현황 | 1~3단계 승인, R2 대체안·R5·R7 결정 |

## 9. 2단계 실행 기록 (2026-11-20)

비민감 운영 기록이다. 인증정보가 들어 있는 원본 백업 ZIP·복제본은 호스트 PC의 접근 제한 로컬 드라이브에만 있고, 이 저장소에는 해시 목록·로그·캡처만 둔다. 백업·복제본의 실제 저장 경로는 적지 않는다(README 7-1 원칙).

### 9-1. 사전 점검 (09:40~10:02, 조회만)

| 항목 | `central-mgmt` | `ubuntu-a` | `rocky-b` |
| --- | --- | --- | --- |
| 시스템 상태 | `running`, 실패 서비스 없음 | 같음 | 같음 |
| 중앙→대상 SSH | - | scan 접속, 출발지 `192.168.10.10` | 같음 |
| 파일시스템 | `clean` | `clean`, 이번 부팅에 저널 복구·I/O 오류 메시지 없음 | - |
| 기존 진단 환경 | 회수 폴더 보존 | C 배치 폴더 `2fac2a02` 보존 | 같음 |
| 스냅샷 / NIC | 2개 / e1000·VMnet8 | 3개 / e1000·VMnet8 | 2개 / vmxnet3·VMnet8 |

중단 기준(파일시스템 이상, 실패 서비스, SSH 불가)에 해당하는 항목 없음. 팀원 4명 모두 작업 시간에 진행 중인 SSH/E2E 없음을 확인했다.

### 9-2. 단계별 결과

| 단계 | 시각 | 결과 |
| --- | --- | --- |
| S1 원본 정상 종료 | 10:59:49~11:00:28 | 3대 모두 게스트 정상 종료(VMware 로그 `PM Soft Off`, 강제 차단 기록 없음). `rocky-b`는 VMware soft 종료 요청, `central-mgmt`(11:00:16)·`ubuntu-a`(11:00:28)는 게스트 안에서 종료. 절차서 순서(대상 먼저, 중앙 마지막)와 달리 `central-mgmt`가 `ubuntu-a`보다 먼저 꺼짐(영향 없음). `vmrun list` 0. 종료 직후 남아 있던 잠금 폴더 2개(`rocky-b`·`ubuntu-a`)는 약 5초 뒤 사라짐 |
| S2 파일별 SHA-256 | 11:01~11:02 | 파일 54/55/45개, 스냅샷 수 = `.vmsn` 수(2/3/2), `.vmsd` 각 1개 |
| S3 ZIP·무결성 | 11:02~11:14 | ZIP 3개 모두 `7z t` `Everything is Ok`, ZIP 안 파일 수 = S2 파일 수 |
| S4 복원 시험 | 11:14~11:17 | `central-mgmt` ZIP을 별도 폴더에 풀어 54개 파일 SHA-256 대조 → `problems=0 extra=0`, 시험 폴더 삭제 |
| S5 Full Clone·망 분리 | 11:17~11:32 | `central-mgmt-g`·`ubuntu-a-g`·`rocky-b-g` 생성, `ethernet0.startConnected = "FALSE"`, NIC 종류는 원본과 같음, 부팅 안 함, 스냅샷 0 |
| S6 원본 재가동·재검증 | 11:32:52 재기동 명령, 이후 SSH 확인 | 작업 전후 NIC 설정·스냅샷 목록 차이 0, 중앙→대상 SSH 정상(`secureops-scan`, 출발지 `.10`) |

백업 ZIP SHA-256 (사전 점검·자동 업데이트 반영 후 상태 기준)

| ZIP | 크기 | SHA-256 |
| --- | --- | --- |
| `Central-Management-Ubuntu.zip` | 3,368,678,073 bytes | `47C51EC0C4B2160B6711CE47FE8C56704D46F22A9DC4B39281359ADD6109A52F` |
| `Target-Ubuntu.zip` | 5,303,208,076 bytes | `6F80CCDA65C1B5E794EA20416A6FF405ABA491D716D6CADD982DC1CDFC43AFFB` |
| `Target-Rocky.zip` | 7,372,541,016 bytes | `4505D3847A5F62C5B7814B5F59727A36AAA98B44445E234C2176D7C6058FCB0E` |

### 9-3. 운영 중 확인한 사항

| # | 내용 | 영향 | 처리 |
| --- | --- | --- | --- |
| O1 | **`ubuntu-a`에 VMware Tools(`open-vm-tools`) 미설치.** `dpkg -l` 상태 `un`, 설치·제거 이력 없음(HANDOFF 3-2 VMware Tools 현황과 같음). VMware 쪽 종료(`vmrun stop soft`) 요청이 실패해, 로그가 남아 있는 11/13·11/16·11/19 종료는 모두 강제 전원 차단이었다(그 이전은 로그 순환으로 확인 불가). 11/20 종료는 게스트 안에서 정상 종료 | 오늘 파일시스템 `clean`, 복구 흔적 없음 → 손상 확인 안 됨 | 패키지 설치·설정 변경 안 함. `ubuntu-a`는 **항상 게스트에서 `sudo poweroff`로 종료**한다. Tools 설치는 별도 승인 사항 |
| O2 | **자동 업데이트(`unattended-upgrade`) 실행.** `central-mgmt` 09:46~09:47(libgstreamer, sosreport, needrestart), `ubuntu-a` 09:54(전체 16개: gstreamer 관련 10개, hplip·프린터 드라이버·sane 관련 6개). 두 서버 모두 openssh·커널(`linux-image`) 변경 없음, `ubuntu-a` 재부팅 필요 표시 없음(전체 목록 재확인 `central-mgmt-stage2-autoupdate-full-261120.png`). `rocky-b`는 `dnf-automatic` 미설치 | 백업 직전 원본 패키지가 바뀜. 이후 `central-mgmt` `sshd` 리스너 재시작 기록(`needrestart` 추정), 접속 영향 없음 | 백업 기준을 업데이트 반영 상태로 기록. 자동 업데이트 끄기는 별도 승인 사항(제안) |
| O3 | **복제 경로 변수 사고.** PowerShell 변수는 대소문자를 구분하지 않아 절차서의 `$G`(복제 경로)와 `$g`(복제본 이름)가 같은 변수였다. 그 결과 S5 복제본 3개가 지정 경로가 아닌 **작성자 PC의 저장소 작업 폴더**에 생성됐다 | 원본은 읽기만 해서 영향 없음. 복제본은 untracked 상태였고 스테이징·커밋·push 없음 | 다음 단계 경로 확인 장치에서 발견(그 단계 쓰기 없음) → 지정 경로로 복사, 파일별 SHA-256 대조(16/13/13개, 차이 0) → 작업 폴더 쪽 삭제. 11:49 재확인: 스테이징 없음, ignored 없음, 추적 파일·전체 이력·디스크에 VM 파일·ZIP·키 파일 0건. 절차서에 경고 추가, 겹치지 않는 변수 이름으로 재실행 |

### 9-4. 증거

- `evidence/gns3-host/gns3-host-stage2-{before,shutdown,zip-test,clone,after}-261120.png` — 백업·복제본 경로와 VM MAC은 가림 처리
- `evidence/gns3-host/stage2-hashes-261120/` — 파일별 SHA-256 CSV 3개(파일 이름·크기·해시만), ZIP 해시, 작업 전후 NIC·스냅샷 기록(MAC 가림), S3~S5 로그(경로 치환)
- `evidence/central-mgmt/central-mgmt-stage2-{precheck,precheck-fs,autoupdate,autoupdate-full,sessions,ssh-after}-261120.png`
- `evidence/ubuntu-a/ubuntu-a-stage2-{precheck,tools-cause,autoupdate}-261120.png`

## 10. 3-A 실행 기록 (2026-11-23, OPNsense 설치·콘솔 초기 설정)

팀장 조건부 승인(11/20) 범위: 공식 배포본 확보 → SHA-256 대조 → 격리된 신규 VM 설치 → 콘솔 초기 설정. **결과: 3-A 구축 완료로 수용(11/23).** NIC 연결과 구간별 통신 검증은 3-C 범위이며 아직 하지 않았다.

### 10-1. 결과

| 항목 | 결과 |
| --- | --- |
| 설치 파일 | OPNsense 26.7 `dvd-amd64` ISO(bz2, 494,298,945 bytes). SHA-256 `95cafedda6d5b22ce832e249dc2309110fbee19f813ad78cf28bb3d387186bfb` — 공식 체크섬 파일·공식 릴리스 노트 두 곳과 일치 |
| VM `opnsense-g` | FreeBSD 14 64-bit, vCPU 2, RAM 4GB, 디스크 32GB, 복제본과 같은 접근 제한 E 드라이브 폴더. 클립보드·공유폴더·USB·사운드 끔 |
| NIC | vmxnet3 5개, **모두 `startConnected = "FALSE"`**(링크 `no carrier`) |
| 인터페이스·IP | WAN `vmx0` `192.168.10.100/24` GW `.2`(값만, 미연결) / LAN `vmx1` `10.40.0.1/24` / OPT1 `vmx2` `10.20.0.1/24` / OPT2 `vmx3` `10.30.0.1/24` / OPT3 `vmx4` `10.10.0.1/24`. IPv6 없음, DHCP 서버 없음(67·547 리스너 0) |
| NIC 대응 | MAC 대조 결과 **LAN `vmx1` = VMware 어댑터 5**(ethernet4, PCI 슬롯 순서 때문), 나머지는 vmx0=1, vmx2=2, vmx3=3, vmx4=4. 3-C 연결 때 반영 |
| 스냅샷 | `00-initial-setup-261123`(전원 끈 상태) |
| 사전·사후 비교 | VMnet1·VMnet8 호스트 어댑터, VMware 망 설정 파일 해시, 원본·복제본 VMX NIC 줄 차이 0. Windows IP 포워딩 켜진 어댑터 0 |

### 10-2. 운영 중 확인한 사항

| # | 내용 | 영향 | 처리 |
| --- | --- | --- | --- |
| O4 | **원본 대상 2대 강제 종료(09:44).** OPNsense 첫 기동 직후 일시정지하자 VMware가 그 탭을 닫고 화면을 `Target-Rocky` 탭으로 자동 전환 → 이어진 전원 메뉴 클릭이 `rocky-b`(전원 끄기)·`ubuntu-a`(게스트 종료 → Tools 없어 강제 종료)에 적용됨(UI 로그 `MenuButtonClicked`). 10:02 재기동 | Windows 이벤트 오류 없음, vmrun 호출 없음. 재기동 후 failed unit 0, 파일시스템 오류 0, C 16개 해시 일치, 원본 NIC 설정 같음 | 원본이 켜진 동안 GNS3 노드를 켜지 않음(팀장 지시). GNS3 노드는 다른 VMware 창에서 조작, 원본 종료는 콘솔 `sudo poweroff`만, 일시정지 사용 안 함 |
| O5 | `ubuntu-a` 11/23 09:35 자동 업데이트 `python3-jwt` 1개 | openssh·커널·Python 변화 없음, C 진단 코드 무관 | 기록만. 자동 업데이트 비활성화는 보류 유지 |

### 10-3. 증거

- `evidence/gns3-host/gns3-host-stage3a-vm-settings-nic{1..5}-261123.png` — NIC 5개 연결 안 함
- `evidence/gns3-host/gns3-host-stage3a-console-{menu,assign,ip,check}-261123.png` — 설치 직후, 할당, IP, 버전·링크·DHCP(check는 MAC 가림)
- `evidence/central-mgmt/central-mgmt-scan-sudo-recheck-261123.png` — `secureops-scan` sudo 목록 재확인(C/D 계약용)
- `evidence/central-mgmt/central-mgmt-targets-reboot-check-261123.png` — O4 재기동 후 상태

## 11. `rocky-int` 생성·기본 설정 (2026-11-23, 내부 DB·FTP용 신규 VM)

팀장 조건부 수용. **서비스(DB·FTP)는 설치하지 않았다**(설치는 별도 승인, 현재 보류).

| 항목 | 결과 |
| --- | --- |
| VM | Rocky Linux 9.8, vCPU 2, RAM 2GB, 디스크 30GB, NIC 1개 vmxnet3 **`startConnected = "FALSE"`**, 클립보드·USB·사운드 끔, 접근 제한 E 드라이브 폴더 |
| 게스트 | 호스트명 `rocky-int`, `ens192` `10.30.0.10/24`(링크 없음), SELinux Enforcing, 기본 target `multi-user.target`(GUI 끔, 메모리 사용 1261MB → 412MB) |
| 계정 | `secureops-scan`(1001)·`secureops-fix`(1002), wheel 아님, 비밀번호 잠금, 공개키 등록(해시는 원본과 일치 확인). sudoers 없음 |
| 시간 | Asia/Seoul, RTC 현지 시간 모드, 동기화 안 됨(망 미연결). 시간원·UTC RTC 기준은 결정 대기 |
| 스냅샷 | `00-initial-setup-261123` 1개(전원 끈 상태) |
| 디스크 | 기본 → `-000001`(스냅샷) → `-000002`(현재). **`snapshot.needConsolidate = TRUE` 미해소** — 팀장 정리안 A: 통합·삭제·VMDK 이동 금지, 체인 유지 |
| 백업 | VM 종료 상태 콜드 전체 사본 1개(파일 12개, 복사 전후 원본·사본 SHA-256 전수 일치, 읽기 전용, 등록·부팅 안 함). 백업이 `needConsolidate` 해결을 뜻하지 않음. 저장소 미업로드 |

- **사고 기록(정정):** 게스트 종료 중 `vmrun`으로 스냅샷을 찍어 메모리 포함 스냅샷이 생겼고, 이를 지우는 과정이 VMware 화면 프로그램의 잠금 때문에 실패해 통합 대기가 남았다. 당시 "아무도 쓰지 않는 잠금"이라 판단한 것은 틀렸다(소유 프로세스 실행 중). 옛 잠금 파일은 삭제하지 않고 증거로 보존(해시 기록)했다. 재발 방지: 스냅샷 전 `vmrun list`·탭 확인, VMware 화면이 연 VM에 `vmrun` 스냅샷 금지, 소유 프로세스가 살아 있는 잠금은 건드리지 않음.
- 증거: `evidence/rocky-int/rocky-int-{vm-settings,setup-accounts-fail,setup-accounts,time-fix,snapshot-manager,multi-user-change,multi-user-verify}-261123.png`(setup-accounts는 키 파일 해시 가림)

## 12. 3-B 실행 기록 (2026-11-23 16:40~17:21, 복제본 MAC·UUID 분리·IP 변경)

팀장 조기 착수 조건부 승인(원본 보호, 착수 전 점검, 완료 기준). **결과: 완료, 예상 밖 오류 없음.** 3-C-1은 18:00 안 안전 완료가 어려워 착수하지 않았다(팀장 지시).

| 항목 | 결과 |
| --- | --- |
| 원본 보호 | 협업자 원본 사용 없음 확인. 11/20 백업 ZIP 3개 SHA-256 재계산 일치. 원본 3대 게스트 정상 종료(`VMX exit (0)`, 강제 종료 없음) |
| 착수 전 점검 | 실행 VM 0, 복제본 잠금 0·NIC `FALSE`·자기 디스크 참조·스냅샷 0, MAC이 원본과 같음(분리 대상) |
| B1 | 복제본 3대 스냅샷 `00-clone-baseline-261123`, VMX MAC 줄 삭제. 스냅샷·잠금 오류 없음 |
| B2 | VMware 화면에서 한 대씩 부팅. 복제본 `uuid.bios`가 비어 있어 "moved or copied?" 창 없이 새 UUID 생성 |
| B3 | `central-mgmt-g` `10.40.0.10/24`(netplan, cloud-init 비활성 확인), SSH 별칭 4개 새 주소 / `ubuntu-a-g` `10.20.0.10/24`(NetworkManager "Profile 1") / `rocky-b-g` `10.20.0.20/24`(nmcli `ens160`). 게이트웨이·DNS는 각 구간 `.1`. 세 대 모두 MAC 묶임 없음, 변경 전 설정 백업 |
| B4 | 3대 모두 **새 MAC·새 UUID, 원본 3대·복제본끼리 모두 다름**. NIC `FALSE`, 정상 종료. 절차서의 추가 스냅샷 `01`은 만들지 않음(팀장 지시) |
| 원본 무변경 | 디스크 참조·스냅샷 트리·NIC·호스트 VMnet 작업 전과 같음. VMDK 용량 증가는 현재 차분 디스크에만 있고 마지막 기록 시각이 게스트 종료 시각과 같음 |

- IP는 NIC가 끊긴 상태라 설정 파일 기준으로 확인했다. 실제 링크·주소는 3-C-1 T0에서 확인한다.
- 3-C-1 선행: 호스트 여유 메모리 약 14GB(4대 동시 실행), GNS3 vmnet 설정(관리자 권한), 호스트 관리 어댑터.
- DNS: 11/24~25 DMZ `rocky-b-g`에 BIND 1개 우선 구축 방향(Unbound 유지). 1단계는 로컬(127.0.0.1·::1) 응답만, 실습 존 후보 `secureops.test`(C 검토 완료). **설치는 3-C-1 완료 → 콜드 백업 → 별도 승인 뒤.**
- 증거:
  - `evidence/central-mgmt/central-mgmt-stage3b-{link,netplan-before,netplan-after,cloudinit,ssh-config}-261123.png`(link는 MAC 가림)
  - `evidence/ubuntu-a/ubuntu-a-stage3b-{netplan-before-1,netplan-before-2,ip}-261123.png`(before-2는 MAC 가림)
  - `evidence/rocky-b/rocky-b-stage3b-{nm-before,ip}-261123.png`(nm-before는 MAC 가림)

## 13. 3-C-1 실행 기록 (2026-11-24, 관리·DMZ 연결과 C3·C4 시험)

팀장 단계별 승인(권장안 A, 관리 경로 변경, VMnet15~17 추가, 복제본 VMX 최소 수정). **결과: C4(T0·T1·T2·T3·T4·T8) 완료.** 중간에 관리 경로 실패와 VMnet8 오연결로 STOP 여러 번, 모두 원인 확인 후 승인 범위 안에서 재개했다. 모든 VM 정상 종료(20:05), 원본 3대 VMX·VMnet1·VMnet8 무변경(사후 비교).

### 13-1. 시험 결과

| 항목 | 결과 | 근거 |
| --- | --- | --- |
| T0 매핑 | PASS | 아래 13-2 표. OPNsense `vmx1`(LAN)=e4, `vmx2`(OPT1)=e1, MAC으로 대조 |
| T1 IP·게이트웨이 | PASS ×3 | central `10.40.0.10`→`10.40.0.1`, ubuntu-a `10.20.0.10`·rocky-b `10.20.0.20`→`10.20.0.1`, 각 ping 3/3 |
| 관리 경로 | PASS | 호스트 `10.40.0.250`(VMnet14)→OPNsense ping·443. 호스트→방화벽 80·22 차단(anti-lockout 끔 확인) |
| T2 SSH | PASS | 새 주소 ED25519 지문이 원 주소 지문과 같음을 확인한 뒤에만 known_hosts 추가. 별칭 4개(scan·fix × 2) 접속, 출발지 `10.40.0.10` |
| T3 sudo | 기록 | 두 대상 scan(읽기 전용 조회)·fix(설정 배치·reload) NOPASSWD 목록. 변경 없음 |
| T4 DMZ→관리 차단 | PASS | ubuntu-a→`10.40.0.10:22`·`10.20.0.1:443` BLOCKED, OPNsense 로그 D4a·D4c block |
| T8 출발지·sshd | PASS(기록) | 인증 로그 `Accepted publickey … from 10.40.0.10`. `sshd -T`: permitrootlogin without-password, passwordauthentication yes, usedns no(현재 상태 기록) |
| 호스트→central·DMZ | 차단 | ping·SSH 실패(GNS3 호스트 트래픽 차단, 10.20 경로 없음) |
| T5·T6 | 미실시 | 3-C-2 범위 |

### 13-2. 실제 VMnet 할당 (GNS3 로그 `PCAP filter applied on`)

| 노드 | VMnet | 스위치 |
| --- | --- | --- |
| opnsense-g | e4=VMnet14(LAN), e1=VMnet11(OPT1), e0·e2·e3=VMnet10·12·13(미연결) | SW-MGMT / SW-DMZ |
| central-mgmt-g | VMnet15 | SW-MGMT |
| ubuntu-a-g | VMnet16 | SW-DMZ |
| rocky-b-g | VMnet17 | SW-DMZ |

### 13-3. 확인된 GNS3·호스트 동작 (재현 절차에 반영)

- GNS3는 VMnet마다 Windows 호스트 가상 어댑터가 있어야 사용한다 → VMnet10~17 호스트 어댑터 켬, IPv4·IPv6 바인딩 해제(Npcap만 유지). 남는 링크 로컬 주소는 예외로 기록.
- GNS3 Cloud(Npcap)는 패킷을 어댑터 송신 방향으로 넣어 **호스트 자신은 받지 못한다**(pktmon 확인) → 관리 경로는 VMnet14에 호스트 주소를 직접 두는 방식.
- GNS3는 켜진 VM의 어댑터마다 VMnet 1개를 할당한다(OPNsense 5개). custom으로 지정된 vnet이 관리 범위 밖이면 그대로 쓴다(GNS3 2.2.61 소스) → 3-B에서 custom VMnet8로 둔 복제본이 VMnet8에 연결됨(아래 13-4). 복제본 3대 VMX를 host-only로 바꾸고 any adapter를 켜서 해결.
- GNS3는 `startConnected=FALSE`를 켜지 않는다 → 할당 확인 뒤 승인된 NIC만 `vmrun connectNamedDevice`. 관리 통신은 연결 후 약 3분 뒤 시작(2회 동일, 원인 미확정).
- OPNsense는 VMware Tools가 없어 GNS3 Stop이 듣지 않는다 → 게스트 `poweroff`. GNS3 종료는 켜진 노드를 강제 종료하므로 먼저 게스트 종료.
- GNS3 설정(범위·UDP 포트) 변경은 로컬 서버 재시작 후 적용. NVIDIA가 UDP 10010~10012를 점유해 GNS3 UDP 범위를 20000~30000으로 옮김.

### 13-4. VMnet8 오연결 (보존 기록)

| 차수 | 연결 | 차단 | 시간 | 확인 |
| --- | --- | --- | --- | --- |
| 1차 | 19:05:28 | 19:06:44(노드 정지) | 약 76초 | central NIC 미연결, 원본 꺼짐, OPNsense ARP에 LAN 외부 학습 없음 |
| 2차 | 19:17:12 | 19:20:37(링크 삭제) | 약 3분 25초 | 같음 |

- ARP 기록 없음은 근거로만 남기며 영향이 전혀 없었다고 단정하지 않는다. 노출 시 노드 정지보다 링크 삭제가 즉시 차단된다.

### 13-5. 남은 호스트·VM 변경 (원복 기준)

- VMnet10~17(VMnet14만 IPv4 `10.40.0.250/24`), VMnet19(미사용), KM-TEST 루프백(주소 없음, 미사용), GNS3 범위 10~17·UDP 20000~30000·호스트 트래픽 차단 켬.
- 복제본 3대 VMX: 수정 전 원본 `.vmx.bak-261124`(해시 기록)로 되돌릴 수 있음. 현재는 GNS3 정지 기본값(`custom`·`vmnet1`)이며 다음 기동 때 다시 할당된다.
- OPNsense 설정 XML 백업은 E 드라이브(저장소 미반영).
- 증거(`*-stage3c-*-261124.png`): `evidence/gns3-host/`(VMnet·바인딩·루프백·Npcap·pktmon), `evidence/opnsense-g/`(콘솔·ifconfig·tcpdump·별칭·규칙·T4 로그·ARP, MAC·인증서 지문 가림), `evidence/central-mgmt/`(T1·T2, 호스트 키 지문·IPv6 가림), `evidence/ubuntu-a/`(T1·T3·T4·T8), `evidence/rocky-b/`(T1·T3·T8, 키 지문·IPv6 가림)

## 14. Ubuntu FILE-01 첫 실제 중앙 E2E (2026-11-25, GNS3 복제본)

A/C/D 통합 계획을 팀장이 조건부 일괄 승인(조건 7개)했고, 조건을 모두 충족한 뒤 S0→S6을 재시도 없이 연속 진행했다. **결과: 단일 정상 실행 경로 최종 완료**(C·D 독립 검증 완료, 팀장 마감 확인).

### 14-1. 경로와 결과

- 경로: central-mgmt-g(`10.40.0.10`) → SSH(`secureops-scan@10.20.0.10`, 읽기 전용, sudo 없음) → ubuntu-a-g의 공식 C FILE-01(`2fac2a02`, 정책 Ubuntu 24.04, `--result-version 1.2`) → D v1.2 검증 → ReportStore 저장 → 재조회

| 단계 | 결과 |
| --- | --- |
| S0 | GNS3 재기동, OPNsense e4=VMnet14·e1=VMnet11, central VMnet15, ubuntu-a VMnet16. 할당을 확인한 뒤에만 NIC 연결. 관리 ping 첫 응답까지 약 9분(원인 미확정, 무변경 회복) |
| S1 | 읽기 전용 실측 전 항목 PASS(Python 3.12.3, C 16개 묶음 해시 일치, 호스트 키 지문 11/24값, apt 최초 실측 → 팀장 기준선 승인) |
| S2 | 소스 반입(vmrun, 사용자가 비밀번호 숨김 입력, 녹화 정지) → tar 해시·199개 일반 파일·manifest 198개·9개 모듈 경로/해시 PASS |
| S3~S4 | 데이터 폴더 0700 생성, preflight 자동 판정 4개 true, 실행 직전 호스트 확인(복제본만 실행, 원본 꺼짐, VMnet 무변경) |
| **S5** | **REAL, exit 0, SSH 1회 0.552초, 재시도 0, stderr 0 → D save·load success, report_verified, integration_success** |
| **S6** | 독립 재조회 = CLI 보고서(전체 dict 동일). 호스트에서도 회수본으로 다시 조회해 동일 |

- C 출력 `stdout.bin`(8649 B)은 11/19 원본 서버 FILE-01 v1.2 출력과 바이트 단위로 같다.
- **진단 판정 FILE-01 `needs_review`는 시스템 실행 성공과 구분**한다(후보 정책 승인 등 남은 판정).
- **미검증:** timeout·출력 상한 초과·Linux 강제 종료(killpg) 경로는 이번 실행에서 발생하지 않아 실환경에서 확인되지 않았다.

### 14-2. 보존·사후 확인

- 결과 원본(`runs/`·`reports/`·`evidence-261125/`)을 tar로 회수하고 해시를 대조한 뒤 C·D에 비공개로 공유했다(호스트 키 지문·`ssh -G` 포함, 팀 내부용).
- 원본 증거 60개 파일은 해시 명세 1개로 묶어 읽기 전용으로 보존했다(저장소 밖).
- 게스트·GNS3 종료 후 실행 VM 0, GNS3·ubridge 0, S0 직전 대비 원본·복제본 VMX NIC·VMnet 설정 차이 0. GNS3 실행 중에는 복제본 VMX에 할당 값이 남고 Quit할 때 `vmnet1`로 돌아온다.
- 실제 실행(12:28) 장면은 녹화하지 못했다. 결과 재확인 화면(51초)만 녹화했다. 영상 확보용 추가 실행은 하지 않는다(팀장 지시). 재현 시연은 별도 승인 후 준비한다.

### 14-3. 현재 토폴로지 화면과 다음 단계

- `evidence/gns3-host/gns3-host-topology-canvas-261125.png`: 노드 6개(OPNsense, SW-MGMT, SW-DMZ, central, ubuntu-a, rocky-b), 링크 5개, Cloud 노드 없음. 노드를 켜지 않은 상태에서 캡처했고, 캡처 전후 VM·VMnet 설정 차이는 0이다. 프로젝트 파일은 GNS3가 닫을 때 자동 저장해 해시가 바뀐다.
- 다음: Rocky FILE-01 확대. 11/26 읽기 전용 사전 실측 R0~R3(콜드 백업 → 재기동 → 실측 → 종료)은 팀장 조건부 승인을 받았다. 배포·1회 진단(R4~R7)은 R2 실측값을 반영한 통합 계획으로 별도 승인받는다.
- 증거(`*-261125.png`, 해시·지문 가림): `evidence/central-mgmt/`(S1~S6, 결과 묶음), `evidence/ubuntu-a/`(S1), `evidence/gns3-host/`(반입·회수·토폴로지 캔버스)

## 15. Rocky FILE-01 사전 실측과 실제 중앙 E2E (2026-11-26, rocky-b-g)

### 15-1. R0~R3 읽기 전용 사전 실측 (09:30~10:57, 팀장 11/25 조건부 일괄 승인)

- R0 호스트 사전 점검 PASS(실행 VM 0, vm-baseline 11/25 대비 차이 0), rocky-b-g 콜드 백업 PASS(30파일, 원본 변화 0·사본 불일치 0, 구조 확인이며 복원 검증은 아님)
- R1 기동: OPNsense e4=VMnet14·e1=VMnet11, central VMnet15, rocky-b-g VMnet16(연결 전 조건 확인 후 조건부 승인으로 연결)
- R2 실측: RPM 기준선(rpmdb stat, `dnf.rpm.log` stat, 패키지 1191개, 목록 해시)을 **Rocky 패키지 사전 기준선으로 채택**(팀장 11:01). R3 종료·사후 비교 차이 0

### 15-2. R4~R7 1차 실행 — R6 s4 STOP (12:05 rev4 조건부 승인)

| 단계 | 결과 |
| --- | --- |
| H0·H1·반입·s2·s3 | PASS(고정본 해시 일치, manifest 198·모듈 9개, 중앙 Python 3.12.3 MOCK 3건) |
| **s4** | d_source·c_files·vm_state true, **apt(RPM) false → STOP**. `dnf.rpm.log` 크기가 R2 대비 58 B 늘어남 = 10:53:24 `logging initialized` 1줄(패키지 DB·수·목록 해시는 같음) |
| s5·s6 | **실행 안 함**. 안전 중단 정책 작동 확인. 원인 확인(읽기 전용 2건) → 결과 회수 → 종료·사후 비교 차이 0 |

- `dnf-makecache.timer`가 원인이라는 가설은 journal로 확인하지 못해 **미확정**으로 둔다.

### 15-3. run2 실제 E2E 1회 성공 (16:03 rev5 조건부 승인)

- rev5: s4 RPM 판정에 "dnf 시작 줄(`logging initialized`)만 늘어난 경우" 경계를 넣음(`dnflog_init_lines 2`, `dnflog_other_lines 0`, 패키지 DB·수·목록 해시 R2와 같음)
- G0 첫 시도는 입력 오타(`prinf`, rc 127)로 STOP → 팀장 승인 후 1회 재실행 rc 0
- **s4 4개 true → s4w → s5 REAL 1회**(exit 0, stderr 0, 저장·로드 success, **판정 24개 True / False 0**) → **s6 재조회 = CLI 보고서**(rocky-b, Rocky 9.8, schema 1.2, 판정 6개 True)
- FILE-01 진단 판정 `needs_review`는 시스템 실행 성공과 구분한다. s5·s6 장면은 녹화(원본 저장소 밖 보존)
- 사후: Ubuntu ReportStore 24개 해시 동일, 첫 실행 폴더 날짜 그대로, 종료 후 실행 VM 0·vm-baseline 차이 0
- 증거(`*-261126.png`, 해시 가림): `evidence/central-mgmt/`(r4~r6, run2 s2~s6·결과 묶음·사후 대조), `evidence/rocky-b/`(R2·P0). 콜드 백업 화면 2장(11/26 R0, 11/27 rocky-b-g)은 해시가 많아 저장소에 넣지 않았다

## 16. 3-C-2 내부·외부망 연결과 rocky-int DB·FTP 1단계 (2026-11-27)

### 16-1. 3-C-2 실행 (팀장 조건부 승인) — **PASS (실환경)**

| 단계 | 결과 |
| --- | --- |
| X0·X1 | 사전 기록(vm-baseline 11/26 대비 차이 0, GNS3 프로젝트 백업), SW-INT·SW-EXT·VPCS-INT·VPCS-EXT와 링크 4개 추가(기존 링크 5개 무변경) |
| X2 | OPNsense e0~e4 = VMnet10~14, central VMnet15, ubuntu-a VMnet16 — 예상과 같음. 승인된 NIC만 연결 |
| X3 | OPT2(`10.30.0.1/24`)·OPT3(`10.10.0.1/24`) 규칙 6개(I2a·I2b·I4a·I4b·I4c·E3) 생성·적용, 설정 XML 전후 백업(저장소 밖) |
| X4 | 회귀 기준 PASS(T2 허용, T4 차단 + 로그) |
| X5~X7 | 1차는 VPCS-INT 게이트웨이 ARP 실패로 판정하지 않음 → OPNsense 제한 재기동, GNS3 전체 재시작(팀장 승인) → 할당·central 데이터·기존 정책이 아침과 같음을 확인한 뒤 재개 |
| **T5** | VPCS-INT(`10.30.0.50`): 게이트웨이 응답, MGMT·DMZ·FW는 timeout + **I4a·I4b·I4c 규칙별 차단 로그** |
| **T6** | VPCS-EXT(`10.10.0.50`): DMZ·MGMT·FW 모두 timeout + **E3 EXT block all** 로그 |
| X8 | 회귀 PASS: central→ubuntu-a 진단 SSH 유지, ubuntu-a→central 22 차단 |

- 진행 중 STOP 4건(호스트 절전, GUI 조작 2건, VMnet 할당) → 모두 복구했다. 호스트 절전은 "안 함"으로 바꿨다.
- 남은 한계: VPCS 기반 차단 시험(Kali 아님), 서비스 허용 규칙(L4·L5·I1·E1·E2) 미적용, 별칭 `P_FW_MGMT` 값 442(승인표는 443, 기록만), D2b ICMP 전체 유형(기록만), GNS3 화면의 opnsense 정지 표시 불일치(실제 실행 중, 기능 무관)
- P3: `rocky-int`를 GNS3 템플릿으로 등록하고 `rocky-int-1` e0 ↔ SW-INT 연결 → VMnet17, central `ssh rocky-int` 확인(`10.30.0.10/24`, 기본 경로 `10.30.0.1`)

### 16-2. DB·FTP 1단계 (팀장 14:55 조건부 승인) — STOP 1·STOP 2

- 사전: rocky-int 콜드 백업 PASS(15개, 참조 8). 변경 전 조회에서 mariadb·vsftpd 미설치, 수신은 22·631만, SELinux Enforcing
- **STOP 1:** 15:00:38 rocky-int 정상 종료와 같은 때 ubuntu-a가 soft halt 실패 → 강제 종료(GNS3 로그에 stop 요청 없음). 팀장 재개 지시, 원인 미확정
- 내부 DVD ISO 저장소(GPG 키 확인)에서 MariaDB 13개 신규 설치만 하는지 `--assumeno`로 확인, C 대조(16:39)
- **STOP 2:** MariaDB 설치 1차(16:37:26)가 semodule 단계에서 정지(T)했고, 2차(16:53)는 1차 잠금을 기다림(S). 13개 중 8개만 설치됨. 팀장 지시로 **읽기 전용 확인만** 하고 그대로 둠. 1차 시작이 C 최종 OK(16:52)보다 앞선 절차 위반도 그대로 기록
- 19:51 호스트 전원을 끄기 위해 rocky-int를 VMware 일시 중단(suspend)으로 보존
- 증거(`*-261127.png`, 해시 가림): `evidence/gns3-host/`(3-C-2 토폴로지·VPCS·P3), `evidence/opnsense-g/`(인터페이스·규칙·차단 로그), `evidence/central-mgmt/`, `evidence/ubuntu-a/`, `evidence/rocky-int/`(STOP 2 상태)

## 17. 11/29(일) 위임 작업: STOP 2 복구, DB·FTP·DNS, S2, 중앙 진단 (2026-11-29)

팀장 공지로 그날 승인을 담당자 간 교차 확인에 위임(인프라는 C)했다. 실환경 변경은 모두 담당자 확인 뒤에 했다.

### 17-1. STOP 2 복구 — **완료**

| 순서 | 결과 |
| --- | --- |
| 상태 보존 사본 | 일시 중단 상태 그대로 콜드 사본(상태 파일 대조 OK) |
| 재개·대조 | 금요일과 같은 상태(1차 T·2차 S). 2차만 Ctrl+C, `jobs -l`에서 1차는 `Stopped` job. 1차의 tee·tail은 이미 끝나 있어 `fg`하지 않고 STOP |
| **STOP 3** | 16:11 rocky-int가 정상 종료 절차로 계획 외 재부팅. 요청 주체 미확인(직전 부팅 저널 없음). 재부팅 전 증거 tar 회수, 재부팅 뒤 기록(P1b): 멈췄던 1차가 종료 중 신호를 받아 13개 rpm이 등록되고 dnf 이력 Return-Code Failure |
| 안 2 (C 동의) | 정상 종료 → **11/27 콜드 백업으로 복원**(복원 스크립트 v2, 자가 시험) → 새 부팅 VMnet17 → `--assumeno` 확인 → **파이프 없이 1회 설치 rc 0** → dnf 이력 Success·13개·SELinux Enforcing·mysql 모듈·AVC 0 |

- 교훈: 설치 명령을 `| tee | tail` 파이프로 실행하면 파이프 한쪽이 끝날 때 설치가 신호를 받는다. 이후 설치는 파이프 없이, 출력 보존은 `script(1)`로 했다.

### 17-2. DB·FTP·DNS 1단계 (루프백 범위) — **PASS**

| 서비스 | 대상 | 결과 |
| --- | --- | --- |
| MariaDB 10.5.29 | rocky-int | `bind-address=127.0.0.1`, **127.0.0.1:3306만** 수신, 자동 기동, 버전 조회 |
| vsftpd 3.0.5 | rocky-int | listen=YES, IPv6 끔, `listen_address=127.0.0.1`, 익명 NO, **127.0.0.1:21만**, AVC 0 |
| BIND 9.16.23 | rocky-b-g | **127.0.0.1·::1의 53·953만**, UDP·TCP 질의 NOERROR, 기본 zone 적재 |
| 재부팅 후 | rocky-int | mariadb·vsftpd 자동 active, 수신 범위 그대로 |

- 설정 중 실수(백업 이름 오타 뒤 원본 삭제, sed 중복 적용, vsftpd 항목 오타)는 RPM 원본 추출·조건부 수정으로 그 자리에서 고치고 전후를 기록했다.
- DNS: 내부 ISO의 bind(el9_8.1)가 설치된 bind-libs(el9_8.13)와 맞지 않아 STOP → 공식 Rocky 9.8 vault의 같은 버전 bind RPM 1개를 사용자 승인 아래 받아 서명 확인 뒤 사용. 최신 버전은 기존 패키지 4개 업데이트가 필요해 쓰지 않았다.
- 범위 밖(미실행): 다른 망에서 접근, FTP 인증·전송, DMZ 53 개방, zone 추가, OPNsense 규칙 변경
- 콜드 백업: rocky-int(일시 중단 상태), ubuntu-a-g, rocky-b-g 각 1회 PASS

### 17-3. A/B/D 준비와 중앙 진단

- **B S2(ubuntu-a-g 수집기 설치) PASS:** 묶음 해시·`visudo -c`·`sudo -l` 확인, S2 v0.3 재확인. central A/B/D 저장 폴더(history·runs·reports, user1 700)
- **C SVC/FW/LOG(rocky-int) 1회:** 해시 16개 OK, 세 모듈 exit 0·stderr 0. SVC `needs_review`, FW·LOG `error`(nftables는 `permission_denied` 명시, firewalld·journal 조회는 실패만 기록하고 원인 미확정). 보안 PASS나 비정상 종료가 아니다. C 증거 대조 완료
- **SSH-01 before(ubuntu-a-g) 1회:** 읽기 전용, exit 0, **`vulnerable`**(root 실효값 `permitrootlogin without-password`, 기준 `no`). E 조치 전 기준값. 대상의 진단 묶음은 after 진단 때까지 보존
- 보류: A/B/D S4(D 운영 진입점·검증 담당 미정), E SSH-01 배치(S4·새 백업 뒤), WEB→DB·WAF(웹 VM 미구축), IDS(미착수)
- 운영 메모: GNS3 VMnet 범위가 10~17(8개)이라 rocky-int와 rocky-b-g는 동시에 켤 수 없다. ubuntu-a-g에는 VMware Tools가 없어 파일은 central을 거쳐 scp로만 보낸다.
- `evidence/gns3-host/A01_GNS3_최종구성도_261129.png`: 20시 40분 상태(opnsense·central·ubuntu-a-g 실행, rocky-int·rocky-b-g 정상 종료)
- 증거(`*-261129.png`, 해시·DNS COOKIE·PC 이름 가림): `evidence/rocky-int/`(A07 STOP 2 복구·DB, A08 FTP, A11 C 진단), `evidence/rocky-b/`(A09 DNS), `evidence/ubuntu-a/`(B00~B03·B10 S2, A10 SSH-01 사전, B12 SSH-01 before), `evidence/central-mgmt/`, `evidence/gns3-host/`

## 18. 11/30(월) 최종 통합: 백업·식별·B11, Central 배치, DNS central /32 (2026-11-30)

팀장 회신으로 11/29 위임이 11/30 최종 통합까지 연장됐다(A/B/D S4 우선, 담당자 교차 검증). 콘솔 입력을 줄이려고 central·rocky에는 vmrun(user1, 비밀번호는 운영자 입력)으로 스크립트를 넣고, sudo가 필요한 단계만 콘솔에서 한 줄로 실행했다. 모든 전달은 호스트 SHA → 도착 후 SHA로 대조했다.

### 18-1. ubuntu-a-g 새 콜드 백업·재식별·B11 — **완료**

| 순서 | 결과 |
| --- | --- |
| 밤사이 상태 | 11/29 21:01 세 VM 모두 게스트 정상 종료(`PM Soft Off`), GNS3 종료 |
| 콜드 백업 | 11/29 스크립트 무수정, 새 폴더. 36개 해시 일치, 원본 변경 0, 참조 20개 사본 안, 사본 읽기 전용(실제 복원 시험은 안 함) |
| 기동 | GNS3 Start → VMnet16 확인 후 NIC 연결(감시 스크립트) |
| 재식별 | central `ssh -o BatchMode=yes` → 호스트 키 질문 없음(known_hosts ED25519 지문 = 대상 지문), `Target-Ubuntu`, `10.20.0.10/24`, 대상이 본 출발지 `10.40.0.10`, 부팅 09:42 |
| B11 (S3 직전 재대조) | lib 8개·래퍼·설정·sudoers 11개 기대값 일치, `visudo -c` 5개 성공, `sudo -l` 기존 5개 + `secureops-b-read ""`. 보완: S2 zip 다시 전달 후 `sha256sum -c` 8개 성공, 래퍼·설정 해시 개별 실행 |

- 재부팅으로 `/tmp`가 비워져 B10의 `sha256sum -c` 대신 기대값을 스크립트에 넣어 대조하고, 뒤에 S2 zip을 다시 옮겨 원래 방식으로도 확인했다.

### 18-2. Central A/B/D 배포 준비 (S4 실행 전) — **완료**

| 항목 | 결과 |
| --- | --- |
| central 실측 | Ubuntu 24.04.5, CPython 3.12.3, glibc 2.39. **pip·ensurepip·11/20 D venv 없음** — central-mgmt-g는 11/20 D 준비 전에 복제된 VM이라서 |
| 전용 venv | 새 경로 `secureops-abd-261130/.venv-cp3123`. `--without-pip` + 오프라인 pip wheel로 부트스트랩, 해시 고정 wheel 6개, `pip check` 정상, import 위치 모두 venv 안. 시스템 Python·apt 무변경 |
| 소스 배치 | 새 하위 폴더 `release-20261130-b530f17a`, 내부 해시 29/29, venv `-I -B`로 모듈 20개 import·스키마 3개 로드, 진입점 실행 없음 |
| Preflight 근거 | 저장 루트 3개 user1 0700·ACL 없음(`ls` `+` 없음·xattr 없음)·로컬 ext4, 백업 ID·manifest·실행 원문 SHA |

- S4 실제 E2E는 승인 발급자 인증·TTL·철회와 신뢰 공급 경로 합의 전이라 **STOP 유지**.

### 18-3. C DNS 사후 진단(A1)과 DNS central /32(A4) — **PASS**

| 단계 | 결과 |
| --- | --- |
| A1 C 진단 | rocky-b-g, 고정 코드 16개 배치·검증 → SVC/FW/LOG 각 1회: SVC needs_review, FW·LOG error(nftables 권한 거부, firewalld·journal 조회 실패, 원인 미확정). 결과 원문 보존 |
| 읽기 전용 조회 | named는 기본 설정(view 없음, `recursion yes`, 루프백만), firewalld `public`에 53 허용 없음 |
| 콜드 백업 | rocky-b-g 정상 종료 후 36개 해시 일치 |
| named 변경 | 해당 줄만 수정: `listen-on` +10.20.0.20, `allow-query` +10.40.0.10, `recursion no` + 재귀·캐시·전송 차단, zone `secureops.test`(ns1 A 10.20.0.20). 검사 3개 rc 0 → 재시작 |
| 방화벽 | firewalld `public` rich rule 2개(10.40.0.10/32 → 53 tcp·udp) runtime → 시험 뒤 permanent(일치). OPNsense LAN `L4 central to DMZ dns (/32)`: H_CENTRAL → H_DNS:53 TCP/UDP, log |
| central 시험 | A(UDP·TCP)·SOA NOERROR+aa, 없는 이름 NXDOMAIN+aa, 외부 재귀 REFUSED(ra 없음), AXFR 거부(named journal `denied`). **6/6 PASS**, localhost 4종 권한 응답, 관리 SSH 회귀 정상, AVC 없음 |

- NIC 연결 전에 로컬 설정을 적용했고, 시험은 연결 뒤에 했다.
- named의 `network unreachable … './DNSKEY'` 반복은 원인 미확정(WAN 없음 추정)으로 남기고 기능 판정과 분리했다.
- 범위 밖·미검증: INT·EXT·다른 DMZ 클라이언트, 비허용 출발지 차단 실측.

### 18-4. FTPS 착수 조건(A5) — 진행 중

- rocky-int 읽기 전용 조회: vsftpd 3.0.5(OpenSSL 3.5.5) TLS 옵션 지원, 현재 127.0.0.1:21만, PAM `pam_shells` 필수, 시험 계정·경로 없음, SELinux ftpd boolean 모두 off, firewalld 21 없음.
- rocky-int 서비스 설치 후 콜드 백업(17개 해시 일치) 완료. 계정·SSH 차단·SELinux·TLS 최종 설정은 C와 확정 전이라 **적용 보류**.

### 18-5. 오후 추가 (11:00~)

| 작업 | 결과 |
| --- | --- |
| Central 신뢰 경계 add-on | 별도 폴더 반입, D 검사기 4/4 PASS(초기화 거부·live 차단·외부 호출 0), release·venv 무변경 |
| ColdBackup 시간 범위 패치 후보 | add-on 별도 사본에서 파일 1개 교체, 검사기 4/4 PASS. 새 시간 범위 분기 자체의 Linux 실행은 미검증 |
| ubuntu-a-g 백업 격리 복원 시험 | GNS3 밖 새 폴더로 복원, manifest 36/36(복원 전후), 복원본만 NIC 미연결·GNS3 시리얼 파이프·CD-ROM 끔, 부팅 → 사용자 로그인 성공. 서비스·파일 내부 확인은 안 함. 1차 시도(시리얼 파이프 충돌, 운영 VM 영향 없음)는 별도 폴더로 보존 |
| SSH-01 배치 전 기준값 | ubuntu-a-g sshd(Include 12행, 전역 `Subsystem sftp` 124행, Match 없음), 세 계정 `sshd -T`·`sudo -l`, sudoers.d, B 파일. E 최종 소스 Python 3.12.3 해시 19/19·컴파일 13·import 6(실행 없음) |
| A5 추가 조회 | vsftpd man page로 `pasv_address` 지원·TLS 1.0/1.1·implicit 기본 off 확인, rocky-int sshd(Match·DenyUsers 없음) |
| 결정8 대조 | `P_FW_MGMT` 442(승인 443), L3b·D2b ICMP 전체 유형(승인 echo-req) — 정정안 교차 검토 중, 미적용 |

### 18-6. 증거

`evidence/<서버>/` 11/30 캡처 29장(해시·해시 접두어·메모리 주소 가림, OCR 후 전부 눈으로 확인, OCR이 놓친 2곳은 직접 가림): `ubuntu-a/A03_*`·`B11s3re*`·`SSH01pre_*`·`RT_*`, `rocky-b/A12_*`·`A13_*`, `opnsense-g/A13_*`, `rocky-int/A14_*`.

## 변경 이력

| 버전 | 일자 | 내용 |
| --- | --- | --- |
| v1.0 | 2026-11-30 | 18장 11/30 최종 통합(ubuntu-a-g 백업·재식별·B11, central venv·소스 배치, A1 C DNS 진단, A4 DNS central /32 PASS, A5 사전 조회·rocky-int 백업), 11/30 증거 17장(해시 가림) |
| v1.0 | 2026-11-29 | 15장 Rocky FILE-01 사전 실측·R6 s4 STOP·run2 성공(11/26), 16장 3-C-2·P3·DB/FTP 1단계·STOP 1·2(11/27), 17장 11/29 위임 작업(STOP 2 복구·STOP 3, DB·FTP·DNS PASS, B S2, C SVC/FW/LOG, SSH-01 before, A01 토폴로지), 11/26·27·29 증거 추가(해시·MAC·E: 경로·PC 이름 가림) |
| v1.0 | 2026-11-25 | 14장 Ubuntu FILE-01 첫 실제 중앙 E2E(S0~S6 결과, 판정 구분, 미검증, 보존·사후 확인, 토폴로지 캔버스, Rocky 다음 단계), 증거 추가. 11/16 SSH-01 증거 8장 추가(sudoers 해시 가림) |
| v1.0 | 2026-11-24 | 13장 3-C-1 실행 기록(C4 결과, 실제 VMnet 할당, GNS3·호스트 동작, VMnet8 오연결 1·2차, 남은 변경·원복), 증거 추가 |
| v1.0 | 2026-11-23 | 상단 상태 갱신, 11장 `rocky-int` 생성·기본 설정·사고 정정·콜드 백업, 12장 3-B 실행 기록(원본 보호, B1~B4, 원본 무변경, DNS 방향), 증거 17장 |
| v1.0 | 2026-11-23 | 10장 3-A 실행 기록(OPNsense 26.7 설치·초기 설정, NIC 대응, O4 강제 종료 원인, O5 자동 업데이트, 증거) |
| v1.0 | 2026-11-20 | 2단계 완료·결과 수용 반영(상단 상태, 승인 현황, 7장 진행 현황), 3단계 전 복제본 격리 조건, 9장 2단계 실행 기록(사전 점검, 단계별 결과, ZIP SHA-256, 운영 확인 사항 O1~O3, 증거) |
| v1.0 | 2026-11-19 | 1단계 결과 접수·2단계 조건부 승인 반영(승인 현황 표) |
| v1.0 | 2026-11-19 | 팀장 회신 반영: 승인 현황 표(1단계 승인, 2·3단계 단계별 승인, VMnet 대체안 즉시 전환 금지, GUI WAN 개방 불승인, SSH-01 문맥 B·D 협의) |
| v1.0 | 2026-11-19 | 최초: 사용자 PC 점검 결과, GNS3 VM 미사용·복제본 사용 결정 제안, 토폴로지, VM·IP·서비스 목록, 자원, OPNsense 인터페이스·규칙 초안, Suricata IDS, 위험 11건, 단계별 구축·전환 순서 |
