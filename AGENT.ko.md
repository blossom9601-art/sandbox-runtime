# AI 작업 격리와 실행 증빙

[영문 준비 절차와 빌드 명령](AGENT.md) · [일반 계정 컨테이너](ROOTLESS.ko.md)

Linux x86-64에서 선택적으로 사용한다. 외부 모델, 계정 가입, 중앙 DB와 별도 관리 제품은 필요 없다.
실행 계정은 /dev/kvm을 읽고 쓸 수 있는 일반 사용자여야 한다. Windows의 Linux 실행에는 별도 Linux
백엔드가 필요하다. KVM 접근권이나 승인된 인터프리터가 없으면 실행을 거부한다. 장치 전체 공개,
호스트 직접 실행, 권한 상승 또는 에뮬레이션으로 전환하지 않는다.

1. 관리자용 격리 환경에서 검증된 커널, QEMU, SeaBIOS와 펌웨어, 정적 C 도구, Python 3.11 이상을 준비한다.
   영문 문서의 명령으로 guard와 guest-init을 빌드하고 승인된 해시를 고정한다. 도구에 setuid를 부여하지 않는다.
2. 사용할 언어만 선택해 agent/prepare.py로 개인용 이미지를 만든다. 구성 물질과 배포 권리를 검토하고
   appliance.json의 SHA-256과 실제 위치를 별도로 보관한다. 일반 설치본에는 이 OS 이미지가 없다.
3. 영문 문서의 SANDBOX_AGENT_* 변수를 설정하고 아래 순서로 실행한다. 프로그램 내용은 표준 입력으로만 받는다.

```sh
umask 077
sandbox policy list
sandbox policy validate < examples/agent/offline.json
sandbox ai run < examples/agent/offline.json
sandbox receipt list
sandbox receipt show "$REQUEST_ID"
sandbox receipt audit
sandbox receipt export > report.json
```

기본 프로파일은 네트워크 차단, 읽기 전용 루트, 임시 /work, 전달한 파일만 /input에 제공한다.
게스트 사용자와 그룹은 10001이며 Linux capability를 제거하고 권한 상승 차단과 seccomp를 적용한다.
CPU·메모리·프로세스·쓰기 공간·실행 시간·출력 크기를 제한한다. 호스트 가상화 비용은 별도다.
내부 API 허용 목록은 강제할 백엔드가 없어 거부한다. 출력에는 민감한 데이터가 포함될 수 있으므로
터미널에서 임의로 실행하거나 일반 로그에 기록하지 않는다.

`sandbox ai serve`는 사용자 전용 상태 폴더의 agent-v1.sock에서만 요청을 받는다.
HTTP 경로와 오류별 조치는 영문 문서를 참조한다. 요청 키를 보존한 채 상태를 조회한다.
같은 요청을 두 번 실행하지 않으며 동일한 식별자의 입력이 달라지면 거부한다.
프로젝트나 사용자가 다르면 새 상태 폴더가 필요하다. 서비스 실행 중 원장을 복사하지 않는다.
소유자가 사라지고 4분이 지난 미완료 실행은 `sandbox cleanup`으로 중단 사실만 기록한다.

**도구 → AI 실행 보고서 → JSON 보고서 열기**에서 파일을 선택한다. 정책, 실제 부여 권한, 실행 시간,
정리 결과를 확인한다. 페이지당 종료된 요청 50건까지 포함한다. 이어서 내보낼 때는 직전 through 값을
`sandbox receipt export N`의 N으로 지정하고 이전 head와 다음 anchor가 일치하는지 확인한다.
페이지의 체크섬 일치가 발급자의 신원이나 외부 서명을 보증하지 않는다. 코드·출력·입력 본문은 포함하지 않는다.
서명을 제공하는 WASM 증빙과 구분한다. 업그레이드와 복구 시 실행을 비우고 사용자별 원장을 보호해 백업한 뒤
검증된 이미지 위치와 승인 해시를 한 쌍으로 변경하거나 원복한다.
