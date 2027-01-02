# 런타임 구조와 지원 범위

[English](ARCHITECTURE.md) · [빌드](BUILD.ko.md)

CLI, 데스크톱, 라이브러리는 실행 계획을 검토하고 로컬 실행기로 전달합니다. src/native/api.js의 NativeRuntimeApi.describe()에서 implementedOperations를 확인하세요. [예제](examples/describe-runtime.mjs)는 백엔드가 없을 때 빈 목록을 출력합니다. 계약에 이름이 존재하는 것만으로 실행 가능성을 판정할 수 없습니다.

| 영역 | 동작과 조건 |
| --- | --- |
| OCI | 이미지 검증, 스냅샷, 명세 컴파일, 생성·기동·조회·중지·삭제를 지원하는 네이티브 백엔드가 필요합니다. |
| Rootless | [사용자 서비스](ROOTLESS.md)의 유효 UID, 하위 ID 매핑, cgroup 위임과 실제 프로세스 증적을 대조합니다. 일반 계정으로 UI만 실행하면 조건을 충족하지 않습니다. |
| 네트워크·저장소 | 노드별 네임스페이스, 관리형 볼륨과 스냅샷을 확인합니다. 사용자 서비스는 외부 네트워크를 차단하며 단일 복제본, 읽기 전용 루트로 제한됩니다. |
| 명령·콘솔 | 단발 exec와 대화형 터미널을 구분합니다. 사용자 서비스 소켓은 셸을 제공하지 않습니다. 네이티브 API의 각 기능을 확인하세요. |
| 상태·복구 | 로그, 통계와 로컬 복구 원장을 제공합니다. 디스크 보존과 분산 복구는 별도 검증 대상입니다. |
| Wasm | 명령, HTTP, 플러그인을 따로 확인합니다. 명령 성공만으로 HTTP 실행이나 격리가 확인되지 않습니다. |

| 작업 | Sandbox Runtime | [Docker](https://docs.docker.com/reference/cli/docker/) | [Podman](https://docs.podman.io/en/latest/markdown/podman.1.html) |
| --- | --- | --- | --- |
| 명령 확인 | node bin/sandbox.js commands --json | docker --help | podman --help |
| 일반 계정 사전 확인 | sandbox-rootless probe | Rootless 데몬 설정 | Rootless 실행 환경 확인 |
| 이미지 조회 | inspectImage | docker image inspect IMAGE | podman image inspect IMAGE |
| 컨테이너 실행 | 승인한 로컬 이미지로 plan 후 run | docker run --rm IMAGE | podman run --rm IMAGE |
| 명령 실행 | exec 지원 여부 조회 후 호출 | docker exec NAME COMMAND | podman exec NAME COMMAND |

버전과 실제 호스트 조건을 맞춰 비교하세요. 위 표는 작업 방식의 비교입니다. 속도, 안정성, 전체 호환성에 대한 우열은 검증하지 않았습니다.
