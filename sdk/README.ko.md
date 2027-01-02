# 로컬 Agent SDK

[English](README.md) · [OpenAPI 3.1](openapi.json) · [실행 이미지 준비](../AGENT.ko.md)

Linux 일반 사용자가 개인 디렉터리에 `agent-v1.sock`을 열면 같은 UID의 Python, JavaScript·TypeScript, Go 프로그램에서 호출할 수 있다. Stackliner와 외부 모델 계정이 필요 없다. 호스트 관리자와 실행 계정의 프로세스는 신뢰 경계 안에 있다. 소켓을 컨테이너에 전달하거나 네트워크에 노출하지 않는다.

1. [실행 예제](README.md)의 첫 번째 명령으로 0700 상태 경로를 만들고 `sandbox ai serve`를 실행한다. 같은 상태 경로와 `AGENT_SOCKET`을 지정한 별도 셸에서 원하는 언어의 예제를 사용한다.
2. `identity`에서 프로젝트와 UID를 확인한다. `profiles`와 `plan`으로 네트워크, 파일, 시간, 출력 제한과 변경점을 확인한다. 정책 검토는 실제 장비 검증과 구분한다.
3. `requestId`를 먼저 보존한 다음 `run`을 한 번 호출한다. 승인된 이미지나 KVM이 없으면 실행이 거부된다. 셸로 우회하지 않는다.
4. 반환된 증빙에서 `success`, `phase`, `failure`, `cleanup`을 확인한다. 통신 장애 시 기존 요청 ID로 `receipt`를 먼저 조회한다. 다른 본문으로 같은 ID를 보내면 409로 거부된다. 같은 본문을 재전송하면 이전 출력은 반환되지 않는다.
5. `report`의 `through`를 다음 `after`로 사용해 50쌍씩 읽는다. 이전 페이지의 마지막 해시와 다음 시작 해시를 비교한다. 로컬 해시 체인은 외부 공인 시각을 증명하지 않는다.

인증 정보, 코드 본문, 입력과 출력은 로그에 남기지 않는다. 지원 범위는 Agent API 8개다. 네이티브 서비스와 WASI 사용법은 [Runtime 설명서](../README.ko.md)를 참고한다.

## 오프라인 계약 검사

검토한 의존성을 갖춘 소스 루트에서 실행합니다. Linux 일반 사용자 계정, 짧은 임시 절대 경로, Python 3.11 이상, Node 24, Go 1.22 이상이 필요합니다.

```sh
test "$(id -u)" -ne 0
LAB="$(mktemp -d)"
(cd sdk/go && GOPROXY=off GOTOOLCHAIN=local go build -trimpath -o "$LAB/bridge" ./verify)
TMPDIR="$LAB" python3 -IB sdk/verify/local.py "$LAB/bridge"
```

소유자 전용 API를 별도로 시작하고 격리 실행 이미지는 지정하지 않습니다. 세 요청은 모두 거부되어야 합니다. 같은 요청을 재전송하면 최초 증빙을 돌려주고 내용을 바꾸면 충돌로 거절합니다. 완료 기록 3개와 감사 사건 6개도 검사합니다. 이 시험은 계약과 거부 동작만 검증합니다. 게스트 안의 실행 성공은 별도로 검증합니다.
