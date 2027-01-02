# 격리 시험 성능 측정

[English](README.md) · [Rootless 설정](../examples/rootless-config.mjs)

**네트워크 장치가 lo 하나인 일회용 Linux 시험기**에서만 실행합니다. OCI 측정은 자체 시험 컨테이너를 만들고 제거합니다. 다른 업무와 데이터를 보관하지 않는 빈 데몬을 준비하세요. 측정을 위해 소켓 권한이나 시스템 보안을 완화하지 마세요. 하드웨어, 가상화, 배포판, 권한, 엔진·이미지 버전과 캐시 조건을 함께 남깁니다.

## 네이티브 컨테이너

Python 3.11 이상과 CPU, 메모리, PID 제한을 적용하는 cgroup v2가 필요합니다. 외부망 없이 UID:GID 10001:10001로 읽기 전용 루트에서 시작하여 중지 전까지 대기하는 검증된 OCI 이미지를 준비합니다. 볼륨은 선언하지 않습니다. 모든 데몬에 같은 바이트와 시작 설정을 미리 적재합니다. Sandbox 전용 계정에는 검토한 별칭과 manifest를 승인합니다. Docker와 Podman은 이미지 조회로 config를 대조하고 Sandbox는 검토자가 승인한 레이아웃의 config digest를 사용합니다. 모든 digest는 `sha256:`을 포함합니다.

```sh
# 각 데몬 소유자로 실행합니다. SOCKET은 심볼릭 링크가 없는 소유자 전용 절대 경로입니다.
python3 -IB bench/engine.py --disposable --engine docker --socket "$SOCKET" --config "$CONFIG" --runs 10
python3 -IB bench/engine.py --disposable --engine podman --socket "$SOCKET" --config "$CONFIG" --runs 10
python3 -IB bench/engine.py --disposable --engine sandbox --socket "$SOCKET" --config "$CONFIG" \
  --ref "$APPROVED_ALIAS" --manifest "$MANIFEST" --project local --runs 10
```

기본 직렬 측정은 CPU 1개, 메모리 256 MiB, 프로세스 64개, 네트워크 차단을 요청합니다. `--idle 5`로 유휴 관측 시간을 정하고 `--parallel 2`로 동시성을 지정합니다(최대 8). Sandbox의 계획·실행과 호환 API의 생성·시작은 측정 범위가 다릅니다. rootful과 rootless의 격리 차이도 표시하세요. 실패 시 다음 배치를 중단합니다. 시험기 자원은 요청 ID나 데몬 목록에서 잔여 상태를 확인하고 해당 시험기에서만 정리하세요.

## WASI 명령

제한된 Linux 0.3 워커와 브로커를 설치합니다. root가 소유한 `bin/sandbox.js` 포함 경로와 Node 바이너리, 보호된 디렉터리 안의 검증된 컴포넌트를 지정합니다. 권한을 부여받은 일반 계정으로 공개 시험 인자만 전달합니다. 격리 적용과 누락 항목 0개를 확인하고 출력 바이트의 해시까지 대조합니다.

```sh
EXPECTED="sha256:$(printf 'sum=42\n' | sha256sum | cut -d' ' -f1)"
python3 -IB bench/command.py --disposable --runtime "$RUNTIME_ROOT" --node "$NODE" \
  --component "$COMPONENT" --digest "$COMPONENT_SHA256" --output-digest "$EXPECTED" \
  --arg 19 --arg 23 --runs 10
```

## JSON 해석

`sandbox.benchmark/v1`에 최초 관측, 가능한 경우 반복 집계, 원자료, 실패 건수와 비율, 총 시간, 부대 작업을 포함한 처리량을 담습니다. 각 항목에 값이 있는 성공 표본만으로 건수, 산술 평균, 중앙값, 최근접 순위 p95·p99를 계산합니다. 요청 수와 실제 시도 수를 대조하세요. 미수집은 0이 아닙니다. 3회 시험에서 p95·p99는 모두 최댓값이므로 장기 지연을 판단할 수 없습니다. 이미지는 사전 적재하며 파일시스템 캐시는 통제하지 않습니다. 에뮬레이션과 실물, OCI와 WASI, 서로 다른 권한과 불완전한 표본은 구분합니다. 최초 반입, 증빙 생성 단독 비용, 망 처리량, 장기 안정성과 장애 복구는 별도 시험이 필요합니다.
