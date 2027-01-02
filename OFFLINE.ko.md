# 네트워크 없이 Linux CLI 패키지 준비

[English](OFFLINE.md) · [데스크톱 빌드](BUILD.ko.md) · [설치](INSTALL.ko.md)

동일한 빌드에서 검토한 x86-64 Linux Desktop DEB와 상대 경로별 SHA-256 JSON을 입력합니다. Node, 워커, 라이선스를 포함한 앱 트리를 포장합니다. 데스크톱 자동 실행, 브로커, 엔진, 이미지, 서비스를 설치하지 않습니다. Runtime에 Stackliner 계정이나 바이너리는 필요하지 않습니다. 별도 Stackliner Community 패키지는 자체 DEB와 파일표로 같은 도구를 사용할 수 있습니다.

## 빌드 장비에서 준비

Linux 일반 계정, Python 3.11 이상, GNU readelf, dpkg-deb, gzip/tar가 필요합니다. RPM은 rpmbuild와 해당 배포판 매크로가 필요합니다. 전용 작업 디렉터리에서 소스와 도구를 먼저 검증합니다. 승인된 별도 경로에서 기대 해시값을 소문자 16진수 64자리로 전달받으세요. 출처를 모르는 파일에서 직접 계산한 값으로는 발행자를 확인할 수 없습니다. 신뢰하는 경로와 정규화된 DEB 절대 경로, 새 출력 폴더를 지정합니다. 필요한 형식만 선택할 수 있습니다.

```sh
umask 077
python3 -IB tools/offline_linux.py sandbox \
  --deb "$REVIEWED_DEB" --sha256 "$APPROVED_DEB_SHA256" \
  --files "$REVIEWED_MAP" --map-sha256 "$APPROVED_MAP_SHA256" \
  --formats tar rpm deb --output "$NEW_DIRECTORY"
```

`inventory.json`에서 파일별 권한, 해시와 아카이브 해시를 확인합니다. 대상의 의존성과 ABI를 대조하세요. 반입 전에 조직이 승인한 서명 절차로 목록을 서명합니다. 이 도구는 자동 서명하지 않습니다. 라이선스와 고지, 승인된 OCI 레이아웃, 로컬 패키지 의존성, 오프라인 검증 도구, 복구본을 함께 준비합니다. 사용 중인 상태 디렉터리를 배포 파일에 담지 마세요.

## 설치와 업데이트

관리 서버는 기존 패키지 검증 정책과 저장소를 사용합니다. 설치 경로는 `/opt/sandbox-community-cli`입니다. 사용자 시험은 새 전용 경로에 검증한 TAR를 풉니다.

```sh
printf '%s  %s\n' "$APPROVED_TAR_SHA256" "$TAR_PATH" | sha256sum -c - || exit 1
NEW="$(mktemp -d)" || exit 1
tar --no-same-owner -xzf "$TAR_PATH" -C "$NEW" || exit 1
"$NEW/sandbox-community-cli/sandbox" commands --json
"$NEW/sandbox-community-cli/sandbox" policy list --json
```

`desktop/` 아래의 서비스 예제 세 개는 `/opt/<제품명>-community-cli` 고정 설치 경로를 사용합니다. [설정 안내](desktop/README.md)를 따르되 현재 데스크톱 서비스를 덮어쓰거나 다른 설치본의 유닛과 섞지 마세요. 다른 경로에 푼 TAR에서 유닛을 설치하지 마세요. 관리자가 설정과 소켓을 소유하는 Runtime 한 벌을 명시적으로 선택해야 합니다. WASI 0.3 명령 서비스에는 전용 계정과 cgroup v2 위임이 필수입니다. systemd 251~253에서는 위임 속성과 서비스에 자기 프로세스만 존재하는지 확인하고 하위 그룹으로 이동합니다. 격리가 불가능하면 실행을 거부합니다.

실제 경로의 실행 파일을 사용합니다. 최종 사용자는 컴파일러나 별도 Node가 필요하지 않습니다. Linux x86-64, libgcc, libstdc++, coreutils, /bin/sh와 설치본의 의존성에 명시된 glibc 버전(최소 2.34)이 필요합니다. 빌드할 때 `SANDBOX_TARGET_GLIBC`를 지정하면 호환되지 않는 파일을 사전에 거부합니다. TAR은 의존성을 강제하지 못하므로 반입 시 검사 결과를 함께 보관합니다. Python 3과 crun이 필요한 호스트 기능은 사내 저장소에서 의존성을 준비합니다. 네임스페이스 매핑, cgroup v2 위임, 저장소와 보안 정책을 확인하세요. WASI 명령은 격리 워커 서비스, AI 코드는 승인된 [격리 이미지](AGENT.ko.md)가 필요합니다. 설치만으로 실행 권한이 부여되지는 않습니다.

이전 패키지와 사용자 상태·승인·설정의 일관된 백업을 보관합니다. 시험 대상에 새 작업 배치를 멈추고 기존 작업이 종료된 후 전환합니다. 독립 경로에서 후보의 기능을 진단하고 확인한 후 배포합니다. 복구할 때는 이전에 검증한 패키지와 호환되는 상태 백업을 함께 사용합니다. 바뀐 상태를 대조한 후 업무를 재개합니다. 같은 상태를 두 버전에서 동시에 사용하거나 운영 서비스를 자동 교체하거나 승인 없이 이전 보안 정책을 복원하지 마세요.
