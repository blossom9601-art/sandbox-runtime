# 설치와 복구

[English 및 검증 명령](INSTALL.md) · [독립 빌드](BUILD.ko.md)

[1.0.1 다운로드](https://sandbox-workspace.com/Sandbox/download/) · [GitHub 릴리스](https://github.com/blossom9601-art/sandbox-runtime/releases/tag/v1.0.1). 운영체제별 파일과 같은 제품, 같은 버전의 체크섬 목록, 분리 서명, 인증서를 한 디렉터리에 두세요. 직접 빌드한 파일에는 기존 서명을 사용할 수 없습니다.

### Windows x64

서명된 후보의 경우 [원문 Windows 검증 블록](INSTALL.md#windows)으로 인증서 지문, SHA256SUMS.p7s와 목록, 설치 스크립트와 ZIP을 모두 대조합니다. 신뢰 루트를 추가하지 마세요. 직접 빌드했다면 별도로 확인한 해당 ZIP의 SHA-256을 $archiveHash에 넣으세요. WebView2가 설치된 일반 사용자 환경의 출력 폴더에서 실행합니다.

~~~powershell
./Install-Desktop.ps1 -Product Sandbox -Sha256 $archiveHash -NoShortcut
~~~

출력된 폴더의 Sandbox.Windows.exe를 실행합니다. 새 버전을 별도 해시 경로에 설치하고 기존 설정과 볼륨을 백업한 뒤 전환하세요. 복구 시 새 창을 닫고 보관한 이전 폴더의 실행 파일로 돌아갑니다. 사용하지 않는 버전의 바로 가기와 그 버전 폴더만 정리하세요.

### Ubuntu 24.04 amd64

[Linux 검증 블록](INSTALL.md#linux)으로 후보를 검증한 후 해당 폴더에서 실행합니다.

~~~sh
sudo apt install ./sandbox-community-desktop_1.0.1-1_amd64.deb
dpkg-query -W sandbox-community-desktop
~~~

일반 그래픽 계정으로 앱을 실행합니다. 기존 작업과 상태를 확인한 뒤 해당 패키지를 사용하는 서비스만 중지하고 업그레이드하세요. 복구는 검증된 이전 DEB에 `sudo apt install --allow-downgrades ./이전파일.deb`를 사용합니다. 호환되지 않는 데이터는 같은 세대의 백업으로 복원합니다. 제거는 `sudo apt remove sandbox-community-desktop`을 사용하고 사용자 데이터는 별도로 보존하세요. [선택 서비스](desktop/README.md)의 정책과 접근 권한을 확인하세요.

데스크톱 아이콘 제공 [Flaticon Uicons](https://www.flaticon.com/uicons), Freepik Company.
