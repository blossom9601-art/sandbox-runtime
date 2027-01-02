# 소스에서 독립 빌드

[English](BUILD.md) · [데스크톱 필수 도구](desktop/README.md) · [설치](INSTALL.ko.md)

RELEASE_INPUTS.json이 포함된 소스 사본에서 시작합니다. 이전 태그는 해당 태그의 안내를 따르세요. Runtime 자체 빌드에는 다른 제품이나 계정이 필요 없습니다. Node.js 24와 npm, Python 3.11 이상, Rust 1.96.1, C/C++ 컴파일러가 필요합니다. Windows에서는 python3 대신 python을 사용할 수 있습니다.

~~~sh
python3 -B tools/release_inputs.py
npm ci --ignore-scripts --no-fund --no-audit
rustup toolchain install 1.96.1 --profile minimal --target wasm32-wasip2
rustup override set 1.96.1
npm run build:examples
node bin/sandbox.js commands --json
node examples/describe-runtime.mjs
python3 -B tools/release_inputs.py --desktop-deps
python3 -B tools/release_inputs.py --archive ../runtime-source.tar.gz
~~~

Windows 빌드에는 MSVC, Roslyn, 같은 SDK 폴더의 MakeAppx와 MakePri가 필요합니다. 패키징 단계에서 원본 로고를 이용한 투명 PNG와 제품별 리소스 인덱스를 검증합니다. 실행 환경에는 WebView2가 필요합니다. Ubuntu 24.04 amd64는 build-essential, pkg-config, dpkg-dev와 실행용 GTK 3, WebKitGTK 4.1이 필요합니다. 별도 Python 가상환경에 fonttools 4.62.1을 준비하고 OS에 맞는 한 줄을 실행하세요.

~~~sh
python -B desktop/build.py windows --cache ../win-inputs --out ../windows-out
python3 -B desktop/build.py linux --cache ../linux-inputs --out ../linux-out
~~~

Linux 빌드에는 binutils의 GNU `readelf`가 필요합니다. 예를 들어 `SANDBOX_TARGET_GLIBC=2.34`를 환경변수로 설정하고 데스크톱과 [오프라인 CLI](OFFLINE.ko.md)를 빌드하면 실행 파일이 이 버전보다 최신의 glibc를 요구할 때 중단합니다. 실제 설치 하한은 포함된 모든 ELF의 요구 버전을 검사해 최소 2.34부터 결정합니다. 알 수 없는 라이브러리와 별도 실행 검색 경로도 거부합니다.

대상 배포판 전용 빌더나 검증한 sysroot를 사용하세요. 네이티브 Rust 워커에 별도 링커를 사용할 때만 `SANDBOX_SHIM_LINKER`에 실행 파일의 정규 절대 경로, `SANDBOX_SHIM_LINKER_SHA256`에 별도로 승인한 소문자 SHA-256을 함께 설정합니다. 래퍼가 쓰는 컴파일러, 시작 오브젝트, 로더, 라이브러리와 링커 스크립트의 버전도 고정하고 도구와 sysroot별로 캐시를 분리하세요. sysroot는 설치본에 넣지 않습니다. Node와 Wasm 워커도 검사하고 실제 대상 OS에서 설치, 커널 기능, GUI, cgroup과 사용자 네임스페이스를 확인하세요.

폐쇄망에서는 같은 OS에서 전용 npm·Cargo·빌드 캐시와 도구를 미리 준비하고 해시를 별도로 검증합니다. npm ci에 `--offline --cache ../npm-cache`, 최종 빌드에 `--offline`을 추가하세요. 외부 연결을 차단한 상태에서 예제와 빌드를 다시 실행하세요. [세부 절차](BUILD.md#offline-and-reproducibility)를 참고하세요. 캐시에 계정 설정이나 자격 증명을 넣지 마세요.

소스 수정 시 검토한 파일만 LF 기준 SHA-256을 갱신합니다. 새 파일은 재배포 권한과 경로를 검토한 후 명시적으로 추가하세요. 무결성 목록은 출처 인증을 대신하지 않습니다. 새 출력 폴더의 source-inputs.json과 제품별 files.json을 보관하세요. 일치하는 Community 사본이 있을 때에만 `--stackliner ../stackliner`를 추가합니다.
