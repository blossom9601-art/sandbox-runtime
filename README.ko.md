# Sandbox Runtime

[English](README.md) · [빌드](BUILD.ko.md) · [설치](INSTALL.ko.md) · [기능 비교](ARCHITECTURE.ko.md) · [변경 이력](CHANGELOG.ko.md)

Sandbox Runtime은 OCI 컨테이너 및 WebAssembly 작업의 실행 계획, 허용 범위와 실제 결과를 로컬에서 확인하는 오픈소스 런타임입니다. 개인과 기업은 [Apache-2.0](LICENSE) 조건에 따라 무료로 사용하고 수정, 재배포, 상업적 활용을 할 수 있습니다. 명칭·로고와 제3자 구성 요소는 각각 [상표 정책](TRADEMARK.ko.md)과 [고지](THIRD_PARTY_NOTICES.ko.md)를 따릅니다. package.json의 private은 npm에 실수로 게시하는 것을 막습니다.

[1.0.1 다운로드](https://sandbox-workspace.com/Sandbox/download/)에서 Windows x64 ZIP 또는 Ubuntu 24.04 amd64 DEB를 선택한 뒤 [설치 및 서명 확인](INSTALL.md) 절차를 따르세요. [GitHub 릴리스](https://github.com/blossom9601-art/sandbox-runtime/releases/tag/v1.0.1)에도 같은 버전의 설치 파일이 있습니다.

## 첫 실행

Node.js 24, npm, Rust 1.96.1과 wasm32-wasip2 대상을 준비한 뒤 소스 루트에서 실행하세요.

~~~sh
npm ci --ignore-scripts --no-fund --no-audit
npm run build:examples
node bin/sandbox.js commands --json
node bin/sandbox.js plugin examples
node examples/describe-runtime.mjs
node bin/sandbox-rootless.js probe
~~~

호스트에 필요한 조건이 없으면 마지막 명령은 사유와 종료 코드 2를 반환합니다. Stackliner 계정이나 상용 모듈 설치는 필요 없습니다. Linux 컨테이너는 실행기와 호스트 설정이 필요합니다. Windows UI만 설치한 환경은 Linux 컨테이너 실행을 보장하지 않습니다.

- [Linux 일반 사용자 실행](ROOTLESS.md)과 [WASI 명령 격리](WASI-COMMAND.md)
- [기여 방법](CONTRIBUTING.ko.md), [보안 제보](SECURITY.ko.md), [행동 강령](CODE_OF_CONDUCT.ko.md)
- [개발 계획](ROADMAP.ko.md)과 [라이선스 안내](LICENSE.ko.md)

## AI 격리 실행

[오프라인 코드 실행과 증빙 확인](AGENT.ko.md)을 참조하세요. 별도로 검증한 KVM 게스트와
접근 권한이 있는 Linux 일반 계정이 필요합니다. 조건이 맞지 않으면 실행을 거부합니다.
기본 CLI와 OCI, WASM은 이 구성 없이 기존 방식으로 사용할 수 있습니다.

[로컬 SDK와 HTTP 계약](sdk/README.ko.md) · [OCI·WASI 격리 시험](bench/README.ko.md) · [폐쇄망 CLI 패키지](OFFLINE.ko.md)

데스크톱 아이콘 제공 [Flaticon Uicons](https://www.flaticon.com/uicons), Freepik Company.
