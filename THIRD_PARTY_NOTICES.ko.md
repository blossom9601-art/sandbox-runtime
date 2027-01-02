# 제3자 구성 요소

[English](THIRD_PARTY_NOTICES.md) · [원문 라이선스](LICENSE)

소스와 데스크톱 설치 파일의 포함 범위가 다릅니다. 각 구성 요소의 원문과 고지를 유지하세요.

| 구성 요소 | 확인 위치 |
| --- | --- |
| yaml 2.9.0 | ISC. package-lock.json과 설치 경로의 node_modules/yaml/LICENSE |
| Node.js 24.18.0 | 번들 종속성까지 포함한 runtime/node/LICENSE |
| Wasmtime 47.0.2, 48.0.2 | 플랫폼별 Cargo 잠금 파일과 legal/wasm-workers의 고지 및 목록, legal/checkpoint 원문과 예외 |
| Linux 실행기 | native/sandshim-worker/THIRD_PARTY_LICENSES.md와 설치된 legal/sandshim.md. crun, systemd, WebKitGTK는 호스트에서 제공 |
| WebView2 SDK 1.0.4078.44 | Windows용 Microsoft DLL과 legal/webview2 고지. 시스템에 WebView2 Runtime 필요 |
| Uicons 3.3.1 | Freepik Company의 [Flaticon](https://www.flaticon.com/uicons) Regular Rounded 아이콘. 앱에 통합된 고지와 출처를 보존하고 [배포 조건](https://www.flaticon.com/legal)을 확인 |
| FontTools 4.62.1 | MIT 빌드 도구. 실행 코드에 번들하지 않음 |

[데스크톱 고지](desktop/NOTICE.md)와 해당 플랫폼 산출물을 함께 대조하세요. 잠금 파일에는 해당 OS에서 사용하지 않는 의존성도 있을 수 있습니다. 별도 모델 가중치, 내부 그래픽 묶음, 고객 이미지에 대한 권한을 제공하지 않습니다.
