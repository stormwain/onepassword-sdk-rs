---
kind: explanation
status: active
---

# 이식과 네트워크 정책

## 개요

이 문서는 이 라이브러리가 1Password Go SDK와 어떤 관계인지, `core.wasm`을 어떻게 받는지, 어떤 연결을 허용하는지 설명합니다.
원문의 안내를 한국어로 옮긴 것이며, 코드의 동작은 `build.rs`와 `src/`가 기준입니다.

## 원본과의 관계

이 저장소는 `1Password/onepassword-sdk-go`의 비공식 포트이며 1Password와 제휴하지 않았습니다.
원본의 `v0.5.0`을 따라가고, 공식 SDK의 WebAssembly 코어 `core.wasm`을 Extism으로 실행합니다.
라이선스는 [MIT](../LICENSE)입니다.
1Password API와 서비스의 사용에는 [1Password API 이용 약관](https://1password.com/legal/api-sdk-terms-of-service)이 적용됩니다.

## core.wasm

`core.wasm`은 이 저장소에 포함하지 않습니다.
`build.rs`가 `1Password/onepassword-sdk-go`에서 `UPSTREAM.toml`에 고정한 커밋과 SHA-256으로 직접 내려받습니다.
오프라인 빌드에서는 `ONEPASSWORD_CORE_WASM_PATH`가 가리키는 파일을 읽으며, 이 파일도 같은 SHA-256으로 확인합니다.

## 허용하는 연결

- API 호출은 `*.1password.com`, `*.1password.ca`, `*.1password.eu`의 443 포트로 HTTPS 연결만 합니다.
- 환경 변수의 프록시 설정은 무시합니다.
- 파일 내려받기를 뺀 모든 호출과 쓰기는 같은 출처로만 보냅니다.
- `ItemsFilesRead`만 본문 없는 첫 `GET`에서 헤더 없는 리디렉션을 한 번까지 따라가며, 대상은 같은 지역의 `*.1passwordusercontent.com`, `.ca`, `.eu`의 443 포트입니다.
- 호출 하나의 제한 시간은 60초입니다.
