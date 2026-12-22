---
kind: reference
status: active
---

# README 캡처 기록

README의 프로그램과 출력을 만든 방법과 체크섬입니다.

## 실행 조건

- 프로그램은 README의 31줄짜리 Rust 코드이며, SHA-256은 `901c85b0962e9a60ac60404083465840a7da45dadb960f020a267ddca50856f0`입니다.
- 이 저장소의 커밋 `cb4afb8`을 경로 의존성으로 걸어 새 crate에서 빌드했고, `core.wasm`은 `build.rs`가 내려받아 확인했습니다.
- `env -i`와 빈 홈 폴더에서 실행했으므로 토큰과 계정 설정이 없고, 프로그램은 네트워크에 연결하지 않습니다.
- 비밀번호는 실행할 때마다 달라서 출력에는 단어 수와 자릿수만 적습니다.

## 출력

- 색이 없는 텍스트 6줄이며, 첫 줄은 명령이고 나머지 5줄이 프로그램의 출력입니다.
- 출력의 SHA-256은 `f87aa6bc02d409723df965c3f70d2f2412cae529c16dd4073c9c1599ab6262f3`입니다.
- 종료 코드는 0입니다.

## 다시 만들기

새 crate를 만들어 `src/main.rs`에 README의 코드를 넣고, 이 저장소를 경로 의존성으로 지정한 뒤 실행합니다.

```bash
cargo build
{ echo '$ demo'; env -i PATH=/usr/bin:/bin HOME="$(mktemp -d)" TERM=dumb target/debug/demo 2>&1; } | sha256sum
```
