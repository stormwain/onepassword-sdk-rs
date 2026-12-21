# onepassword-sdk-rs

1Password Go SDK를 옮긴 비공식 Rust 라이브러리로, 서비스 계정으로 1Password의 시크릿, 항목, 보관함을 코드에서 읽고 바꿉니다.
1Password가 만든 것이 아니며 1Password와 제휴하지 않았습니다.

아래는 계정과 네트워크 없이 실행되는 SDK 호출을 모은 31줄짜리 프로그램의 출력입니다.
시크릿 참조를 검사하고 비밀번호를 만들며, 올바르지 않은 토큰으로는 클라이언트를 만들지 못하는 것을 보여 줍니다.

```rust
use onepassword_sdk::{Client, PasswordRecipe, Secrets, SeparatorType, WordListType};

fn main() -> onepassword_sdk::Result<()> {
    // Checked inside the official core, with no network and no account.
    for reference in ["op://vault/item/field", "not-a-reference"] {
        match Secrets::validate_secret_reference(reference) {
            Ok(()) => println!("{reference}: valid"),
            Err(_) => println!("{reference}: invalid"),
        }
    }

    // Generated locally. The program prints the shape, never the password.
    let memorable = Secrets::generate_password(&PasswordRecipe::Memorable {
        separator_type: SeparatorType::Hyphens,
        capitalize: true,
        word_list_type: WordListType::FullWords,
        word_count: 4,
    })?;
    println!("memorable password: {} words", memorable.password.split('-').count());
    let pin = Secrets::generate_password(&PasswordRecipe::Pin { length: 8 })?;
    println!("pin: {} digits", pin.password.len());

    // A client needs a real service account token, so a malformed one is refused at once.
    let refused = Client::builder()
        .service_account_token("not-a-real-token")
        .integration_info("readme-demo", "v0.0.0")
        .build()
        .is_err();
    println!("client with a malformed token refused: {refused}");
    Ok(())
}
```

```text
$ demo
op://vault/item/field: valid
not-a-reference: invalid
memorable password: 4 words
pin: 8 digits
client with a malformed token refused: true
```

프로그램을 만든 방법과 출력의 체크섬은 [캡처 기록](docs/readme-capture.md)에 있습니다.

## 기능

- 서비스 계정 토큰으로 `op://보관함/항목/필드` 형식의 시크릿 참조를 읽습니다.
- 항목을 가져오고, 만들고, 고치고, 지우고, 보관하고, 목록을 봅니다.
- 항목에 파일을 붙이고 내려받으며, 항목을 공유 링크로 공유합니다.
- 보관함을 만들고 고치고 지우며, 그룹의 보관함 권한을 관리합니다.
- 1Password Environments를 관리합니다.
- 임의 문자, PIN, 기억하기 쉬운 단어로 된 비밀번호를 계정 없이 로컬에서 만듭니다.

지원하는 기능과 아직 없는 기능의 전체 목록은 [지원 기능](docs/supported.md)에 있습니다.

## 설치

크레이트 이름은 `onepassword-sdk`입니다.
crates.io에는 게시하지 않지만 저장소가 공개라서 GitHub 로그인이나 읽기 권한 없이 git 의존성으로 받을 수 있습니다.
사용하는 프로젝트의 `Cargo.toml`에 커밋을 지정해 git 의존성으로 추가합니다.

```toml
[dependencies]
onepassword-sdk = { git = "https://github.com/stormwain/onepassword-sdk-rs.git", rev = "<커밋>" }
```

처음 빌드할 때 `build.rs`가 1Password 공식 SDK의 `core.wasm`을 내려받아 `UPSTREAM.toml`의 체크섬으로 확인하므로 네트워크가 필요합니다.
오프라인에서는 받아 둔 파일의 경로를 `ONEPASSWORD_CORE_WASM_PATH`에 지정합니다.
방화벽 뒤에서는 `*.1password.{com,ca,eu}`의 443 포트를 열어야 하며, 파일 내려받기는 `*.1passwordusercontent.{com,ca,eu}`의 443 포트도 씁니다([허용하는 연결](docs/port.md#허용하는-연결)).

## 시작하기

[서비스 계정을 만들고](https://my.1password.com/developer-tools/infrastructure-secrets/serviceaccount/?source=github-sdk) 코드가 쓸 항목이 있는 보관함에 필요한 권한만 줍니다.
[서비스 계정 인증](https://developer.1password.com/docs/sdks/concepts/#1password-service-account)은 자동화에 맞고 권한을 최소로 제한합니다.
토큰은 환경 변수 `OP_SERVICE_ACCOUNT_TOKEN`에 넣으며, 코드나 명령 줄에는 적지 않습니다.

```bash
export OP_SERVICE_ACCOUNT_TOKEN=<서비스-계정-토큰>
```

Windows PowerShell에서는 `$Env:OP_SERVICE_ACCOUNT_TOKEN = "<서비스-계정-토큰>"`으로 지정합니다.

```rust
use onepassword_sdk::Client;

fn main() -> onepassword_sdk::Result<()> {
    let token = std::env::var("OP_SERVICE_ACCOUNT_TOKEN")
        .expect("OP_SERVICE_ACCOUNT_TOKEN must be set");

    let client = Client::builder()
        .service_account_token(token)
        // Set the following to your own integration name and version.
        .integration_info("My 1Password Integration", "v1.0.0")
        .build()?;

    let secret = client.secrets().resolve("op://vault/item/field")?;
    // do something with the secret
    let _ = secret;
    Ok(())
}
```

- 이 저장소의 `examples/`에 서비스 계정과 Environments 예제가 있으며 `cargo run --example service_account`로 실행합니다.
- 시크릿 참조 문법은 [1Password 문서](https://developer.1password.com/docs/cli/secret-reference-syntax/)에 있습니다.
- 위 코드는 실제 서비스 계정이 있어야 끝까지 실행되며, 이 저장소의 문서 작업에서는 실행하지 않았습니다.

## 문서

- [지원 기능](docs/supported.md)에서 기능별 지원 여부와 1Password 공식 문서 링크를 확인합니다.
- [이식과 네트워크 정책](docs/port.md)에서 원본 SDK와의 관계, `core.wasm`, 허용하는 연결을 확인합니다.

이 저장소는 [MIT 라이선스](LICENSE)이며, 1Password API와 서비스의 사용에는 [1Password API 이용 약관](https://1password.com/legal/api-sdk-terms-of-service)이 적용됩니다.
