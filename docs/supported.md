---
kind: reference
status: active
---

# 지원 기능

## 개요

이 라이브러리가 지원하는 1Password 기능과 아직 없는 기능의 목록입니다.
원본인 [1Password/onepassword-sdk-go](https://github.com/1Password/onepassword-sdk-go)를 따라가며, 기준 버전은 `UPSTREAM.toml`에 있습니다.
`[x]`는 지원, `[ ]`는 아직 없는 기능입니다.

## 항목 관리

작업은 다음과 같습니다.

- [x] [시크릿 읽기](https://developer.1password.com/docs/sdks/load-secrets)
- [x] [항목 가져오기](https://developer.1password.com/docs/sdks/manage-items#get-an-item)
- [x] [항목 만들기](https://developer.1password.com/docs/sdks/manage-items#create-an-item)
- [x] [항목 고치기](https://developer.1password.com/docs/sdks/manage-items#update-an-item)
- [x] [항목 지우기](https://developer.1password.com/docs/sdks/manage-items#delete-an-item)
- [x] [항목 보관하기](https://developer.1password.com/docs/sdks/manage-items/#archive-an-item)
- [x] [항목 목록](https://developer.1password.com/docs/sdks/list-vaults-items/)
- [x] [항목 공유하기](https://developer.1password.com/docs/sdks/share-items)
- [x] [PIN, 임의 문자, 기억하기 쉬운 비밀번호 만들기](https://developer.1password.com/docs/sdks/manage-items#generate-a-password)

필드 종류는 다음과 같습니다.

- [x] API 키
- [x] 비밀번호
- [x] 숨김 필드
- [x] 텍스트 필드
- [x] 메모
- [x] SSH 개인 키, 공개 키, 지문, 키 종류
- [x] 일회용 비밀번호
- [x] URL
- [x] 웹사이트
- [x] 전화번호
- [x] 카드 종류
- [x] 카드 번호
- [x] 이메일
- [x] 다른 항목에 대한 참조
- [x] 주소
- [x] 날짜
- [x] MM/YY
- [x] 파일 첨부와 문서 항목
- [x] 메뉴
- [ ] 패스키

## 보관함 관리

- [x] [보관함 가져오기](https://developer.1password.com/docs/sdks/vaults#get-a-vault-overview)
- [x] [보관함 만들기](https://developer.1password.com/docs/sdks/vaults#create-a-vault)
- [x] [보관함 고치기](https://developer.1password.com/docs/sdks/vaults#update-a-vault)
- [x] [보관함 지우기](https://developer.1password.com/docs/sdks/vaults#delete-a-vault)
- [x] [보관함 목록](https://developer.1password.com/docs/sdks/list-vaults-items#list-vaults)
- [x] [그룹의 보관함 권한 관리](https://developer.1password.com/docs/sdks/vault-permissions)
- [ ] 사용자의 보관함 권한 관리

## 사용자와 접근 관리

- [ ] 사용자 프로비저닝
- [ ] 사용자 가져오기
- [ ] 사용자 목록
- [ ] 사용자 정지
- [x] [그룹 가져오기](https://developer.1password.com/docs/sdks/groups/)
- [ ] 그룹 목록
- [ ] 그룹 만들기
- [ ] 그룹 구성원 고치기

## Environments 관리

- [x] [1Password Environments 관리](https://developer.1password.com/docs/sdks/environments)

## 감사와 보고

- [ ] Watchtower 정보
- [ ] 여행 모드
- [ ] 이벤트는 [1Password Events Reporting API](https://developer.1password.com/docs/events-api/)를 직접 사용합니다.

## 인증

- [x] [1Password 서비스 계정](https://developer.1password.com/docs/sdks/concepts#1password-service-account)
- [ ] [사용자 인증, 데스크톱 앱](https://developer.1password.com/docs/sdks/concepts#1password-desktop-app)
- [ ] 1Password Connect

## 더 읽을 문서

- [시크릿 읽기](https://developer.1password.com/docs/sdks/load-secrets)
- [Environments 관리](https://developer.1password.com/docs/sdks/environments)
- [항목 관리](https://developer.1password.com/docs/sdks/manage-items)
- [파일 관리](https://developer.1password.com/docs/sdks/files)
- [항목 공유](https://developer.1password.com/docs/sdks/share-items)
- [보관함과 항목 목록](https://developer.1password.com/docs/sdks/list-vaults-items)
- [보관함 관리](https://developer.1password.com/docs/sdks/vaults)
- [보관함 권한 관리](https://developer.1password.com/docs/sdks/vault-permissions)
- [그룹 관리](https://developer.1password.com/docs/sdks/groups)
- [SDK 개념](https://developer.1password.com/docs/sdks/concepts)
