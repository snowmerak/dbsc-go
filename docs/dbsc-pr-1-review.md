# dbsc-go PR #1 종합 검토

**검토일** 2026-12-06 (KST)

**대상** `main`의 `5a2ccf8`부터 `codex/verify-dbsc-credentials`의 `bee0a31`까지. 프로토콜, 인증·갱신, 세 저장소, 두 래퍼, 업그레이드와 데모를 함께 검토했다.

**기준** 동일 오리진 HTTPS에서 ES256·RS256으로 등록하고, 서명된 일회용 챌린지로 짧은 수명의 인증 쿠키를 갱신하는 범위다. W3C 문서는 2026-11-09 편집자 초안을 사용했다. [PR #1](https://github.com/snowmerak/dbsc-go/pull/1) · [W3C DBSC 편집자 초안](https://w3c.github.io/webappsec-dbsc/) · [Chrome 통합 가이드](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)

## 후속 수정 및 재검증

2026-12-06 (KST)에 아래 항목을 PR #1 브랜치에서 수정하고 검증했다. 아래 **수정 전 검토 기록**은 기존 동작의 근거를 남기기 위해 당시 커밋 링크와 함께 보존했다.

| 수정 범위 | 적용한 변경 |
| --- | --- |
| 갱신 실패와 재시도 | 두 래퍼가 공통 갱신 흐름을 사용한다. 세션 조회·저장의 일시 오류는 `503`으로 응답한다. 챌린지 변경이 감지되면 세션을 다시 읽고, 유효한 최신 챌린지 또는 새 챌린지를 `403`으로 전달한다. 경합에서 밀린 요청은 원래의 서명으로 쿠키를 발급받지 않는다. [공통 갱신 처리](../lib/wrapper/internal/sessionauth/sessionauth.go) |
| 만료 및 저장소 계약 | SQLite는 SQL이 실행되는 시점에 기존 세션 만료를 검사한다. 독립 메모리 DSN은 스키마가 생성된 연결을 공유한다. 두 래퍼는 쿠키와 함께 서버 세션의 만료도 확인한다. [SQLite 저장소](../lib/session/sqlite/sqlite.go) |
| Redis 인덱스 수명주기 | 조건 검사, 세션 값과 TTL, 사용자 멤버십, 정리 예약을 한 Redis 스크립트에서 처리한다. 갱신이 거절되면 인덱스도 함께 유지된다. 정상 폐기는 정리 예약을 제거한다. 정리·재구축은 Redis의 현재 소유자와 TTL로 인덱스를 맞춘다. [Redis 쓰기·폐기](../lib/session/redis/redis.go) · [정리·재구축](../lib/session/redis/index.go) |
| 헤더·쿠키 | 공통 설정에서 실제 쿠키와 DBSC 지시문을 만든다. 등록 경로를 포함하도록 쿠키 경로를 검증하고, 새 경로를 쓸 때 `RegistrationPath`와 `RefreshPath`를 지정할 수 있다. 파서는 structured field의 유효한 선택 파라미터를 읽고, 지원하지 않는 JWS 중요 확장은 거부한다. [쿠키 설정](../lib/wrapper/internal/sessionauth/cookie.go) · [수신 헤더](../lib/protocol/header.go) · [증명 검증](../lib/protocol/jwt.go) |
| 린트·의존성 | 예제 HTTP 응답 쓰기 오류를 기록하고 미사용 함수를 제거했다. `brotli v1.2.7`, `compress v1.20.2`를 적용했다. TLS 종료 방식과 데모의 테스트 환경 범위는 앞서 정한 운용 조건을 따른다. [모듈 버전](../go.mod) |

Redis standalone과 Sentinel의 기존 키 이름은 보존된다. 원자적 다중 키 변경을 위해 Cluster에서는 `WithPrefix("{dbsc}")`처럼 같은 슬롯을 지정하는 해시 태그가 필요하다. 태그 없는 기존 Cluster 네임스페이스는 쓰기 전 태그가 있는 네임스페이스로 마이그레이션해야 한다. Redis 최소 버전은 `SET PXAT`를 지원하는 6.2다. 현재 확인한 버전은 7.4.12이며, Cluster 검증은 단일 노드에 전체 슬롯을 할당한 테스트 구성이다. [설정 및 업그레이드](../README.md#upgrading-existing-integrations) · [Redis SET](https://redis.io/docs/latest/commands/set/)

### 실행 결과

| 검증 | 관측한 결과 |
| --- | --- |
| 실제 Redis standalone 7.4.12 | `DBSC_TEST_REDIS_ADDRESS`를 지정한 `go test -count=20 ./...` 통과. 양쪽 래퍼를 Redis에 연결한 세션 계약 테스트를 포함한다. 거절된 갱신의 정리 시각 보존, 인덱스 연결 실패 시 부분 생성 방지, 개별·계정 폐기 시 예약 제거, 만료 후 인덱스 정리와 재구축을 검증했다. |
| 실제 Redis Cluster 7.4.12 | 해시 태그가 있는 테스트 네임스페이스를 사용해 `go test -count=2 ./lib/session/redis ./lib/wrapper` 통과. 운영 다중 노드 장애 전환과 Sentinel은 이 시험의 범위 밖이다. |
| Chrome 정상 갱신 | Windows Chrome `158.0.8127.108`에서 Redis 연결 net/http와 Fiber 모두 등록 후 6초 쿠키가 만료됐다. 각 갱신 요청은 세션 ID가 포함된 챌린지를 거쳐 새 쿠키를 발급했고, 보호 요청이 `200 bound=true`를 반환했다. |
| Chrome 일시 장애 후 회복 | 래퍼별 독립 Chrome 프로필에서 Redis 조회 경계에 일회성 오류를 주입했다. 두 경우 모두 쿠키 만료 뒤 첫 보호 요청은 `401`이었다. 다음 보호 요청에서 Chrome이 챌린지 요청과 서명된 자동 갱신을 수행해 새 쿠키를 받았고, 재로그인 없이 `200 bound=true`를 반환했다. Redis는 같은 Docker 인스턴스에서 계속 실행했다. 별도의 HTTP 통합 테스트에서 두 래퍼 모두 일시적 조회 오류에 `503`과 쿠키 없는 응답을 확인했다. |
| SQLite 및 검증 도구 | SQLite의 연결 대기 중 기한이 지난 세션 갱신이 거절됨을 테스트했다. `go mod tidy`, `go build ./...`, `go vet ./...`, `golangci-lint run --no-config ./...` 통과. `govulncheck`의 호출 심볼 수준 보고는 0건이다. 이 결과는 더 넓은 모듈 수준 신고와 별개다. |

## 수정 전 검토 기록

이하 내용은 최초 검토 커밋의 관측과 판단이다. 적용된 변경과 최종 재검증 결과는 위에 기록했다.

### 당시 결론

최초 제보의 두 핵심 문제는 PR의 기본 경로에서 해소됐다. 등록은 제출된 공개키, 갱신은 이미 등록된 공개키로 검증한다. 서버가 인증 쿠키의 만료를 직접 확인하며, 정상 갱신은 챌린지를 소비하고 쿠키를 교체한다. 실제 Redis를 연결한 테스트와 이전의 Chrome 자동 갱신 검증도 이 경로를 뒷받침한다. 배포 전 우선 손볼 부분은 **장애와 갱신 충돌의 HTTP 응답**, **저장 시점의 만료 판정**, **Redis 사용자 인덱스 전체 수명주기**다.

| 우선순위 | 한 번에 처리할 범위 | 완료 기준 |
| --- | --- | --- |
| 먼저 | [갱신 실패와 재시도](#갱신-실패와-재시도) | 일시 장애와 갱신 경합 이후에도 유효한 브라우저 세션이 복구된다. |
| 먼저 | [세션 만료와 저장소 계약](#세션-만료와-저장소-계약) | 세 저장소가 동일한 만료·소유권·챌린지 계약을 지키며, 늦어진 쓰기가 만료된 세션을 되살리지 않는다. |
| 먼저 | [Redis 인덱스 수명주기](#redis-인덱스-수명주기) | 생성·갱신·만료·폐기·복구 전 과정에서 계정별 조회 및 폐기에 필요한 인덱스가 일관성을 유지한다. |
| 다음 | [헤더 처리와 쿠키 설정](#헤더-처리와-쿠키-설정) | 두 래퍼가 같은 설정에서 동일한 응답을 보내고, 지원하는 DBSC 및 JWS 형식이 분명하다. |
| 출시 점검 | [업그레이드와 운영 범위](#업그레이드와-운영-범위) | 기존 레코드의 처리, 예제의 범위, 의존성 경고와 검증 환경을 확인할 수 있다. |

## 현재 구현과 규격 대조

| 항목 | `bee0a31`에서 확인한 동작 |
| --- | --- |
| 등록·키 보관 | 로그인 응답의 `Secure-Session-Registration`에 등록 경로와 챌린지를 실어 보낸다. 등록은 일반 로그인에서 발급한 유효한 쿠키와 일치하는 `jti`를 요구한다. ES256·RS256 서명을 제출된 JWK로 검증하고, 개인키 파라미터는 거부하며 검증에 쓰는 공개 파라미터만 보관한다. [등록 헤더](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/http/dbsc.go#L64-L82) · [등록 및 갱신 분기](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L94-L119) · [등록 증명 검증](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/protocol/verify.go#L18-L43) |
| 갱신·일회성 | 브라우저가 `Sec-Secure-Session-Id`를 보내면 저장된 세션을 조회한다. 서명 요청이 필요할 때 `403`과 세션 `id`가 붙은 `Secure-Session-Challenge`를 반환한다. 등록키와 `jti`를 확인한 후 저장소의 조건부 갱신에서 챌린지를 소비한다. W3C 초안은 응답 챌린지의 `id`를 요구한다. Chrome 가이드의 예시는 이를 생략하지만, `id`를 붙인 이 구현으로 Chrome 자동 갱신이 확인됐다. [갱신 핸들러](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/http/dbsc.go#L155-L200) · [소비와 재발급](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L124-L149) · [W3C 챌린지 형식](https://w3c.github.io/webappsec-dbsc/#header-secure-session-challenge) · [Chrome 구현 예시](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials#implementation_steps) |
| 쿠키·세션 분리 | 세션 ID는 갱신 대상을 찾는 값이다. 쿠키에는 ID와 별도 난수 비밀값이 들어가며 서버는 쿠키 전체의 해시, 오리진, 만료 시각을 확인한다. 갱신할 때 난수값을 교체한다. 서버 세션의 수명은 쿠키의 수명과 별도로 설정한다. `SessionTTL=0`에서도 쿠키에는 서버 만료 시각이 있고, 등록을 기다리는 세션도 만료된다. [등록 전 수명과 쿠키 검사](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L53-L89) · [쿠키 발급](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L162-L175) |
| 오리진·지원 범위 | 두 래퍼 모두 실제 HTTPS 연결에서 호스트를 얻고, 저장된 오리진과 대조한다. 발급 쿠키는 호스트 전용이며 `Secure`와 `HttpOnly`를 사용한다. 동일 오리진 ES256·RS256이 검토 범위다. 초안의 연합 세션 공유, 사이트 단위 등록, `none`은 구현 범위를 확장할 때 별도로 판단할 항목이다. [오리진 처리](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L36-L50) · [스코프 및 쿠키 발급](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/http/dbsc.go#L231-L253) · [W3C 연합 세션](https://w3c.github.io/webappsec-dbsc/#federated-sessions) |
| 보호 경로의 책임 | `GetSession`은 쿠키를 인증하며 등록 전 활성 상태도 반환한다. 디바이스 바인딩이 접근 요건인 엔드포인트에는 애플리케이션의 `IsBound()` 검사가 필요하다. 바인딩의 의미는 세션 키 보유 증명이다. 실제 하드웨어의 종류나 보안 상태에 대한 보증은 브라우저 증명에서 얻을 수 없다. [쿠키 인증](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L74-L89) · [보호 라우트 예시](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/README.md#L99-L110) · [W3C 보안 범위](https://w3c.github.io/webappsec-dbsc/#non-goals) |

## 갱신 실패와 재시도

두 래퍼는 갱신 도중 `Store.Get`에서 발생한 모든 오류를 `401`로 매핑한다. Redis 연결 지연이나 SQLite의 일시적 읽기 오류가 세션 삭제와 같은 응답을 받는다. 또 다른 요청이 먼저 챌린지를 소비하면 `ErrChallengeChanged`를 `409`로 반환한다. W3C 갱신 알고리즘은 `403`에서 챌린지로 재시도하고, 일반적인 `4xx`에서 브라우저 세션을 종료한다. 그래서 저장소 장애가 복구되거나 다른 갱신 요청이 성공해도 세션이 브라우저에서 사라질 수 있다. 이 영향은 코드와 규격을 대조해 추론했다. 이번 Chrome 검증 범위는 아래 표에 기록했다. [net/http 오류 매핑](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/http/dbsc.go#L167-L198) · [Fiber 오류 매핑](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/fiber/dbsc.go#L144-L168) · [W3C §8.8 응답 처리](https://w3c.github.io/webappsec-dbsc/#send-request)

갱신 결과를 세션 없음·폐기, 일시적 저장소 오류, 유효한 세션의 챌린지 경합으로 구분할 수 있어야 한다. 일시 장애는 `5xx`로 표현하고, 경합 후에는 최신 세션이 유효한지 조회해 현재 챌린지로 이어갈 수 있는 응답을 결정한다. 정상 흐름과 같은 코드 경로에서 응답을 만들어 두 래퍼의 상태 코드, 챌린지 헤더, 쿠키 발급 조건을 검증할 수 있다. 갱신이 쿠키 만료 전에 시작되는 경우에도 같은 계약을 적용한다. [W3C 서버 고려 사항](https://w3c.github.io/webappsec-dbsc/#server-considerations)

## 세션 만료와 저장소 계약

**SQLite의 만료 비교가 쓰기 대기 전에 고정된다.** `UpdateIfChallenge`는 Go에서 계산한 시각을 SQL에 전달한다. 쓰기 잠금을 기다리는 동안 기존 세션이 만료돼도, 실행되는 `UPDATE`는 이전 시각으로 비교한다. 대기 전에 검증이 끝난 등록 또는 갱신이 만료된 레코드를 갱신할 수 있다. 실제 변경 시각으로 만료를 판정하고, 저장소별로 동일한 만료·소유자·챌린지 조건을 검증하는 편이 맞다. Redis에서는 세션 키의 TTL과 조건부 갱신을 함께 검증하고, 메모리에서는 스냅샷 교체 전후의 경계를 검증한다. [SQLite 조건부 갱신](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/sqlite/sqlite.go#L203-L239) · [저장소 계약](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/session.go#L89-L104) · [SQLite 날짜와 시간 함수](https://www.sqlite.org/lang_datefunc.html)

**공개 DSN과 풀의 동작이 맞아야 한다.** SQLite의 `New`는 예시로 `:memory:`를 안내하고 `database/sql` 연결 풀을 사용한다. SQLite의 일반 `:memory:`는 연결별로 다른 데이터베이스이므로, 초기화에 사용한 연결과 다른 연결에서 쿼리할 때 테이블을 찾지 못할 수 있다. 파일 기반 테스트는 이 경우를 다루지 않는다. 메모리 DSN의 연결 관리 계약과 함께 메모리·파일 DB의 동시 접근을 검증해야 한다. [SQLite 생성자](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/sqlite/sqlite.go#L40-L54) · [파일 기반 테스트 구성](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/dbsc_test.go#L61-L73) · [SQLite 인메모리 DB](https://www.sqlite.org/inmemorydb.html)

**시간값 세 개의 역할이 다르다.** 쿠키 만료는 보호 요청에서, 챌린지 만료는 서명 검증에서, 저장소 세션 만료는 조회·조건부 쓰기에서 결정한다. 서버의 쿠키 여유는 2초이며 발급 시작부터 응답 수신까지의 긴 지연은 별도의 경계다. 저장소 인터페이스를 구현할 때는 유효 기간이 끝난 세션을 조회하거나 갱신하지 않는다는 전제를 함께 문서화할 가치가 있다. 기본 `CookieTTL`은 래퍼에서 1시간이고 README 예제는 10분을 사용한다. 배포에서 허용할 쿠키 재사용 시간과 로그인 유지 시간은 각 설정값을 명시해 계약으로 관리할 수 있다. [기본 시간값](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/http/dbsc.go#L39-L60) · [서명 소비 및 쿠키 만료](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L124-L175) · [예제 시간값](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/README.md#L59-L66)

## Redis 인덱스 수명주기

현재 기본 레코드는 TTL이 있는 세션 키이며, 계정별 세션 조회와 폐기는 사용자 SET을 사용한다. 정리를 위한 별도 ZSET이 추가됐다. 이전 리뷰의 생성·갱신·삭제 관련 지적은 **기본 레코드, 사용자 멤버십, 만료 예약 사이의 일관성**이라는 한 작업으로 묶는 것이 적절하다.

| 상태 변경 | 지금 남는 간극 | 검증할 결과 |
| --- | --- | --- |
| 생성 | 사용자 SET 기록과 정리 예약이 별도 명령이다. 그 사이 실행이 중단되거나 정리 예약이 실패하면, 세션 키 만료 뒤에도 사용자의 인덱스 항목이 남을 수 있다. 정상 배치 정리는 ZSET에 등록된 항목만 읽는다. [인덱스와 예약](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/redis/index.go#L26-L48) · [실패 시 복구](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/redis/redis.go#L86-L98) | 부분 완료 후에도 정리하거나 복구할 수 있다. |
| 갱신 | 요청의 만료 시각으로 ZSET을 먼저 변경한 뒤 챌린지와 소유자를 비교한다. 갱신이 거부돼도 더 늦은 값으로 바뀐 정리 시각이 남을 수 있다. [갱신 순서](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/redis/redis.go#L207-L228) | 거부된 갱신은 유효한 레코드의 멤버십이나 정리 시각을 변경하지 않는다. |
| 폐기 | 개별·계정 단위 삭제는 세션 키와 사용자 SET을 처리한다. 별도 ZSET 항목은 원래 만료가 도래할 때까지 남는다. 수명이 긴 세션의 폐기량이 많으면 인덱스의 보유 기간도 길어진다. [개별 삭제](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/redis/redis.go#L232-L254) · [계정 단위 삭제](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/redis/redis.go#L265-L294) | 폐기된 세션의 정리 메타데이터가 제거되며, 동시에 생성된 세션의 인덱스는 보존된다. |
| 정리·복구 | 정리는 로그인 생성 후 최대 64건을 백그라운드에서 처리하거나 호출자가 직접 실행한다. `RebuildUserIndex`는 기본 레코드에서 소유자를 복구하고 사용자 SET을 정리한다. 반복 실행은 기존 테스트에서 확인됐다. 운영 중 스캔은 일관된 스냅샷을 제공하지 않으므로, 쓰기와 함께 실행할 때의 완료 조건을 명시해야 한다. [정리 배치](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/redis/index.go#L51-L100) · [복구 스캔](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/redis/index.go#L136-L205) · [Redis SCAN 보장 범위](https://redis.io/docs/latest/commands/scan/) | 재시작·재실행, 만료 연장, 폐기, 인덱스 재구축 뒤에 실제 계정 단위 폐기가 동작한다. |

누락이 생겨도 기본 레코드가 권위 있는 소유권 정보를 제공하므로 재구축할 수 있다. 구현을 결정할 때 Redis 단일 인스턴스와 Cluster에서 동일한 원자성 범위를 사용할 수 있는지부터 확인하는 편이 좋다. 원자화할 수 없는 경로에는 재시도해도 안전한 기록과 완료 여부를 확인할 수 있는 재조정 절차가 필요하다. 설치 환경에 독립적인 사용자 조회·폐기 계약을 먼저 정하면, Redis 배치 크기와 실행 주기는 운영 설정으로 조정할 수 있다.

## 헤더 처리와 쿠키 설정

**지원 설정은 실제 쿠키와 브라우저에 전달하는 설명이 일치해야 한다.** net/http에서 호출자가 `http.SameSiteDefaultMode`를 지정하면 Go는 `Set-Cookie`에 SameSite를 생략한다. 같은 요청에서 세션 지시문은 `SameSite=Lax`를 선언한다. W3C 초안은 쿠키 속성을 비교해 갱신 필요 여부를 판단한다. 또 두 래퍼 모두 `CookiePath`를 설정할 수 있지만 등록 경로는 고정되어 있다. 예를 들어 쿠키 경로가 `/app`이면 쿠키가 `/dbsc/register`로 전송되지 않아 등록이 실패한다. 하나의 정규화된 쿠키 설정으로 두 응답을 만들고, 선택한 쿠키 경로와 등록 경로가 서로 맞는지도 생성 시 검증할 수 있다. [SameSite 및 쿠키 발급](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/http/dbsc.go#L217-L253) · [등록 경로](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/http/dbsc.go#L74-L82) · [Fiber 등록 경로](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/fiber/dbsc.go#L73-L81) · [W3C 쿠키 속성 비교](https://w3c.github.io/webappsec-dbsc/#identify-if-missing-session-credential)

**수신 형식의 범위를 분명히 할 필요가 있다.** 현재 파서는 Chrome에서 관찰한 따옴표 없는 값과 기본 structured string을 처리한다. W3C `Secure-Session-Response`는 structured field의 선택적 파라미터를 무시하도록 권고하지만, 이 파서는 파라미터가 붙은 정상 string을 해석하지 못한다. JWT 파서는 `alg`·`typ`·`jwk`를 읽으며, JWS의 이해할 수 없는 `crit`를 거부하는 별도 처리가 없다. 두 문제는 기본 Chrome 흐름을 통과한 상태에서 남은 규격 적합성 작업이다. 지원하는 값의 문법을 검증하고, 수신 형식과 JWS 의미 해석을 각 계층에서 분리하는 편이 검증하기 쉽다. [수신 헤더 파서](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/protocol/header.go#L109-L127) · [JWT 헤더](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/protocol/jwt.go#L19-L30) · [서명 전 요건](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/protocol/verify.go#L72-L82) · [W3C 증명 헤더](https://w3c.github.io/webappsec-dbsc/#header-secure-session-response) · [RFC 7515 §4.1.11](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.11)

## 업그레이드와 운영 범위

- **이전 세션과 키 보존.** 기존 레코드에 현재 쿠키 정보가 없으면 재로그인이 필요하다. Redis의 `RebuildUserIndex`는 계정별 인덱스를 복구한다. 검증된 갱신에서 저장된 JWK가 정규화되며, 과거 레코드와 이미 남은 이벤트 로그에는 각각의 보존 정책이 적용된다. 기존 배포에서 보존 중인 키나 로그의 실제 내용은 이 검토 범위 밖이다. [업그레이드 안내](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/README.md#L28-L36) · [기존 레코드와 키 처리](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L94-L119)
- **네트워크와 데모.** TLS를 종료하는 프록시 구성은 기존 검토에서 운영 영역으로 두었다. 현재 구현에는 애플리케이션이 직접 확인할 수 있는 HTTPS가 전제된다. 데모는 저장소에 포함된 테스트 인증서와 모의 계정을 쓰며, 이벤트 API의 사용자 입력을 UI가 HTML로 렌더링한다. 데모 전용이라는 기존 범위를 유지한다. 라이브러리의 `OnEvent`는 큐가 차면 이벤트를 버릴 수 있는 진단용 콜백이다. 감사 추적의 전달 보장은 별도 요구다. [HTTPS 전제](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/sessionauth.go#L36-L50) · [데모 설정](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/main.go#L18-L34) · [데모 인증서 경로](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/main.go#L109-L113) · [데모 렌더링](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/static/index.html#L460-L475) · [이벤트 큐](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/internal/sessionauth/events.go#L36-L52)
- **의존성.** `govulncheck`는 간접 모듈 `brotli v1.2.0`의 GO-2026-6888과 `klauspost/compress v1.18.4`의 GO-2026-6865를 심볼 수준에서 보고했다. 공지상 수정 경계는 각각 `v1.2.7`과 `v1.20.2`다. `go.mod`와 `go.sum`은 PR에서 바뀌지 않았다. 스캔 결과의 확인 범위는 코드 심볼 수준이다. 릴리스 시 실제 로드되는 의존성을 기준으로 업데이트와 재스캔을 판단할 수 있다. [간접 의존성](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/go.mod#L12-L26) · [GO-2026-6888](https://pkg.go.dev/vuln/GO-2026-6888) · [GO-2026-6865](https://pkg.go.dev/vuln/GO-2026-6865)

## 최초 검증 결과와 당시 완료 기준

| 검증 | 판정과 범위 |
| --- | --- |
| Go 빌드와 정적 분석 | Windows arm64, Go `1.27.4`에서 `go build ./...`와 `go vet ./...` 통과. |
| 저장소·래퍼 테스트 | Docker의 실제 Redis `7.4.12`에 `DBSC_TEST_REDIS_ADDRESS`를 연결해 `go test -count=10 ./...` 통과. 중복 ID, 소유자 검증, Redis 인덱스 만료·재구축·계정 폐기, SQLite 이전 스키마 열기, 쿠키 회전과 일회용 챌린지 테스트가 포함된다. 자동화된 래퍼 시험 조합은 net/http+메모리와 Fiber+SQLite이며 Redis 저장소 시험을 별도로 실행한다. [래퍼 시험 조합](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/wrapper/dbsc_test.go#L28-L109) · [Redis 회귀 테스트](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/lib/session/redis/redis_test.go#L172-L285) |
| 실제 브라우저 | 같은 커밋에 대한 이전 Windows Chrome `158.0.8127.108` 검증을 참조했다. Redis를 연결한 net/http와 Fiber에서 등록 후 6초 쿠키가 만료됐고, 자동 서명 갱신 후 보호 요청이 모두 `200`을 반환했다. 이번 검토에서는 브라우저 시험을 추가 실행하지 않았다. [PR #1의 Chrome 및 Redis 검증 로그 요약](https://github.com/snowmerak/dbsc-go/pull/1) |
| 린트·의존성 | `golangci-lint run --no-config ./...`에서 데모의 JSON 인코딩 오류 처리 3건과 미사용 함수 1건을 보고했다. `govulncheck`는 위 두 공지를 보고했다. [데모 응답 처리](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/main_http.go#L47-L81) · [미사용 함수](https://github.com/snowmerak/dbsc-go/blob/bee0a31654b7f4b3e910e074908e61148eed2d81/main.go#L102-L107) |

다음 검증은 **같은 CI 실행에서 저장소 공통 계약, Redis 실제 테스트, Chrome 확인을 연결**하는 편이 효율적이다. 공통 계약에는 쿠키 만료 직전과 직후, 일회성 챌린지 경쟁, 동일 ID 충돌, 소유자가 바뀌지 않는 조건을 포함한다. Redis에는 예약 기록 실패와 재구축 중 쓰기를, SQLite에는 잠금 대기 후 만료와 메모리 DSN 동시 접근을 추가한다. Chrome에서는 동일 오리진 두 래퍼의 정상 자동 갱신과 일시적인 저장소 장애 후 회복을 확인한다. 위 표의 현재 실행은 이 추가 경계 조건, Redis Cluster·Sentinel, 하드웨어 키 종류별 동작까지 검증한 근거로는 사용하지 않는다.
