# ICONIA-APP · PoC

> 원본 저장소(`ICONIA-APP`, private)에서 **핵심 아키텍처·알고리즘만 발췌**해 공개한 포트폴리오용 PoC입니다.
> 실 서비스 코드(전체 화면 UI, 실 서버 엔드포인트/시크릿, EAS 빌드·서명 설정, 994개 테스트 스위트)는
> 포함하지 않으며, 아래 "포함된 것 / 뺀 것" 절을 참고해 주세요.
> 제작자 — **LEE SEUNG JU**

성인 대상 AI 인형 컴패니언 **ICONIA**의 React Native + Expo 모바일 앱입니다. 두 가지 책임을 하나의
앱이 짊어집니다 — **(A) 인형과의 채팅(텍스트/음성 + 선제 발화 푸시)**, **(B) BLE로 인형을 찾아
Wi-Fi를 연결해 주는 프로비저닝**. 이 PoC는 그중에서도 "아무 화면"이 아니라, 앱을 앱답게 만드는
세 가지 — **부팅 실패에도 절대 죽지 않는 워치독**, **인형과 나누는 BLE 자격증명 교환의 암호 프로토콜**,
**서버 준비 상태에 따라 통째로 스위치되는 mock/real 게이팅** — 을 보여줍니다.

---

## 1. 시스템 구조도 (IA / 데이터 흐름)

```text
┌───────────────────────────── ICONIA-APP (React Native / Expo) ──────────────────────────────┐
│                                                                                                │
│  App.tsx                                                                                      │
│   └─ 부팅 IIFE ── 단계별 try/catch 격리 ── 8s watchdog(backstop) ── 1.5s grace(최소 스플래시) │
│        ① SSL pinning  ② errorReporter/analytics  ③ draft purge  ④ 온보딩 flag 로드          │
│        ⑤ bootstrapAuth  ⑥ onAuthStateChange  ⑦ initNotifications  ⑧ retry/circuit metric hook│
│        │  (어느 단계가 throw 해도 finally 가 bootstrapDone=true 보장 → Splash 에 갇히지 않음) │
│        ▼                                                                                      │
│  guards.pickInitialRoute({ authed, hasDevice, onboardingSeen })                               │
│        │  authed → Tabs 직행 · 미인증+미온보딩 → Onboarding · 미인증+온보딩완료 → Login       │
│        ▼                                                                                      │
│  RootNavigator (createNativeStackNavigator)                                                   │
│   ├─ Splash → Onboarding/Login/Register                                                       │
│   ├─ BLESearch → BLEPair → WifiQR/WifiManual → WifiConnecting     ← BLE/Wi-Fi 프로비저닝       │
│   ├─ Tabs(Feed·Dolls·Shop·Me) → Chat/ChatHistory                  ← 주 진입점                  │
│   └─ Settings/DeviceDiagnostics/DevMenu(prod 빌드 차단)                                        │
│                                                                                                │
│  ┌─────────────── 클라이언트 레이어 (mock ↔ real, 카테고리별 단일 스위치) ───────────────┐    │
│  │ config/featureFlags.mockEnabled(kind)                                                  │    │
│  │   kind ∈ {api, chat, ai, ble, wifi, payments, auth}                                    │    │
│  │   profile ∈ {development, preview1, preview2, preview3, production}                    │    │
│  │   preview2/3/production 은 env override 가 들어와도 강제 잠금(false) — 실수 방지        │    │
│  └──────────────────────────────────────────────────────────────────────────────────────┘    │
│                                                                                                │
│  ┌─────────────── BLE 레이어 (ble/) ───────────────────────────────────────────────────┐      │
│  │ contracts.ts  GATT characteristic 정의(SESSION/CRED_ENC/STATUS/CAPABILITY)            │      │
│  │ handshake.ts  HKDF-SHA256 채널 키 유도 → AES-256-GCM 봉투 암호화/복호화                │      │
│  │ reconnectManager.ts  background→foreground 자동 재접속 (3/6/12/30s 백오프)            │      │
│  └────────────────────────────────────────────────────────────────────────────────────┘      │
│                                                                                                │
└────────────────────────────────────────────────────────────────────────────────────────────────┘
            │  HTTPS  /api/v1/*  (JWT Bearer)                    │  BLE GATT  (ICONIA- prefix)
            ▼                                                    ▼
   ┌──────────────────────────┐                      ┌──────────────────────────┐
   │  ICONIA-SERVER            │ ── 프록시 ─────────▶│  Persona-AI → Gemini      │
   │  인증 · 디바이스 · 채팅   │                      │  (App 이 직접 호출하지 않음)│
   └──────────────────────────┘                      └──────────────────────────┘
            │
            ▼
   ┌──────────────────────────┐
   │  ICONIA 인형 (BLE/Wi-Fi)  │  ← 프로비저닝 완료 후 서버 경유로 선제 발화 푸시 수신
   └──────────────────────────┘
```

**부팅 시퀀스 (App.tsx → RootNavigator)**

1. `App()` 마운트 즉시 폰트 로드와 별개로 부팅 `useEffect` 진입, 동시에 8초짜리 `setTimeout` 워치독을 건다.
2. 부팅 IIFE 내부의 각 단계(SSL pinning → 온보딩 플래그 로드 → `bootstrapAuth` → 알림 초기화)는 **개별 try/catch**로 감싸, 한 단계가 실패해도 다음 단계로 계속 진행한다.
3. 모든 단계가 끝나든 중간에 예외가 나든 `finally` 블록이 반드시 `bootstrapDone = true`를 세팅한다 — "부팅 로직이 스플래시 화면에 사용자를 가둔다"는 실패 모드를 원천 차단.
4. 만약 8초 안에 IIFE가 끝나지 않으면(서버 응답 지연 등) 워치독이 강제로 `bootstrapDone = true`, `booting = false`로 전환한다 — 최후의 backstop.
5. `booting=false`가 되는 조건은 `bootstrapDone && minSplashElapsed`의 AND 게이트 — 부팅이 아무리 빨리 끝나도 브랜딩 노출 최소 1.5초는 보장한다.
6. `booting=false` 순간 `guards.pickInitialRoute()`가 인증/인형보유/온보딩 여부를 조합해 `RootNavigator`의 `initialRouteName`을 한 번에 결정 — 화면 마운트 후 리다이렉트가 아니라 처음부터 올바른 화면으로 진입시킨다.

**BLE 페어링 핸드셰이크 흐름 (ble/handshake.ts + contracts.ts)**

1. 앱이 `ICONIA-` prefix로 BLE 광고를 스캔하고, RSSI 순으로 정렬된 목록에서 인형을 선택해 본딩(SC+MITM)한다.
2. 본딩 완료 후 `CHAR_SESSION` characteristic을 read해 인형이 발급한 `session_nonce(16B)`와 `factory_salt(16B)`를 회수한다.
3. 앱은 서버가 OOB로 미리 내려준 `factory_seed(32B)`와 위 salt/nonce를 `HKDF-SHA256`에 넣어 세션 전용 AES-256 채널 키를 유도한다.
4. Wi-Fi SSID/비밀번호를 평문 포맷(`ssid_len‖ssid‖psk_len‖psk‖reserved`)으로 직렬화한 뒤, AES-256-GCM으로 암호화해 `magic‖version‖flags‖seq‖ts‖iv‖ct_len‖ciphertext‖tag` 봉투로 묶는다.
5. 봉투를 `CHAR_CRED_ENC`에 write(최대 240B/청크, `flags.bit0`으로 마지막 청크 표시)하면, 인형이 복호화 후 Wi-Fi 연결을 시도하고 `CHAR_STATUS`로 `"0xNN:label"` 진행 상태를 notify한다.
6. 성공(`0x00:success`) 후 페어링 확정은 BLE가 아니라 서버 HMAC 모델(`device_id|nonce|ts|owner_claim`)로 별도 처리 — BLE 채널은 자격증명 전달까지만 책임진다.
7. 이후 연결이 끊기면 `reconnectManager`가 앱이 foreground로 돌아올 때마다 3→6→12→30초 백오프로 자동 재접속을 시도하고, 4회 모두 실패하면 조용히 포기하며 운영 메트릭만 남긴다(사용자 노출 0).

---

## 2. 핵심 알고리즘

### ① 부팅 워치독 — "죽지 않는 스플래시"

모바일 앱의 첫인상은 스플래시 화면이다. 부팅 로직 한 줄이 막히면 사용자는 흰 화면(또는 무한 스플래시)만
보고 앱을 지운다. `App.tsx`는 이를 세 겹으로 방어한다 — **① 단계별 try/catch**(한 단계 실패가 전체를
멈추지 않음) **② finally 보장**(어떤 경로로 IIFE가 끝나도 `bootstrapDone`은 세팅됨) **③ 8초 setTimeout
backstop**(그래도 안 끝나면 강제로 다음 화면으로 보냄). 여기에 "브랜딩 최소 노출 1.5초"와 "부팅 완료"를
AND로 묶어, 너무 빨리 끝나 화면이 깜빡이는 것과 너무 늦게 끝나 사용자를 가두는 것 양쪽을 모두 다룬다.
`describeBootGuard()`가 preview 빌드에서 부팅 시 1회 `[ICONIA] profile=... mocks={...}` 로그를 남겨,
운영자가 "이 빌드가 실수로 mock 서버를 보고 있지 않은가"를 logcat 한 줄로 즉시 검증할 수 있게 한다.

### ② BLE 보안 프로비저닝 프로토콜 — HKDF + AES-256-GCM

인형에 Wi-Fi 비밀번호를 평문으로 넘기지 않기 위해, 앱과 인형 펌웨어는 매 페어링 세션마다 새로운
채널 키를 협상한다. 공장 출하 시 심어둔 `factory_seed`(OOB로만 전달)와 인형이 매 세션 새로 발급하는
`session_nonce`를 `HKDF-SHA256(salt, seed, "ICONIA-PROV-CH-v1"‖mac‖nonce)`에 넣어 세션 전용
AES-256 키를 유도하므로, 세션을 가로채도 다음 세션에는 재사용할 수 없다. 자격증명은 AAD에
디바이스 MAC·세션 nonce·타임스탬프를 바인딩한 AES-GCM 봉투로만 전달되어 변조·재전송 공격을 막는다.
BLE characteristic 5종(`SESSION`/`CRED_ENC`/`STATUS`/`CAPABILITY`/`PIN_DISPLAY`)의 역할 분리와
바이트 레이아웃은 `contracts.ts`에 하드웨어 펌웨어 정본과 1:1로 문서화되어 있다 — 이 파일 하나가
앱·펌웨어 두 팀 사이의 "계약서" 역할을 한다.

### ③ preview1/2/3 릴리스 게이팅 — mock/real 전환의 단일 진실원

출시 직전 3단계 검증(UI만 확인하는 preview1 → 서버·AI는 실이지만 하드웨어는 mock인 preview2 →
완전 풀스택인 preview3)을 안전하게 만들기 위해, `mockEnabled(kind)` 하나가 `api/chat/ai/ble/wifi/
payments/auth` 7개 카테고리의 mock 여부를 전부 판정한다. 핵심은 **강제 잠금 우선순위**다 —
`preview2/preview3/production` 빌드에서는 개발자가 실수로 `EXPO_PUBLIC_MOCK_OVERRIDE=1`을 심어도
무시되고 api/chat/ai/payments/auth는 항상 real로 강제된다. "preview2 빌드로 회원가입했는데 서버
관리자 페이지에 사용자가 안 뜬다"는 신뢰 사고를, 토글 하나하나를 점검하는 대신 이 게이트 함수
하나로 구조적으로 차단하는 설계다.

---

## 3. 포함된 것 / 뺀 것

**포함 (핵심 아키텍처 발췌)**

| 파일 | 역할 |
|---|---|
| `App.boot-sequence.tsx` | 원본 `App.tsx`(약 1,200줄)에서 부팅 IIFE + 8s watchdog + grace 게이트만 발췌 |
| `src/navigation/guards.ts` | 인증/온보딩/디바이스 상태 → 첫 화면 라우트 결정 |
| `src/ble/handshake.ts` | HKDF-SHA256 채널 키 유도 + AES-256-GCM 자격증명 봉투 암복호화 |
| `src/ble/contracts.ts` | BLE GATT characteristic 정의 (펌웨어와의 계약서) |
| `src/ble/reconnectManager.ts` | foreground 복귀 시 자동 재접속 (3/6/12/30s 백오프 상태머신) |
| `src/config/featureFlags.ts` | preview1/2/3 mock/real 강제 게이팅 (`mockEnabled`) |
| `src/security/urlGuard.ts` | 외부 URL/딥링크 scheme·host allowlist 검증 (XSS/phishing 방어) |
| `src/runtime/offlineState.ts` | NetInfo 구독 + 1.5s debounce로 오프라인 배너 깜빡임 방지 |
| `package.json` | 의존성 목록 (Expo/React Native 버전, 사용 라이브러리 확인용) |

**뺀 것**

- 전체 화면(Screen) 구현 — Feed/Shop/MyPage/Chat UI 등 90개 이상 화면 컴포넌트
- 실 서버 API 클라이언트 구현체(`httpClient.ts` 등)와 실 엔드포인트/시크릿 — AWS ALB 주소, JWT 서명 키, Sentry DSN
- `.env.*` 전체 (dev/prod/aws) — 실 배포 환경변수
- EAS 빌드 프로파일(`eas.json`), 앱스토어 서명/인증서 설정
- 994개 이상의 자동화 테스트 스위트 (82 suites)
- 법률/약관 문서 전문, 사업자 정보(`legal.ts`)
- i18n 번역 리소스 전체(6,000줄+)

이 PoC는 **아키텍처와 알고리즘 설계를 보여주기 위한 발췌본**이며, 이 저장소만으로는 빌드/실행되지
않습니다. 일부 발췌 파일은 원본 저장소에만 존재하는 다른 모듈을 import합니다. 원본 저장소는
비공개(private)로 운영됩니다.

---

## 4. 스택

React Native 0.83 · Expo SDK 55 (EAS Custom Dev Client) · TypeScript · React Navigation (Native Stack)
· `react-native-ble-plx` (BLE) · `@noble/ciphers` `@noble/hashes` (HKDF/AES-GCM) · NativeWind(Tailwind)
· Expo Notifications/Speech/SecureStore · Jest + Testing Library (원본 994개 테스트, 본 PoC 미포함)

원본 저장소: `ICONIA-APP` (private) · 프로젝트 목록: https://my-page-lee.vercel.app/
