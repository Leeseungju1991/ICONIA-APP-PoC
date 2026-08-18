// 통합 mock 분기 헬퍼 — 2026-05-28 (preview2 가드 강력화 라운드).
//
// 본 모듈은 사용자 명세의 신규 카테고리별 mock 토글을 단일 진입점으로 제공한다.
// 기존 buildFlags.ts (EXPO_PUBLIC_MOCK_BLE 등) 와 mode.ts (정책 표 + DEPLOY_TARGET 합성) 와
// 함께 3단 계층으로 동작:
//
//   1) mode.ts        — 정책 표 (development/preview/production-mock/production) +
//                       DEPLOY_TARGET local/aws + MOCK_OVERRIDE 합성. 기존 호출자가 사용.
//   2) buildFlags.ts  — eas.json env (EXPO_PUBLIC_MOCK_*) 의 단일 boolean snapshot. 디버그 표시.
//   3) featureFlags.ts (본 모듈) — 사용자 명세에 정합된 카테고리 단위 분기 헬퍼.
//                       신규 호출자가 본 헬퍼만 호출하면 됨.
//
// ★ 사용자 명세 (2026-05-28 가드 강력화) ★
//
//   | Profile                  | API  | Chat | AI   | BLE  | WiFi | Payments | Auth |
//   |--------------------------|------|------|------|------|------|----------|------|
//   | development + OVERRIDE=1 | mock | mock | mock | mock | mock | mock     | mock |
//   | development + OVERRIDE=0 | real | real | real | mock | mock | real     | real |
//   | preview1                 | mock | mock | mock | mock | mock | mock     | mock |
//   | preview2                 | real | real | real | mock | mock | real     | real |
//   | preview3                 | real | real | real | real | real | real     | real |
//   | production               | real | real | real | real | real | real     | real |
//
// 카테고리별 env override 키 (preview1/development 모드에서만 유효):
//   - EXPO_PUBLIC_BLE_MOCK / EXPO_PUBLIC_WIFI_MOCK / EXPO_PUBLIC_PAYMENTS_MOCK
//   - EXPO_PUBLIC_MOCK_REGISTER / EXPO_PUBLIC_MOCK_LOGIN / EXPO_PUBLIC_MOCK_CHAT
//   - EXPO_PUBLIC_MOCK_OVERRIDE (전체 mock 강제 ON)
//
// ★ 강제 게이트 (preview2/preview3/production) ★
//   APP_ENV ∈ {preview2, preview3, production} 또는
//   PROFILE_NAME ∈ {preview2, preview3} 인 빌드에서는:
//     - EXPO_PUBLIC_MOCK_OVERRIDE 가 1 이어도 무시.
//     - api / chat / ai / payments / auth 는 항상 false (env override 무시).
//     - preview3 / production 은 ble / wifi 도 항상 false.
//     - preview2 만 ble / wifi 는 EXPO_PUBLIC_BLE_MOCK / EXPO_PUBLIC_WIFI_MOCK 따라가되,
//       env 미설정 시 default true (BLE/WiFi 인형 미보유 사내 데모용).
//
//   이 게이트는 회원가입/피드/커머스가 실수로 mock 응답을 받아 ADMIN 에 표시 안 되는 사고를
//   원천 차단한다. preview2 빌드 사용자가 가입 → SERVER PostgreSQL 에 INSERT → ADMIN
//   에 즉시 표시 라는 신뢰 사슬을 보장한다.

import {
  isBleEffectiveMocked,
  isWifiEffectiveMocked,
  isChatMocked,
  isMockAuthRequired,
  isFeatureMocked,
  getRunMode,
} from '../runtime/mode';

declare const process: { env: Record<string, string | undefined> };

/**
 * EXPO_PUBLIC_MOCK_OVERRIDE — preview1/development 에서 모든 카테고리 mock 을 강제 ON 하는
 * 보조 플래그 (서버 없이 UI/UX 단독 검증용). 1|true|yes|on → true.
 *
 * (구 runtime/deployTarget.isMockOverrideEnabled 를 인라인. local/LAN 토글 제거 라운드에서
 *  deployTarget 의 local 경로가 사라지며 본 env 읽기만 여기로 이동.)
 */
function isMockOverrideEnabled(): boolean {
  const raw = (process.env.EXPO_PUBLIC_MOCK_OVERRIDE ?? '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes' || raw === 'on';
}

/**
 * env 문자열을 boolean 으로 정규화. '1'|'true'|'yes'|'on' (대소문자 무시) → true,
 * '0'|'false'|'no'|'off' → false, 그 외(미설정 포함) → null.
 */
function parseBoolEnv(raw: string | undefined): boolean | null {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase();
  if (v === '') return null;
  if (v === '1' || v === 'true' || v === 'yes' || v === 'on') return true;
  if (v === '0' || v === 'false' || v === 'no' || v === 'off') return false;
  return null;
}

/** 사용자 명세 카테고리 — mockEnabled(kind) 의 kind 인자 타입. */
export type MockKind =
  | 'ble'
  | 'wifi'
  | 'api'
  | 'ai'
  | 'payments'
  | 'auth'
  | 'chat';

/**
 * 빌드 식별 — preview1/preview2/preview3/production/development 의 5가지 정본 프로파일.
 *
 * 판정 우선순위:
 *   1) EXPO_PUBLIC_APP_ENV 가 직접 'preview1' | 'preview2' | 'preview3' | 'production' 이면 그것.
 *   2) EXPO_PUBLIC_APP_ENV === 'production' → production.
 *   3) EXPO_PUBLIC_PROFILE_NAME ∈ {preview1, preview2, preview3} 이면 그것.
 *   4) EXPO_PUBLIC_APP_ENV === 'production-mock' → preview1 (mock 전면 ON 데모 빌드).
 *   5) 그 외 → development.
 *
 * 본 헬퍼는 mockEnabled 의 단일 게이트로 사용된다. eas.json 변경이 누락돼도 두 키 중 하나만
 * 명시되면 안전한 쪽(더 보수적인 mock 차단)으로 결정된다.
 */
export type ReleaseProfile = 'development' | 'preview1' | 'preview2' | 'preview3' | 'production';

export function getReleaseProfile(): ReleaseProfile {
  const appEnv = (process.env.EXPO_PUBLIC_APP_ENV ?? '').trim().toLowerCase();
  const profile = (process.env.EXPO_PUBLIC_PROFILE_NAME ?? '').trim().toLowerCase();

  // 1) APP_ENV 직접 값.
  if (appEnv === 'preview1') return 'preview1';
  if (appEnv === 'preview2') return 'preview2';
  if (appEnv === 'preview3') return 'preview3';
  if (appEnv === 'production') return 'production';

  // 2) PROFILE_NAME 보조 식별 (eas.json 의 EXPO_PUBLIC_PROFILE_NAME).
  if (profile === 'preview1') return 'preview1';
  if (profile === 'preview2') return 'preview2';
  if (profile === 'preview3') return 'preview3';

  // 3) production-mock 빌드(release-like APK + 4종 mock 강제) → preview1 과 같은 카테고리.
  if (appEnv === 'production-mock') return 'preview1';

  // 4) RunMode 가 production 으로 떨어진 경우 (DEPLOY_TARGET=aws 단독 등) → production.
  if (getRunMode() === 'production') return 'production';

  // 5) 그 외 (preview / staging / development / unknown) → development.
  return 'development';
}

/**
 * 강제 mock 차단 게이트 — preview2/preview3/production 빌드에서 호출자(eas.json/dev) 의
 * 어떤 토글도 무시하고 mock 진입을 영구 차단한다.
 *
 * preview2: api/chat/ai/payments/auth 차단 (ble/wifi 는 별도 토글 허용).
 * preview3 + production: 모든 카테고리 차단.
 */
function isReleaseProfileLocked(profile: ReleaseProfile): boolean {
  return profile === 'preview2' || profile === 'preview3' || profile === 'production';
}

/**
 * MOCK_OVERRIDE 가 효과적으로 켜져 있는지 — preview2/preview3/production 게이트 적용.
 *
 * 명시적으로 1 이어도 출시 직전 빌드에서는 무시한다 (실수 방지).
 */
function isMockOverrideEffective(): boolean {
  if (isReleaseProfileLocked(getReleaseProfile())) return false;
  if (getRunMode() === 'production') return false;
  return isMockOverrideEnabled();
}

/**
 * 카테고리별 mock 여부 판정 단일 진입점.
 *
 * 판정 순서:
 *   1) getRunMode() === 'production' → false (출시 빌드 보호 — 최우선).
 *   2) getReleaseProfile() 강제 차단 매트릭스:
 *       · preview2: api/chat/ai/payments/auth = false; ble/wifi 만 토글 허용 (기본 true).
 *       · preview3 / production: 모두 false (어떤 토글도 무시).
 *   3) MOCK_OVERRIDE 효과 적용 시 모두 true (preview1/development 에서만).
 *   4) 카테고리별 env override + mode.ts fallback (development/preview1).
 *
 * @example
 *   if (mockEnabled('api')) return mockClient.foo();
 *   return realClient.foo();
 */
export function mockEnabled(kind: MockKind): boolean {
  const profile = getReleaseProfile();

  // 1) 실 출시 빌드 보호 — production RunMode 는 모든 카테고리 false.
  if (getRunMode() === 'production') return false;

  // 2) preview2/preview3/production 강제 차단.
  if (profile === 'preview3' || profile === 'production') {
    // preview3 + production = 모든 카테고리 false (어떤 토글도 무시).
    return false;
  }
  if (profile === 'preview2') {
    // preview2 = api/chat/ai/payments/auth 무조건 false. ble/wifi 만 토글 허용 (기본 true).
    if (kind === 'api' || kind === 'chat' || kind === 'ai' || kind === 'payments' || kind === 'auth') {
      return false;
    }
    if (kind === 'ble') {
      const explicit = parseBoolEnv(process.env.EXPO_PUBLIC_BLE_MOCK);
      return explicit !== null ? explicit : true; // 기본 true (BLE 미보유 사내 데모).
    }
    if (kind === 'wifi') {
      const explicit = parseBoolEnv(process.env.EXPO_PUBLIC_WIFI_MOCK);
      return explicit !== null ? explicit : true; // 기본 true (Wi-Fi 자격증명 미시연).
    }
  }

  // 3) MOCK_OVERRIDE — preview1/development 에서 전체 mock 강제 ON.
  //    (preview2/preview3/production 은 위 게이트에서 이미 차단됨.)
  if (isMockOverrideEffective()) return true;

  // 4) 카테고리별 env override + mode.ts fallback.
  switch (kind) {
    case 'ble': {
      const explicit = parseBoolEnv(process.env.EXPO_PUBLIC_BLE_MOCK);
      if (explicit !== null) return explicit;
      return isBleEffectiveMocked();
    }
    case 'wifi': {
      const explicit = parseBoolEnv(process.env.EXPO_PUBLIC_WIFI_MOCK);
      if (explicit !== null) return explicit;
      return isWifiEffectiveMocked();
    }
    case 'payments': {
      const explicit = parseBoolEnv(process.env.EXPO_PUBLIC_PAYMENTS_MOCK);
      if (explicit !== null) return explicit;
      // payments 는 mode.ts 에 별도 헬퍼가 없음 — api 와 동일하게 처리.
      // local 풀스택은 결제 sandbox 도 실 호출이 정본 (검증 목적).
      return isFeatureMocked();
    }
    case 'api': {
      // api 는 EXPO_PUBLIC_<KIND>_MOCK 토글 없음 — 통째로 켜고 끄는 건 MOCK_OVERRIDE 만.
      // 그 외에는 mode.ts 의 isFeatureMocked() (Chat/Auth/Devices/RAG/Feed/Commerce/MyPage/Doll).
      return isFeatureMocked();
    }
    case 'ai': {
      // ai (Persona-AI / Gemini) 는 Chat 과 동일 분기 (서버 경유로만 호출).
      return isChatMocked();
    }
    case 'auth': {
      const reg = parseBoolEnv(process.env.EXPO_PUBLIC_MOCK_REGISTER);
      const lg = parseBoolEnv(process.env.EXPO_PUBLIC_MOCK_LOGIN);
      if (reg === true || lg === true) return true;
      if (reg === false && lg === false) return false;
      return isMockAuthRequired();
    }
    case 'chat': {
      const explicit = parseBoolEnv(process.env.EXPO_PUBLIC_MOCK_CHAT);
      if (explicit !== null) return explicit;
      return isChatMocked();
    }
    default: {
      // exhaustiveness — TS 가 새 카테고리 추가 시 컴파일 에러 발생.
      const _exhaustive: never = kind;
      void _exhaustive;
      return false;
    }
  }
}

/**
 * 진단/디버그용 — 모든 카테고리 현재 결정값 스냅샷.
 * DevMenu / 운영 로그에 한 줄 표시할 때 사용.
 */
export function snapshotMockFlags(): Record<MockKind, boolean> {
  return {
    ble: mockEnabled('ble'),
    wifi: mockEnabled('wifi'),
    api: mockEnabled('api'),
    ai: mockEnabled('ai'),
    payments: mockEnabled('payments'),
    auth: mockEnabled('auth'),
    chat: mockEnabled('chat'),
  };
}

/**
 * DevMenu 한 줄 요약 — describeBuildFlags() 와 보완 관계.
 *
 * 예: "mockEnabled: ble=Mock wifi=Mock api=Real ai=Real payments=Real auth=Real chat=Real"
 */
export function describeMockFlags(): string {
  const s = snapshotMockFlags();
  const fmt = (b: boolean) => (b ? 'Mock' : 'Real');
  return (
    'mockEnabled: ' +
    `ble=${fmt(s.ble)} ` +
    `wifi=${fmt(s.wifi)} ` +
    `api=${fmt(s.api)} ` +
    `ai=${fmt(s.ai)} ` +
    `payments=${fmt(s.payments)} ` +
    `auth=${fmt(s.auth)} ` +
    `chat=${fmt(s.chat)}`
  );
}

/**
 * 부팅 시 1회 표시할 운영자용 한 줄 로그.
 *
 * 형식:
 *   "[ICONIA] profile=preview2 mode=preview mocks={api:false, chat:false, ai:false, ble:true,
 *    wifi:true, payments:false, auth:false} api=http://iconia-prod-alb-*.elb.amazonaws.com"
 *
 * preview1/preview2/preview3 빌드에서만 출력 (production 빌드는 노이즈 방지).
 * App.tsx 부팅 IIFE 에서 호출. 운영자가 빌드 후 디바이스 logcat 으로 즉시 확인 가능.
 */
export function describeBootGuard(): string {
  const profile = getReleaseProfile();
  const mode = getRunMode();
  const snap = snapshotMockFlags();
  // apiBaseUrl 은 env.ts 의 ENV.apiBaseUrl 와 동치 — 모듈 결합 회피로 직접 env 읽음.
  const api =
    (process.env.EXPO_PUBLIC_API_BASE_URL ?? '').trim() ||
    (process.env.EXPO_PUBLIC_SERVER_URL ?? '').trim() ||
    (process.env.EXPO_PUBLIC_SERVER_BASE ?? '').trim() ||
    '(default)';
  const mocks = Object.entries(snap)
    .map(([k, v]) => `${k}:${v}`)
    .join(', ');
  return `[ICONIA] profile=${profile} mode=${mode} mocks={${mocks}} api=${api}`;
}
