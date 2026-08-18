// 부팅 가드 — 토큰·온보딩완료여부·인형연결여부에 따라 적절한 라우트로 분기
//
// 책임:
//   - bootstrap 결과를 보고 첫 라우트(initialRouteName)를 결정.
//   - 컴포넌트 트리에서 useEffect 로 navigation.replace 를 부르는 형태가 아니라
//     상위에서 RootNavigator 의 initialRouteName 을 결정해 깜빡임을 줄인다.
//
// #19 (2026-05-14) — 부팅 순서 정본:
//   Splash → (onboarding_seen===false) Onboarding → Login/Register → BLE Search → Home(Feed).
//   onboarding_seen===true 인 미인증 사용자는 Onboarding 을 건너뛰고 곧장 Login.
//   `onboardingSeen` 플래그는 src/runtime/onboardingFlag.ts 가 영속화.

import type { RootStackParamList } from './types';
import { isFeatureEnabled } from '../features/_core/flags';

export interface BootState {
  authed: boolean;
  hasDevice: boolean;
  /** 1차 부팅 완료 여부. false 면 Splash 표시. */
  ready: boolean;
  /**
   * #19 — 온보딩 1회 완료 영속 flag. 기본값 false (다음 부팅에서 다시 보여 줌).
   * true → 미인증 시 Onboarding 우회하고 곧장 Login.
   * undefined → false 와 동일하게 취급 (보수적).
   */
  onboardingSeen?: boolean;
}

export function pickInitialRoute(state: BootState): keyof RootStackParamList {
  if (!state.ready) return 'Splash';
  // 사용자 요청 항목 5/6 (2026-05-18) + 버그15 수정 (2026-06-23):
  //   · authed=true 이면 onboardingSeen 와 무관하게 곧장 Tabs(홈) 직행.
  //     자동로그인 + 캐시 토큰이 유효한 사용자가 온보딩을 다시 보던 버그를 차단.
  //   · 미인증 + onboarding_seen=false → Onboarding (최초 설치 사용자만).
  //   · 미인증 + onboarding_seen=true  → Login (재설치/로그아웃 후 복귀).
  if (state.authed) {
    // 인증 완료 → 온보딩 생략, 홈 직행.
    if (isFeatureEnabled('feed')) return 'Tabs';
    return 'Home';
  }
  if (!state.onboardingSeen) return 'Onboarding';
  return 'Login';
}
