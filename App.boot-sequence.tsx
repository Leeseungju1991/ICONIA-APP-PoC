// ─────────────────────────────────────────────────────────────────────────
// PoC 발췌 노트 (leeseungju1991/ICONIA-APP 원본 App.tsx, 약 1,200줄 중 발췌)
//
// 원본 App.tsx 는 루트 컴포넌트로서 부팅 시퀀스 외에도 딥링크 핸들러 4종,
// 인형/디바이스 상태 트래킹, 모달 오케스트레이션(재동의/강제업데이트/오프라인
// 배너), 탭 네비게이션 초기화 등을 함께 담고 있다. 이 파일은 그중
// "부팅 IIFE + 워치독" 로직만 발췌했다 — README 의 설계 구조도 ①번 블록에
// 해당하는 부분이다. import 경로 중 일부(./src/screens, ./src/features/* 등)는
// 원본 저장소에만 존재하므로 이 저장소 단독으로는 컴파일되지 않는다.
// ─────────────────────────────────────────────────────────────────────────

import React, { useEffect, useState } from 'react';
import { useFonts } from 'expo-font';
import { initSslPinning } from './src/security/sslPinning';
import { bootstrapAuth, onAuthStateChange } from './src/auth/authService';
import { initNotifications } from './src/notifications/handler';
import {
  getOnboardingSeen as readOnboardingSeenFlag,
  setOnboardingSeen as persistOnboardingSeenFlag,
} from './src/runtime/onboardingFlag';
import { FONT_ASSETS, STITCH_FONT_ASSETS } from './src/fonts';
import { ENV } from './src/config/env';
import { getRunMode } from './src/runtime/mode';
import { describeBootGuard, getReleaseProfile } from './src/config/featureFlags';
import { apiMe } from './src/api/authClient';
import { registerRetryMetricsHook, setCircuitMetricsHook } from './src/api/httpClient';
import { initErrorReporter, captureMessage, setUserContext } from './src/runtime/errorReporter';
import { initAnalytics, stopAnalytics, identify as analyticsIdentify } from './src/runtime/analytics';
import { purgeExpiredDrafts } from './src/runtime/draftStore';
import { startOutboxFlusher } from './src/chat/outboxFlusher';
import { startDmNotificationBridge } from './src/notifications/dmNotificationBridge';
import { navigateIfReady } from './src/navigation/navigationRef';

const APP_VERSION = '1.0.0';

interface AuthedUser {
  user_id: string;
  display_name: string | null;
  needs_reconsent?: boolean;
}

export default function App() {
  const [fontsLoaded, fontError] = useFonts({ ...FONT_ASSETS, ...STITCH_FONT_ASSETS });

  // Splash 전환 게이트 (버그 수정): booting=true 동안 SplashScreen 단독 렌더.
  //   - bootstrapDone : 부팅 IIFE(SSL/auth/notif) 완료 — 라우팅에 필요한 authedUser/deviceId 준비됨.
  //   - minSplashElapsed : SplashScreen 의 1.5s onTimeout 발화 — 브랜딩 최소 노출 시간 floor.
  //   둘 다 true → setBooting(false) (아래 useEffect). minSplashElapsed 이후 bootstrap 이 1.5s 더
  //   안 끝나면 grace 만료로 강제 진입(아래 두 번째 useEffect). 절대 backstop 은 기존 8s watchdog.
  //   (과거 버그: boot 단계 SplashScreen.onTimeout 이 () => undefined 라 1.5s 타이머가 무의미 →
  //    booting 이 bootstrap IIFE 완료(또는 8s watchdog)에만 의존 → 서버 미가용 등으로 splash 가 8s 까지 머묾.)
  const [booting, setBooting] = useState(true);
  const [bootstrapDone, setBootstrapDone] = useState(false);
  const [minSplashElapsed, setMinSplashElapsed] = useState(false);
  const [authedUser, setAuthedUser] = useState<AuthedUser | null>(null);
  const [onboardingSeen, setOnboardingSeenState] = useState<boolean>(false);

  useEffect(() => {
    if (fontError) console.warn('[boot] font load failed', fontError);
  }, [fontError]);

  // 부팅 (1회)
  useEffect(() => {
    // 2026-05-28 (preview2 가드 강력화 라운드) — 부팅 시 1회 운영자용 가드 로그.
    //   preview1/preview2/preview3 빌드만 출력. 디바이스 logcat 으로 즉시 확인 가능 →
    //   "preview2 빌드에서 실수로 api/chat 가 mock 으로 떨어진 적은 아닌가?" 1초 검증.
    //   production 빌드는 노이즈 회피 (mock 값이 모두 false 로 결정론적).
    try {
      const profile = getReleaseProfile();
      if (profile === 'preview1' || profile === 'preview2' || profile === 'preview3') {
        console.log(describeBootGuard());
      } else if (getRunMode() !== 'production') {
        console.info(describeBootGuard());
      }
    } catch {
      /* swallow — 부팅을 막지 않는다. */
    }

    let unsubAuth: (() => void) | null = null;
    let cleanupNotif: (() => void) | null = null;

    void initErrorReporter();
    initAnalytics();
    void purgeExpiredDrafts();
    const stopOutbox = startOutboxFlusher();
    const stopDmBridge = startDmNotificationBridge();

    // F-1 reliability — retry 메트릭 hook 등록.
    // dev 는 console.info, prod 는 errorReporter.captureMessage(level=warning) 로 송출.
    registerRetryMetricsHook((event) => {
      const line = `[retry] ${event.method} ${event.path} attempt=${event.attempt} wait=${event.waitMs}ms code=${event.code ?? 'network_err'} status=${event.httpStatus ?? '-'}`;
      if (ENV.appEnv === 'production') {
        captureMessage(line, 'warning', {
          method: event.method,
          path: event.path,
          attempt: event.attempt,
          code: event.code,
          http_status: event.httpStatus,
        });
      } else {
        console.info(line);
      }
    });

    // Audit (2026-06-12) — Circuit breaker 메트릭 hook.
    //   open/close/reset 시점에 운영 가시성 송출. dev=console.warn, prod=errorReporter.
    //   콜백 자체는 httpClient 가 try/catch 로 swallow — 본 등록의 실패가 circuit 동작 막지 않음.
    setCircuitMetricsHook((event, info) => {
      const line = `[circuit] ${event} group=${info.group} failures=${info.failures} duration=${info.durationMs}ms`;
      if (ENV.appEnv === 'production') {
        captureMessage(line, event === 'open' ? 'warning' : 'info', {
          event,
          group: info.group,
          failures: info.failures,
          duration_ms: info.durationMs,
        });
      } else {
        console.warn(line);
      }
    });

    (async () => {
      // 부팅 단계의 모든 비동기는 개별 try/catch 로 격리한다.
      // #4 — 어떤 단계가 throw 해도 setBooting(false) 가 반드시 실행되도록 finally 로 감싼다.
      // (부팅이 booting=true 에 멈추면 SplashScreen 단독 렌더 상태라 DEV 진입점이 죽는다.)
      try {
        try {
          await initSslPinning();
        } catch (err) {
          console.error('[boot] SSL pinning init failed', err);
        }

        // #19 — 온보딩 1회 완료 flag 를 SecureStore 에서 1회 로드. 실패해도 false 유지(보수적).
        try {
          const seen = await readOnboardingSeenFlag();
          setOnboardingSeenState(seen);
        } catch (err) {
          console.warn('[boot] onboarding flag load failed', err);
        }
        // 2026-06-10 — 서버 정본 복원. 인증 세션이 살아있으면 me() 응답의 onboarded_at 으로
        //   SecureStore 플래그를 보강한다 (재설치 후 자동 복원 시나리오).
        try {
          const me = await apiMe();
          if (me?.onboarded_at) {
            setOnboardingSeenState(true);
            void persistOnboardingSeenFlag();
          }
        } catch {
          /* 미인증/네트워크 — 부팅 차단하지 않음 */
        }

        try {
          await bootstrapAuth({ appVersion: APP_VERSION });
        } catch (err) {
          console.error('[boot] auth bootstrap failed', err);
        }

        unsubAuth = onAuthStateChange((u) => {
          setAuthedUser(u ? {
            user_id: u.user_id,
            display_name: u.display_name,
            needs_reconsent: u.needs_reconsent === true,
          } : null);
          setUserContext(u ? { user_id: u.user_id } : null);
          analyticsIdentify(u ? u.user_id : null);
        });

        try {
          cleanupNotif = await initNotifications({
            onProactiveTap: ({ device_id }) => {
              // 선제 발화 푸시 탭 → ChatScreen 딥링크 (원본에서는 deviceId state 도 갱신).
              navigateIfReady('Chat');
            }
          });
        } catch (err) {
          console.error('[boot] notifications init failed', err);
        }
      } finally {
        // 부팅 IIFE 완료 — 실제 booting 종료는 minSplashElapsed 와 AND 게이트(아래 useEffect).
        setBootstrapDone(true);
      }
    })();

    // #4 — 부팅 워치독. 어떤 단계가 응답 없이 멈춰도 8초 후엔 강제로 부팅 종료 →
    // NavigationContainer 가 마운트되어 Splash 우상단 DEV 진입점이 살아난다. (최후 backstop)
    const bootWatchdog = setTimeout(() => {
      setBootstrapDone(true);
      setMinSplashElapsed(true);
      setBooting((b) => {
        if (b) console.warn('[boot] watchdog: bootstrap did not finish in 8s — proceeding anyway');
        return false;
      });
    }, 8000);

    return () => {
      clearTimeout(bootWatchdog);
      if (unsubAuth) unsubAuth();
      if (cleanupNotif) cleanupNotif();
      try { stopOutbox(); } catch { /* swallow */ }
      try { stopDmBridge(); } catch { /* swallow */ }
      try { stopAnalytics(); } catch { /* swallow */ }
    };
  }, []);

  // Splash → 다음 라우트 전환 게이트: 최소 노출 시간(1.5s) 과 부팅 완료가 둘 다 충족되면 booting 종료.
  // (SplashScreen 단독 렌더 → booting=false 가 되면 RootNavigator 가 initialRouteName 으로 마운트:
  //  미인증이면 Onboarding, 인증+디바이스면 Home 등 — guards.pickInitialRoute. 아래 두 useEffect는
  //  원본과 동일한 게이트를 재현한다.)
  useEffect(() => {
    if (booting && minSplashElapsed && bootstrapDone) setBooting(false);
  }, [booting, minSplashElapsed, bootstrapDone]);

  useEffect(() => {
    const t = setTimeout(() => setMinSplashElapsed(true), 1500);
    return () => clearTimeout(t);
  }, []);

  // ── 이하 원본에는 RootNavigator 마운트, 딥링크 핸들러 3종(비밀번호 재설정 /
  // 공유 링크 / 재동의), 모달 오케스트레이션(강제 업데이트 / 재동의 / 오프라인
  // 배너), 탭 네비게이션 등이 이어진다. PoC 발췌 범위 밖이라 생략한다. ──
  return null;
}
