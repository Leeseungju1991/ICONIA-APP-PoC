// BLE 자동 재접속 매니저 — Snwur 라운드 R11b.
//
// 동작:
//   - 앱이 background → foreground 전환 시 (AppState.addEventListener('change'))
//     마지막 페어링 device 가 있고 현재 연결이 끊긴 상태면 자동 재접속.
//   - 백오프: 3초 → 6초 → 12초 → 30초 (최대 4회 재시도 후 abort).
//     배열 길이 = MAX_RETRIES. 사용자 무인지 정책(README §8) — banner / haptic / snackbar 0.
//
// App-측 통신 안정성 라운드 (2026-05-20):
//   - 배열 길이 소진 시 onExhausted 콜백 발화. 호출자(reconnectManagerSingleton)가
//     captureMessage('ble_reconnect_exhausted', 'warning') 로 운영 가시화 (Sentry 통합 시 집계).
//   - 사용자 노출은 여전히 0 (README §8 "ble/reconnectManager — background 자동 재접속, logger 만"
//     정책 유지). 운영 메트릭으로만 통제.

import { AppState, AppStateStatus } from 'react-native';

interface ReconnectAdapter {
  isConnected: (deviceId: string) => boolean | Promise<boolean>;
  connect: (deviceId: string, options?: { timeoutMs?: number }) => Promise<void>;
}

interface CreateOpts {
  adapter: ReconnectAdapter;
  backoffMs?: number[];
  connectTimeoutMs?: number;
  logger?: { warn?: (data: any, msg: string) => void; info?: (data: any, msg: string) => void };
  /**
   * App-측 통신 안정성 라운드 — 모든 재시도 소진 시 1회 발화.
   * captureMessage('ble_reconnect_exhausted', 'warning') 등 ops 가시화 hook.
   * 사용자 노출 금지 (README §8 silent 정책).
   */
  onExhausted?: (info: { deviceIdPrefix: string; attempts: number }) => void;
}

const DEFAULT_BACKOFF_MS = [3_000, 6_000, 12_000, 30_000];

export function createBleReconnectManager({
  adapter,
  backoffMs = DEFAULT_BACKOFF_MS,
  connectTimeoutMs = 8_000,
  logger,
  onExhausted,
}: CreateOpts) {
  let currentTarget: string | null = null;
  let appStateSub: { remove: () => void } | null = null;
  let attemptIndex = 0;
  let attemptTimer: any = null;
  let started = false;
  let cancelled = false;

  function clearTimer() {
    if (attemptTimer) { clearTimeout(attemptTimer); attemptTimer = null; }
  }

  async function tryReconnect() {
    clearTimer();
    if (cancelled || !currentTarget) return;
    try {
      const connected = await adapter.isConnected(currentTarget);
      if (connected) { attemptIndex = 0; return; }
      logger?.info?.({ deviceId: currentTarget.slice(0, 6), attempt: attemptIndex }, 'ble_reconnect_attempt');
      await adapter.connect(currentTarget, { timeoutMs: connectTimeoutMs });
      attemptIndex = 0;
    } catch (err) {
      logger?.warn?.({ err: String((err as any)?.message || err), attempt: attemptIndex }, 'ble_reconnect_failed');
      if (attemptIndex < backoffMs.length) {
        const delay = backoffMs[attemptIndex];
        attemptIndex++;
        attemptTimer = setTimeout(() => { void tryReconnect(); }, delay);
      } else {
        // App-측 통신 안정성 라운드 — 모든 재시도 소진. 운영 메트릭 송출 + 카운터 리셋.
        // 다음 foreground 복귀나 setTarget 호출 시 다시 시도 가능.
        const total = backoffMs.length;
        attemptIndex = 0;
        try {
          onExhausted?.({
            deviceIdPrefix: currentTarget ? currentTarget.slice(0, 6) : 'unknown',
            attempts: total,
          });
        } catch { /* swallow — hook 실패가 reconnect 흐름 막지 않음 */ }
      }
    }
  }

  function onAppStateChange(state: AppStateStatus) {
    if (state === 'active') {
      attemptIndex = 0;
      void tryReconnect();
    } else {
      clearTimer();
    }
  }

  return {
    setTarget(deviceId: string | null) {
      currentTarget = deviceId;
      attemptIndex = 0;
      clearTimer();
      if (deviceId && started) void tryReconnect();
    },
    getTarget(): string | null { return currentTarget; },
    start() {
      if (started) return;
      started = true;
      cancelled = false;
      appStateSub = AppState.addEventListener('change', onAppStateChange);
      if (currentTarget) void tryReconnect();
    },
    stop() {
      cancelled = true;
      started = false;
      clearTimer();
      if (appStateSub) {
        try { appStateSub.remove(); } catch { /* ignore */ }
        appStateSub = null;
      }
    },
    forceCheck() {
      if (started && currentTarget) {
        attemptIndex = 0;
        void tryReconnect();
      }
    },
    _internals: { tryReconnect },
  };
}

export type BleReconnectManager = ReturnType<typeof createBleReconnectManager>;
