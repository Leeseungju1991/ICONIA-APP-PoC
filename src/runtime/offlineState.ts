// offlineState — NetInfo 구독 + debounce 추상.
//
// 배경 (V1.0 출시 점검 라운드, 2026-05-27):
//   OfflineBanner 가 NetInfo 를 직접 구독하고 있어 1) 다른 화면이 같은 신호를 받기 위해
//   별도 구독을 만들거나, 2) 단위 테스트에서 RN 컴포넌트 전체 트리를 띄워야 했다.
//   본 모듈은 NetInfo 구독 + 1.5s debounce 를 순수 함수 + 단발 구독자 패턴으로 분리한다.
//
// 사용:
//   const unsub = subscribeOfflineState((s) => setVisible(s.offline));
//   ...
//   unsub();
//
// 정책:
//   - offline 진입: isConnected===false 또는 isInternetReachable===false. 1.5s 안정화 후 emit.
//   - online 복구: 즉시 emit (debounce 없음).
//   - null/undefined 는 "아직 미확정" 으로 간주 — 호출자에게는 직전 상태 유지.

import NetInfo, { type NetInfoState } from '@react-native-community/netinfo';

export interface OfflineState {
  offline: boolean;
  lastConnected: boolean | null;
  lastReachable: boolean | null;
}

export interface OfflineStateOptions {
  /** offline → 진입 debounce(ms). default 1500. online 복구는 항상 즉시. */
  debounceMs?: number;
}

/**
 * netinfo state 한 샘플에서 "지금 offline 인가" 를 판정.
 * null 은 미확정으로 간주 — 그 신호 단독으로는 offline 으로 단정 짓지 않는다.
 */
export function classifyNetState(state: {
  isConnected?: boolean | null;
  isInternetReachable?: boolean | null;
}): boolean {
  if (state.isConnected === false) return true;
  if (state.isInternetReachable === false) return true;
  return false;
}

/**
 * NetInfo 구독 + debounce 적용 → listener 에 안정화된 offline 상태 전달.
 *
 * 반환 함수는 구독 해제. 호출 시 보류 중인 debounce 도 cancel.
 */
export function subscribeOfflineState(
  listener: (s: OfflineState) => void,
  opts: OfflineStateOptions = {}
): () => void {
  const debounceMs = opts.debounceMs ?? 1500;
  let cur: OfflineState = { offline: false, lastConnected: null, lastReachable: null };
  let pending: ReturnType<typeof setTimeout> | null = null;

  const emit = (next: OfflineState) => {
    cur = next;
    try {
      listener(cur);
    } catch {
      /* swallow — listener throw 가 구독을 깨지 않도록 */
    }
  };

  const handleState = (state: NetInfoState) => {
    const offline = classifyNetState(state);
    const snapshot: OfflineState = {
      offline,
      lastConnected: state.isConnected ?? null,
      lastReachable: state.isInternetReachable ?? null,
    };
    if (offline) {
      if (cur.offline) {
        // already offline — meta 만 갱신.
        emit(snapshot);
        return;
      }
      if (pending) return;
      pending = setTimeout(() => {
        pending = null;
        emit(snapshot);
      }, debounceMs);
    } else {
      if (pending) {
        clearTimeout(pending);
        pending = null;
      }
      emit(snapshot);
    }
  };

  const unsub = NetInfo.addEventListener(handleState);

  return () => {
    if (pending) {
      clearTimeout(pending);
      pending = null;
    }
    try {
      unsub();
    } catch {
      /* swallow */
    }
  };
}
