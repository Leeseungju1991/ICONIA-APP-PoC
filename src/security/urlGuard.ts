// urlGuard — 외부 URL / deep link 안전 검증.
//
// 배경 (V1.0 출시 점검 라운드, 2026-05-27):
//   `Linking.openURL` 은 호출자가 신뢰하지 않는 입력을 그대로 넘기면 phishing / 임의 앱
//   기동 / file:// 접근 등 위험이 생긴다. 푸시 알림 페이로드, 채팅에 들어온 markdown 링크,
//   webview postMessage 등 외부에서 흘러들어오는 URL 은 모두 본 guard 를 거치도록 한다.
//
// 정책:
//   - 허용 scheme: `https`, `mailto`, `tel`. (production)
//     - dev 빌드만 추가로 `http` 를 허용해 LAN/Localhost 도메인 디버깅을 허용한다.
//   - 차단 scheme: `javascript:`, `data:`, `file:`, `intent:`, `content:`, `about:` 등.
//   - host allowlist (옵션) — 호출자가 명시한 도메인 (또는 그 서브도메인) 만 통과.
//   - 절대 URL 형식이 아니면(=schemeless or 파싱 실패) 모두 차단.
//   - 본 모듈은 RN/네이티브 의존 없음 — 순수 TS. 단위 테스트 가능.

const PROD_ALLOWED_SCHEMES = new Set(['https:', 'mailto:', 'tel:']);
const DEV_EXTRA_SCHEMES = new Set(['http:']);

const BLOCKED_SCHEMES = new Set([
  'javascript:',
  'data:',
  'file:',
  'intent:',
  'content:',
  'about:',
  'vbscript:',
  'jar:',
  'app:',
]);

export interface UrlGuardOptions {
  /** 허용 호스트 (서브도메인 포함). 비어 있으면 호스트 무관(scheme 만 검증). */
  allowedHosts?: readonly string[];
  /** dev 빌드(http 허용 등). 기본: false. */
  allowDev?: boolean;
  /** mailto/tel 같은 scheme 허용 여부. 기본: true. */
  allowMailAndTel?: boolean;
}

export type UrlGuardReason =
  | 'empty'
  | 'invalid_format'
  | 'blocked_scheme'
  | 'disallowed_scheme'
  | 'disallowed_host';

export interface UrlGuardResult {
  ok: boolean;
  reason?: UrlGuardReason;
  /** 통과한 경우 정규화된 URL. (mailto/tel 은 원본 그대로) */
  url?: string;
}

/**
 * URL 이 안전한 외부 링크인지 검증한다.
 *
 * 사용:
 *   const r = validateExternalUrl(input, { allowedHosts: ['iconia.com'] });
 *   if (r.ok) Linking.openURL(r.url!);
 */
export function validateExternalUrl(
  input: string | null | undefined,
  opts: UrlGuardOptions = {}
): UrlGuardResult {
  if (typeof input !== 'string') return { ok: false, reason: 'empty' };
  const raw = input.trim();
  if (!raw) return { ok: false, reason: 'empty' };

  // 빠른 차단 — scheme 부분 검사. `JavaScript:`, `JAVASCRIPT:` 같은 대소문자 우회 대응.
  const lower = raw.toLowerCase();
  for (const blocked of BLOCKED_SCHEMES) {
    if (lower.startsWith(blocked)) return { ok: false, reason: 'blocked_scheme' };
  }

  // `mailto:` / `tel:` 은 URL 파서가 host 를 비워 두기 때문에 분기 처리.
  if (lower.startsWith('mailto:') || lower.startsWith('tel:')) {
    if (opts.allowMailAndTel === false) {
      return { ok: false, reason: 'disallowed_scheme' };
    }
    // 단순 sanity — 최소 1 글자 페이로드.
    const payload = raw.slice(raw.indexOf(':') + 1).trim();
    if (!payload) return { ok: false, reason: 'invalid_format' };
    // 추가 sanitize — 줄바꿈/탭/제로폭/제어문자는 phishing 우회용으로 흔히 사용.
    if (/[\s\x00-\x1F\x7F]/.test(payload)) return { ok: false, reason: 'invalid_format' };
    return { ok: true, url: raw };
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, reason: 'invalid_format' };
  }

  // 정규 scheme 검사.
  const allowed = new Set(PROD_ALLOWED_SCHEMES);
  if (opts.allowDev) {
    for (const s of DEV_EXTRA_SCHEMES) allowed.add(s);
  }
  if (opts.allowMailAndTel === false) {
    allowed.delete('mailto:');
    allowed.delete('tel:');
  }
  if (!allowed.has(parsed.protocol.toLowerCase())) {
    return { ok: false, reason: 'disallowed_scheme' };
  }

  // host allowlist.
  if (opts.allowedHosts && opts.allowedHosts.length > 0) {
    const host = parsed.hostname.toLowerCase();
    const ok = opts.allowedHosts.some((rawHost) => {
      const h = rawHost.toLowerCase().replace(/^\./, '');
      return host === h || host.endsWith(`.${h}`);
    });
    if (!ok) return { ok: false, reason: 'disallowed_host' };
  }

  return { ok: true, url: parsed.toString() };
}

/**
 * 푸시 알림 payload 에서 받은 deep link 가 자기 자신(앱) 으로 가는 안전한 path 인지 검증.
 *
 * 정책:
 *   - 허용 형식: 절대 path (`/chat`, `/feed/123`). 외부 scheme(`http://`, `https://`,
 *     `javascript:` 등) 절대 금지.
 *   - path-traversal (`..`) / 절대 URL (`//other.com/...`) 차단.
 *   - 길이 상한 500 자.
 */
export function validateInternalDeepLink(input: string | null | undefined): UrlGuardResult {
  if (typeof input !== 'string') return { ok: false, reason: 'empty' };
  const raw = input.trim();
  if (!raw) return { ok: false, reason: 'empty' };
  if (raw.length > 500) return { ok: false, reason: 'invalid_format' };
  // 외부 scheme 차단.
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) return { ok: false, reason: 'blocked_scheme' };
  // 프로토콜 상대 URL (//host/...) 차단.
  if (raw.startsWith('//')) return { ok: false, reason: 'blocked_scheme' };
  // 절대 path 만 허용.
  if (!raw.startsWith('/')) return { ok: false, reason: 'invalid_format' };
  // path traversal 차단.
  if (raw.split('/').some((seg) => seg === '..')) return { ok: false, reason: 'invalid_format' };
  // 제어/공백 문자 차단.
  if (/[\s\x00-\x1F\x7F]/.test(raw)) return { ok: false, reason: 'invalid_format' };
  return { ok: true, url: raw };
}
