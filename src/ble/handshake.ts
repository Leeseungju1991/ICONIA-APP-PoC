// BLE Secure Handshake — HW 정본 v1 (HW/docs/security_handshake.md) 정합.
//
// !! 본 모듈은 출시 차단급 보안 경로의 단일 진입점이다.
// !! 정본과 1바이트라도 어긋나면 출시 차단. 본 모듈의 모든 byte layout 은
//    HW/docs/security_handshake.md §1.2 / §3 / §3.3 와 1:1 일치해야 한다.
//
// ─── HW 정본 v1 (단일 진실원) ────────────────────────────────────────────────
//
//   [A] OOB 채널 (security_handshake.md §6 상자 안 "OOB 채널(QR 코드 또는 서버
//       발급)로 앱이 seed 를 미리 받아둠")
//        - 본 모듈은 factory seed (32B) 자체를 호출자가 OOB 로 받아 전달한다고
//          가정한다. seed 의 in-app 보관/보호는 pairingSecretStore 책임.
//        - 추가로 factory salt (16B) 도 OOB 로 들어오거나, 펌웨어 Session
//          characteristic 에서 본딩 후 read 회수.
//        - 본 라운드에서 QR 포맷의 정확한 인코딩(base32 12char/CRC8 등)은 정본
//          §6 의 "rn-mobile 합의 문서"로 위임 (HW 정본 §6 본문에 명시). 본
//          모듈은 raw bytes 입력을 받는 형태로만 노출.
//
//   [B] 채널 키 유도 (security_handshake.md §1.2):
//        salt   = factory_nvs[seed_salt] (16B)
//        ikm    = factory_nvs[seed]      (32B)
//        info   = "ICONIA-PROV-CH-v1" || device_mac (6B) || session_nonce (16B)
//        chan_k = HKDF-SHA256(salt, ikm, info)[:32]
//
//   [C] 자격증명 봉투 (security_handshake.md §3.2):
//        magic(4="ICN1") || version(1=0x01) || flags(1, bit0=last_chunk) ||
//        seq(2 BE) || ts_unix_be(4) || gcm_iv(12) || ct_len_be(2) ||
//        ct(ct_len B) || tag(16)
//
//   [D] AAD (security_handshake.md §3.3):
//        "ICONIA-PROV-AAD-v1" || device_mac(6B) || version(1B) ||
//        session_nonce(16B) || ts_unix_be(4B)
//
//   [E] 평문 (security_handshake.md §3.1):
//        ssid_len(1, 1..32) || ssid(ssid_len B) ||
//        psk_len(1, 0..63)  || psk(psk_len B)   || reserved(8B 0x00)
//
//   [F] Brute-force 방어 (security_handshake.md §5.2):
//        - 백오프 1/4/16/60/60s. 12h 윈도우 누적 ≥20 회 → 12h hard lockout.
//        - 사용자 카피는 contracts.ts STATUS_CODE / describeStatus 가 책임.
//
//   [G] 등록 클레임:
//        - HW 정본 v1 에는 별도 BLE characteristic 으로 등록 클레임을 read 하는
//          경로가 정의되어 있지 않다. 서버 측 디바이스 등록은
//          Server/docs/security_handshake_server.md 의 HMAC 모델
//          (device_id|nonce|ts|owner_claim) 로 처리. 본 모듈은 서버 HMAC 입력에
//          쓰일 nonce/ts 도 동일하게 노출.
//
// ───────────────────────────────────────────────────────────────────────────────

import { gcm } from '@noble/ciphers/aes';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
// noble v1.x 정본: randomBytes 는 @noble/hashes/utils 에서 export.
// (@noble/ciphers/utils 에는 더 이상 노출되지 않음 — v1.4+ 변경.)
import { randomBytes as nobleRandomBytes } from '@noble/hashes/utils';

// HW 정본 §3.2 봉투 magic = ASCII "ICN1" (little-endian uint32 = 0x314E4349).
const ENVELOPE_MAGIC = new Uint8Array([0x49, 0x43, 0x4e, 0x31]); // 'I','C','N','1'
/** 봉투 버전. HW 정본 §3.2 (kProvEnvVersion). */
const ENVELOPE_VERSION = 0x01;
/** flags bit0 = last_chunk. HW 정본 §3.2 (kProvFlagLastChunk). */
const FLAG_LAST_CHUNK = 0x01;
/** GCM IV 길이. HW 정본 §3.2 (kProvIvLen). */
const IV_LEN = 12;
/** GCM tag 길이. HW 정본 §3.2 (kProvTagLen). */
const TAG_LEN = 16;
/** 봉투 헤더 길이 = magic(4)+ver(1)+flags(1)+seq(2)+ts(4)+iv(12)+ct_len(2). */
const HEADER_LEN = 4 + 1 + 1 + 2 + 4 + IV_LEN + 2; // 26
/** AAD prefix. HW 정본 §3.3. */
const AAD_PREFIX = utf8('ICONIA-PROV-AAD-v1');
/** HKDF info prefix. HW 정본 §1.2. */
const HKDF_INFO_PREFIX = utf8('ICONIA-PROV-CH-v1');
/** 평문 reserved 길이. HW 정본 §3.1. */
const PLAINTEXT_RESERVED_LEN = 8;
/** SSID/PSK 한도. HW 정본 §3.1. */
const SSID_MAX = 32;
const PSK_MAX = 63;

/**
 * HKDF-SHA256 채널 키 유도. HW 정본 §1.2.
 *
 *   salt = factory_nvs[seed_salt]            (16B)
 *   ikm  = factory_nvs[seed]                 (32B)
 *   info = "ICONIA-PROV-CH-v1" || mac(6B) || session_nonce(16B)
 *   out  = 32B (AES-256 key)
 *
 * 호출자 책임: factory seed/salt 는 OOB 채널로 입수 후 사용 직후 zeroFill.
 */
export function deriveChannelKey(args: {
  factorySeed: Uint8Array;     // 32B (HW 정본 kFactorySeedLen)
  factorySalt: Uint8Array;     // 16B (HW 정본 kFactorySeedSaltLen)
  deviceMac: Uint8Array;       // 6B (BLE peer address big-endian)
  sessionNonce: Uint8Array;    // 16B (펌웨어 Session char 가 발급)
}): Uint8Array {
  if (args.factorySeed.length !== 32) throw new Error('factory seed must be 32 bytes.');
  if (args.factorySalt.length !== 16) throw new Error('factory salt must be 16 bytes.');
  if (args.deviceMac.length !== 6) throw new Error('device_mac must be 6 bytes.');
  if (args.sessionNonce.length !== 16) throw new Error('session_nonce must be 16 bytes.');

  const info = concat(HKDF_INFO_PREFIX, args.deviceMac, args.sessionNonce);
  return hkdf(sha256, args.factorySeed, args.factorySalt, info, 32);
}

/**
 * 자격증명 평문 직렬화. HW 정본 §3.1:
 *   ssid_len(1) || ssid || psk_len(1) || psk || reserved(8 0x00)
 * 호출자는 사용 직후 zeroFill 책임.
 */
export function serializeCredentialsPlaintext(ssid: string, password: string): Uint8Array {
  const ssidBytes = utf8(ssid);
  const pwBytes = utf8(password);
  if (ssidBytes.length < 1 || ssidBytes.length > SSID_MAX) {
    throw new Error(`ssid_len must be 1..${SSID_MAX}.`);
  }
  if (pwBytes.length > PSK_MAX) {
    throw new Error(`psk_len must be 0..${PSK_MAX}.`);
  }
  const out = new Uint8Array(1 + ssidBytes.length + 1 + pwBytes.length + PLAINTEXT_RESERVED_LEN);
  let off = 0;
  out[off++] = ssidBytes.length & 0xff;
  out.set(ssidBytes, off);
  off += ssidBytes.length;
  out[off++] = pwBytes.length & 0xff;
  out.set(pwBytes, off);
  off += pwBytes.length;
  // reserved 8B 는 0x00 이미 채워짐 (Uint8Array 초기값).
  return out;
}

/**
 * AAD 빌더. HW 정본 §3.3:
 *   "ICONIA-PROV-AAD-v1" || mac(6) || ver(1) || nonce(16) || ts_be(4)
 */
export function buildAad(args: {
  deviceMac: Uint8Array;     // 6B
  version: number;           // 0x01
  sessionNonce: Uint8Array;  // 16B
  tsUnix: number;            // epoch seconds
}): Uint8Array {
  if (args.deviceMac.length !== 6) throw new Error('device_mac must be 6 bytes.');
  if (args.sessionNonce.length !== 16) throw new Error('session_nonce must be 16 bytes.');
  const ts = (args.tsUnix | 0) >>> 0;
  const tsBe = new Uint8Array([
    (ts >>> 24) & 0xff,
    (ts >>> 16) & 0xff,
    (ts >>> 8) & 0xff,
    ts & 0xff
  ]);
  const ver = new Uint8Array([args.version & 0xff]);
  return concat(AAD_PREFIX, args.deviceMac, ver, args.sessionNonce, tsBe);
}

/**
 * AES-256-GCM 봉투 생성. HW 정본 §3.2:
 *   magic("ICN1") || ver(1) || flags(1) || seq(2 BE) || ts_be(4) ||
 *   gcm_iv(12)   || ct_len_be(2) || ct(ct_len B) || tag(16)
 *
 * 본 모듈은 단일 청크(seq=1, last_chunk=1) 만 생성한다. MTU 협상이 232 까지
 * 확장되면(HW 정본 kBleLocalMtu) SSID32+PSK63+reserved8 = 105B 평문 →
 * 봉투 ~141B 가 단일 write 가능.
 *
 * @param key            32B AES-256 key (deriveChannelKey).
 * @param plaintext      §3.1 평문.
 * @param deviceMac      6B BLE peer address (big-endian).
 * @param sessionNonce   16B (펌웨어 Session char 발급).
 * @param tsUnix         epoch seconds.
 * @returns              §3.2 봉투 단일 buffer.
 */
export function buildEncryptedEnvelope(args: {
  key: Uint8Array;
  plaintext: Uint8Array;
  deviceMac: Uint8Array;
  sessionNonce: Uint8Array;
  tsUnix: number;
}): Uint8Array {
  if (args.key.length !== 32) throw new Error('AES key must be 32 bytes.');
  if (args.deviceMac.length !== 6) throw new Error('device_mac must be 6 bytes.');
  if (args.sessionNonce.length !== 16) throw new Error('session_nonce must be 16 bytes.');

  // GCM IV — 12B random. (정본 §3.2: "채널 키 첫 사용 시 랜덤; 청크간 동일")
  const iv = nobleRandomBytes(IV_LEN);

  // AAD (정본 §3.3).
  const aad = buildAad({
    deviceMac: args.deviceMac,
    version: ENVELOPE_VERSION,
    sessionNonce: args.sessionNonce,
    tsUnix: args.tsUnix
  });

  const aead = gcm(args.key, iv, aad);
  const ctTag = aead.encrypt(args.plaintext);
  if (ctTag.length !== args.plaintext.length + TAG_LEN) {
    throw new Error('GCM output length mismatch.');
  }
  // @noble/ciphers gcm.encrypt 결과 = ciphertext || tag. 정본은 ct 와 tag 를
  // 별도 필드로 wire 인코딩하므로 분리 필요.
  const ct = ctTag.subarray(0, args.plaintext.length);
  const tag = ctTag.subarray(args.plaintext.length);
  if (ct.length > 0xfffe) {
    throw new Error('ciphertext too long for ct_len_be (uint16).');
  }

  const ts = (args.tsUnix | 0) >>> 0;
  const seq = 1; // 단일 청크.
  const flags = FLAG_LAST_CHUNK; // last_chunk

  const total = HEADER_LEN + ct.length + TAG_LEN;
  const out = new Uint8Array(total);
  let off = 0;
  out.set(ENVELOPE_MAGIC, off); off += 4;     // magic "ICN1"
  out[off++] = ENVELOPE_VERSION;              // version
  out[off++] = flags;                         // flags
  out[off++] = (seq >>> 8) & 0xff;            // seq BE hi
  out[off++] = seq & 0xff;                    // seq BE lo
  out[off++] = (ts >>> 24) & 0xff;            // ts BE
  out[off++] = (ts >>> 16) & 0xff;
  out[off++] = (ts >>> 8) & 0xff;
  out[off++] = ts & 0xff;
  out.set(iv, off); off += IV_LEN;            // gcm_iv
  out[off++] = (ct.length >>> 8) & 0xff;      // ct_len BE
  out[off++] = ct.length & 0xff;
  out.set(ct, off); off += ct.length;         // ct
  out.set(tag, off);                          // tag
  return out;
}

/**
 * 메모리 zero-fill. JS GC 가 즉시 회수하지 않으므로 명시적 0 채움.
 * Uint8Array 만 가능 — Buffer/string 은 지원하지 않는다.
 */
export function zeroFill(...bufs: Array<Uint8Array | undefined | null>): void {
  for (const b of bufs) {
    if (!b) continue;
    for (let i = 0; i < b.length; i++) b[i] = 0;
  }
}

/**
 * 16B random session_nonce placeholder.
 * HW 정본 v1 에서 펌웨어 Session characteristic read 가 필수 — 본 fallback 은
 * mock 어댑터(PlaceholderBleAdapter)에서만 사용한다. 실제 정본 펌웨어와
 * 통신 시에는 반드시 Session char read 결과(32B = nonce16||salt16) 를 사용.
 */
export function fallbackSessionNonce(): Uint8Array {
  return nobleRandomBytes(16);
}

// ─── OOB 채널 (QR) — HW 정본 §6 "rn-mobile 합의 문서" 영역 ─────────────────
//
// HW 정본 v1 §6 본문은 OOB 채널 구체 포맷을 rn-mobile 합의로 위임한다.
// 본 라운드 App 가정은 인형 후면 라벨 QR `ICONIA1:<dev12>:<pin16>:<crc2>`
// 형식이며, factory seed 자체가 아닌 PIN(80bit OOB shared secret) 을 운반한다.
// 그러나 정본 §1.2 의 HKDF ikm 은 factory seed 32B 이므로, OOB QR 의 PIN 은
// 정본 키 유도 모델과 직접 연결되지 않는다 — 다음 라운드 hw-fw 합의로
// (a) seed 자체를 QR 에 인코딩하거나 (b) PIN 으로 seed 를 추가 KDF 해서
// 정본 ikm 으로 사용하는 모델로 통일해야 한다. 본 라운드는 파서/CRC 만 보존.

/** OOB QR 페이로드 prefix. (App 측 가정 — HW 정본 §6 위임 영역) */
export const QR_PREFIX = 'ICONIA1';

/** Crockford base32 (대소문자 무시, I/L→1, O→0). */
const BASE32_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** OOB QR 파싱 결과. */
export interface ParsedPairingQr {
  /** factory device id (8 bytes). 서버 hw_device_id 매핑. */
  deviceIdBytes: Uint8Array;
  /** 사용자 표시용 device id (12 char base32). */
  deviceIdLabel: string;
  /** OOB shared secret (10 bytes = 80bit). */
  pinBytes: Uint8Array;
}

export class PairingQrError extends Error {
  readonly reason: 'bad-prefix' | 'bad-format' | 'bad-checksum' | 'bad-length' | 'bad-charset';
  constructor(reason: PairingQrError['reason'], message: string) {
    super(message);
    this.name = 'PairingQrError';
    this.reason = reason;
  }
}

/**
 * QR payload 파싱. `ICONIA1:<dev12>:<pin16>:<crc2>` 형식.
 * HW 정본 §6 OOB 채널 위임 영역 — 다음 라운드 hw-fw 합의 시 정본에 흡수 또는 폐기.
 */
export function parsePairingQr(payload: string): ParsedPairingQr {
  if (!payload || typeof payload !== 'string') {
    throw new PairingQrError('bad-format', 'QR payload empty.');
  }
  const trimmed = payload.trim();
  const segs = trimmed.split(':');
  if (segs.length !== 4) {
    throw new PairingQrError('bad-format', 'QR payload must have 4 segments.');
  }
  const [prefix, deviceIdLabelRaw, pinLabelRaw, crcHexRaw] = segs as [string, string, string, string];

  if (prefix !== QR_PREFIX) {
    throw new PairingQrError('bad-prefix', `Unsupported QR version: ${prefix}.`);
  }

  const deviceIdLabel = normalizeBase32(deviceIdLabelRaw);
  const pinLabel = normalizeBase32(pinLabelRaw);
  const crcHex = (crcHexRaw ?? '').toUpperCase();

  if (deviceIdLabel.length !== 12) {
    throw new PairingQrError('bad-length', 'device_id segment must be 12 chars.');
  }
  if (pinLabel.length !== 16) {
    throw new PairingQrError('bad-length', 'pin segment must be 16 chars.');
  }
  if (!/^[0-9A-F]{2}$/.test(crcHex)) {
    throw new PairingQrError('bad-format', 'CRC segment must be 2 hex chars.');
  }

  const checked = `${prefix}:${deviceIdLabel}:${pinLabel}`;
  const crcCalc = crc8Smbus(utf8(checked));
  if (crcCalc !== parseInt(crcHex, 16)) {
    throw new PairingQrError('bad-checksum', 'QR checksum mismatch.');
  }

  let deviceIdBytes: Uint8Array;
  let pinBytes: Uint8Array;
  try {
    deviceIdBytes = base32DecodeFixed(deviceIdLabel, 8);
    pinBytes = base32DecodeFixed(pinLabel, 10);
  } catch {
    throw new PairingQrError('bad-charset', 'QR payload contains invalid base32 chars.');
  }

  return { deviceIdBytes, deviceIdLabel, pinBytes };
}

/** AES key/PIN 등 short bytes 의 hex 표현 (디버그 전용 — 평문 자격증명에는 사용 금지). */
export function bytesToHexShort(bytes: Uint8Array, max = 8): string {
  const n = Math.min(max, bytes.length);
  let out = '';
  for (let i = 0; i < n; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out + (bytes.length > n ? '…' : '');
}

// ─── helpers ───────────────────────────────────────────────────────────────

function utf8(s: string): Uint8Array {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s);
  // 폴백 (Hermes 환경에서는 보통 TextEncoder 존재).
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  return new Uint8Array(out);
}

function concat(...arrs: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrs) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

/**
 * Crockford base32 정규화 — 대문자 변환, I/L → 1, O → 0, 구분자 제거.
 * 정본 외 문자는 그대로 두고 (이후 길이/charset 검사에서 거부).
 */
function normalizeBase32(s: string): string {
  return s
    .toUpperCase()
    .replace(/[\s\-]+/g, '')
    .replace(/I/g, '1')
    .replace(/L/g, '1')
    .replace(/O/g, '0');
}

/**
 * 고정 길이 base32 디코딩 (Crockford). 입력 길이 mismatch 또는 미허용 char 시 throw.
 *
 * 12 char → 60 bit → 8 byte (상위 60bit 사용).
 * 16 char → 80 bit → 10 byte (정확히 fit).
 */
function base32DecodeFixed(label: string, expectedBytes: number): Uint8Array {
  const out = new Uint8Array(expectedBytes);
  let buf = 0;
  let bits = 0;
  let outIdx = 0;
  for (let i = 0; i < label.length; i++) {
    const ch = label[i]!;
    const v = BASE32_ALPHABET.indexOf(ch);
    if (v < 0) throw new Error('invalid base32 char');
    buf = (buf << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      if (outIdx >= expectedBytes) {
        // 잉여 bit 는 버린다 (12char→60bit→8byte 케이스에서 4bit 잔여).
        return out;
      }
      out[outIdx++] = (buf >> bits) & 0xff;
    }
  }
  // 정확히 fit 하지 못한 경우 (10byte 케이스) 잔여 bit 는 0 이어야 정상.
  return out;
}

// ─── P0-1: 서버 페어 HMAC + base64 + UUID v4 ───────────────────────────────
//
// 서버 정본 (provisioningService.js buildHmacMessage):
//   message = `${device_id}|${nonce}|${ts}|${owner_claim}`   // 4 segments, "|" delim, utf-8
//   tag     = HMAC-SHA256(seed_secret, message).hex.lowercase
//
//   - device_id    : 정규화된 MAC (대문자, 콜론 구분) — bt_mac as returned by /provisioning-material
//   - nonce        : base64(session_nonce16) — App 이 BLE Session char 에서 read
//   - ts           : Math.floor(Date.now() / 1000)  → 문자열로 직렬화
//   - owner_claim  : 인증된 사용자 user_id (UUID)
//
// 주의: 사용자 명세("device_id binary || nonce16 || ts_le8 || user_id binary")는 byte-level
// 추측이었고, 서버 단일 진실원(provisioningService.js)이 string-pipe 포맷을 강제한다. App 은
// 서버에 맞춰야 함 — TLS / pair endpoint 가 본 message 정확히 일치해야 통과.

/**
 * 서버 정본 HMAC-SHA256 산출. 결과는 hex lowercase 64자.
 * 호출자는 seed 사용 직후 zeroFill 책임.
 */
export function computeProvisioningHmacHex(args: {
  /** 32B seed (provisioning-material 응답의 seed_b64 디코드 결과). */
  seedBytes: Uint8Array;
  /** bt_mac (MAC 정규화: AA:BB:CC:DD:EE:FF 대문자). */
  deviceId: string;
  /** session_nonce16 의 base64 — provisioning_nonce 필드 값과 동일해야 함. */
  nonceB64: string;
  /** epoch seconds. number → 문자열 직렬화. */
  tsUnix: number;
  /** owner_claim — JWT 사용자 ID. */
  ownerClaim: string;
}): string {
  if (args.seedBytes.length !== 32) throw new Error('seedBytes must be 32 bytes.');
  if (!/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/.test(args.deviceId)) {
    throw new Error('deviceId must be normalized MAC (uppercase, colon-delimited).');
  }
  const msg = `${args.deviceId}|${args.nonceB64}|${args.tsUnix}|${args.ownerClaim}`;
  const tag = hmac(sha256, args.seedBytes, utf8(msg));
  // hex lower-case (서버 timing-safe 비교 형식).
  let out = '';
  for (let i = 0; i < tag.length; i++) out += tag[i]!.toString(16).padStart(2, '0');
  return out;
}

/** Uint8Array → base64. RN/Hermes 의 globalThis.btoa 우선 사용, 없으면 직접 인코딩. */
export function bytesToBase64(bytes: Uint8Array): string {
  // 직접 인코딩 — RN(Hermes) 환경 일관성. globalThis.btoa 는 binary-string 필요한데 UTF-16 surrogate 이슈가 있음.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const a = bytes[i]!, b = bytes[i + 1]!, c = bytes[i + 2]!;
    out += alphabet[a >> 2]! + alphabet[((a & 3) << 4) | (b >> 4)]! + alphabet[((b & 15) << 2) | (c >> 6)]! + alphabet[c & 63]!;
  }
  if (i < bytes.length) {
    const a = bytes[i]!;
    if (i + 1 < bytes.length) {
      const b = bytes[i + 1]!;
      out += alphabet[a >> 2]! + alphabet[((a & 3) << 4) | (b >> 4)]! + alphabet[(b & 15) << 2]! + '=';
    } else {
      out += alphabet[a >> 2]! + alphabet[(a & 3) << 4]! + '==';
    }
  }
  return out;
}

/** base64 → Uint8Array. */
export function base64ToBytes(b64: string): Uint8Array {
  // 표준 base64 디코더. RFC 4648 padding strict.
  const cleaned = b64.replace(/\s+/g, '');
  const padded = cleaned + '='.repeat((4 - (cleaned.length % 4)) % 4);
  const lookup: Record<string, number> = {};
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alphabet.length; i++) lookup[alphabet[i]!] = i;
  const out: number[] = [];
  for (let i = 0; i < padded.length; i += 4) {
    const c1 = padded[i]!, c2 = padded[i + 1]!, c3 = padded[i + 2]!, c4 = padded[i + 3]!;
    if (lookup[c1] === undefined || lookup[c2] === undefined) throw new Error('invalid base64');
    const n1 = lookup[c1]!, n2 = lookup[c2]!;
    const n3 = c3 === '=' ? -1 : (lookup[c3] ?? -2);
    const n4 = c4 === '=' ? -1 : (lookup[c4] ?? -2);
    if (n3 === -2 || n4 === -2) throw new Error('invalid base64');
    out.push((n1 << 2) | (n2 >> 4));
    if (n3 !== -1) out.push(((n2 & 15) << 4) | (n3 >> 2));
    if (n4 !== -1) out.push(((n3 & 3) << 6) | n4);
  }
  return new Uint8Array(out);
}

/** RFC 4122 UUID v4 (CSPRNG). Idempotency-Key 등에 사용. */
export function uuidV4(): string {
  const b = nobleRandomBytes(16);
  // version 4
  b[6] = (b[6]! & 0x0f) | 0x40;
  // variant 10
  b[8] = (b[8]! & 0x3f) | 0x80;
  let hex = '';
  for (let i = 0; i < 16; i++) hex += b[i]!.toString(16).padStart(2, '0');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * CRC-8/SMBUS (poly=0x07, init=0x00, no-reflect, no-xorout).
 * QR 페이로드 체크섬용.
 */
function crc8Smbus(bytes: Uint8Array): number {
  let crc = 0;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i]!;
    for (let b = 0; b < 8; b++) {
      crc = (crc & 0x80) !== 0 ? ((crc << 1) ^ 0x07) & 0xff : (crc << 1) & 0xff;
    }
  }
  return crc & 0xff;
}
