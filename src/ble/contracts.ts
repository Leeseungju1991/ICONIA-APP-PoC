// BLE GATT 계약 (App ↔ Firmware 정본) — Secure Provisioning v1
//
// !! 본 라운드(보안 강화 라운드)에서 평문 자격증명 GATT Write 경로는 완전 제거됨.
// !! SSID/Password 는 더 이상 별도 평문 char 로 전달되지 않으며, AES-256-GCM 봉투
//    단일 write 로만 전달된다. 본딩(EncryptionRequired) 미완료 채널에서는
//    OS 레벨에서 write/read 가 거부된다.
//
// 본 파일은 펌웨어 (`HW/ICONIA Firmware/iconia_config.h` secure-mode 분기) 와
// 1:1 정합성을 가져야 한다. 변경은 hw-fw 합의 후에만 허용한다.
//
// HW 정본 (security_handshake.md §1~§9):
//   - 광고명 prefix `ICONIA-XXXX` (XXXX = MAC 하위 4자리).
//   - SERVICE_UUID 변경 없음 (기존 서비스 트리 안에서 char 만 secure 로 교체).
//   - CHAR_SESSION    (read, ENC_MITM)  : 펌웨어 → 앱 32B = session_nonce(16) || factory_salt(16). §1.2/§2.2.
//   - CHAR_CRED_ENC   (write_nr, ENC)   : 앱 → 펌웨어 AES-256-GCM 봉투 (청크 가능). §3.
//   - CHAR_CAPABILITY (read)            : 32B 메타 ("ICONIA-V1" + seed_ver). 비밀 미포함.
//   - CHAR_STATUS     (notify+read, ENC): ASCII "0xNN:label" 진행/종결 상태. §8.
//   - 2분 광고 타임아웃, NVS 저장 동작 보존.
//   - (HW 정본 v1 에 등록 클레임 BLE char 는 없다 — 서버 HMAC 모델 §12.3.)
//
// 펌웨어 동작 요약 (HW 정본):
//   1. BLE 광고 → App 연결 → 본딩(SC + MITM). 본딩 미완료 시 secure char 접근 시 OS 가 거부.
//   2. 본딩 완료 후 펌웨어는 CHAR_SESSION 32B (nonce16 || factory_salt16) 를 read 노출.
//   3. 앱은 OOB seed(§6.1 서버 1회용 발급) + CHAR_SESSION 의 salt/nonce 로 HKDF-SHA256
//      → AES-256 key 유도 → AES-GCM 봉투 작성 → CHAR_CRED_ENC 에 write_nr.
//   4. 펌웨어는 봉투 복호 → SSID/PW 추출 → Wi-Fi 시도 → CHAR_STATUS 로 진행/종결 상태 notify.
//   5. provisioning_success 후 서버 디바이스 등록은 BLE 가 아닌 서버 HMAC 모델
//      (§12 — device_id|nonce|ts|owner_claim HMAC, 앱이 산출 후 /devices/pair 첨부).
//   6. 본딩/검증 실패 누적 시 펌웨어는 점진 백오프(1/4/16/60/60s) + 12h hard lockout(0xFE).

// CONTRACT(hw-fw): 광고명 prefix. 펌웨어 광고 setName() 과 일치해야 함.
// Source: HW/ICONIA Firmware/iconia_app.cpp (bleDeviceName())
export const ADVERTISE_NAME_PREFIX = 'ICONIA-';

// CONTRACT(hw-fw): Service UUID. 본 라운드에서 변경 없음.
// Source: HW/ICONIA Firmware/iconia_config.h:231 (kBleServiceUuid)
export const SERVICE_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e0';

// CONTRACT(hw-fw): 진행 상태 notify char. notify+read, EncryptionRequired.
// HW 정본 §2.2 (kBleStatusCharUuidV1).
// payload: ASCII `"0x{NN}:{label}"` 형식. STATUS_CODE 참조.
export const CHAR_STATUS_NOTIFY_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e3';

// CONTRACT(hw-fw): Capability char. read only.
// HW 정본 §2.2 (kBleCapabilityCharUuid). 32B 메타.
export const CHAR_CAPABILITY_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e5';

// CONTRACT(hw-fw): Secure session char. read only, EncryptionRequired.
// HW 정본 §2.2 (kBleSessionCharUuid). 32B = session_nonce(16B) || salt(16B).
// 본딩 직후 앱이 단일 read 로 회수 → HKDF salt + nonce 로 channel key 유도.
export const CHAR_SESSION_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e6';

// CONTRACT(hw-fw): 자격증명 AES-GCM 봉투 char. write only, EncryptionRequired.
// HW 정본 §2.2/§3 (kBleCredentialCharUuid).
// payload: magic(4="ICN1") ‖ version(1) ‖ flags(1) ‖ seq(2 BE) ‖ ts_be(4) ‖
//          gcm_iv(12) ‖ ct_len_be(2) ‖ ciphertext ‖ tag(16).  ≤240B per write,
//          청크 가능 (last_chunk = flags.bit0).
export const CHAR_CRED_ENC_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e7';

// 등록 클레임 char (CHAR_CLAIM_UUID) 는 HW 정본 v1 에 정의되어 있지 않다 — app
// 측 사전 가정이었음. 본 라운드에서 제거. pair 토큰은 status notify
// "0x00:success" 직후 별도 SERVER HMAC 모델 (Server/docs/security_handshake_server.md
// — device_id|nonce|ts|owner_claim HMAC) 로 처리 — BLE 채널이 아니다.
// HW 정본 §12.3 + §6 미해결 목록 참조 (App 측 plumbing 은 §6.6 backlog).

// CONTRACT(hw-fw): Preview3 추가 characteristic (iconia_config.h §438~445).
//
//   CHAR_PIN_DISPLAY_UUID (read, ENC) — 광고 세션 중 APP 이 읽어 사용자 화면에
//     표시할 6자리 숫자 PIN. 세션 종료 시 펌웨어가 0-fill.
//     HW 정본: kBlePinDisplayCharUuid (0x...e8).
//
//   CHAR_RESET_UUID (write only, ENC) — 1바이트 0x01 write → Wi-Fi 자격증명
//     NVS erase + BLE 광고 재시작. 본딩 세션에서만 허용.
//     HW 정본: kBleResetCharUuid (0x...e9).
//
//   두 char 모두 Preview3(출시 빌드) 에서만 활성화. Preview1/2 에서는 GATT 에
//   등록되지 않으므로 APP 이 read/write 시도 시 GATT_REQ_NOT_SUPPORTED 반환.
//   이 상수는 플로우 구현 준비용 — 실제 App 화면 plumbing 은 Preview3 타겟 별도 PR.
export const CHAR_PIN_DISPLAY_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e8';
export const CHAR_RESET_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e9';

/** CHAR_PIN_DISPLAY_UUID 에서 읽은 PIN 자릿수 (HW 정본: kBleProvisioningPinLen = 6). */
export const BLE_PROVISIONING_PIN_LEN = 6;

// ─── Legacy 평문 GATT 호환 (HW 정본 §2.2 deprecated, §9 hard cut-over) ─────
//
// HW 정본 §2.2 — 다음 두 char 는 secure-mode 빌드에서 GATT 에 등록조차 되지
// 않는다. 본 상수는 App 측 legacy 빌드 호환용으로만 보존되며, secure 빌드
// 펌웨어와 통신 시 GATT_REQ_NOT_SUPPORTED 가 반환된다 (정본 §2.2 마지막 박스).
//
// 다음 라운드 rn-mobile 합의: provisioning.ts 가 secure CHAR_CRED_ENC_UUID
// 단일 봉투 write 모델로 전환되면 본 두 export 는 제거.
/** @deprecated HW 정본 §2.2 — secure-mode 펌웨어에서 GATT 미등록. */
export const CHAR_SSID_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e1';
/** @deprecated HW 정본 §2.2 — secure-mode 펌웨어에서 GATT 미등록. */
export const CHAR_PASSWORD_UUID = '48f1f79e-817d-4105-a96f-4e2d2d6031e2';

// CONTRACT(hw-fw): 광고 종료 타임아웃. 펌웨어 kProvisioningTimeoutMs 와 동일.
// Source: HW/ICONIA Firmware/iconia_config.h:207 (kProvisioningTimeoutMs)
export const PROVISIONING_TIMEOUT_MS = 120_000;

// CONTRACT(hw-fw): MTU 협상 목표 값. 봉투(헤더+nonce+ciphertext+tag) 가 한 번에
// 들어가야 하므로 단일 PDU 송신을 목표로 협상.
// HW 정본 `iconia_config.h::kBleLocalMtu = 232` 와 정합 (security_handshake.md §2.4).
// 247 은 일부 Android 스택에서 협상 실패 사례가 있어 펌웨어 측 local cap 을 232 로
// 낮춘 정본을 따른다. ATT payload = 232 − 3 = 229B 로 봉투 최대(≈145B) 가 단일 PDU 에
// 안전하게 들어간다. 협상 실패 시에도 envelope chunk 분할(seq 1..N, last_chunk flag)
// 로 동작 보장 — fallback 경로는 그대로 유지.
export const MTU_TARGET = 232;
export const MTU_DEFAULT = 23;

// CONTRACT(hw-fw): SSID/Password 최대 길이 (WPA2 표준).
export const SSID_MAX_BYTES = 32;
export const PASSWORD_MAX_BYTES = 63;

// CONTRACT(hw-fw): 봉투 헤더 / nonce / GCM tag 길이 (handshake.ts 와 정합).
export const ENV_HEADER_BYTES = 1; // ver
export const ENV_NONCE_BYTES = 12;
export const ENV_TAG_BYTES = 16;

/**
 * 봉투 version legacy fallback 표시용. 실제 봉투 version 은 handshake.ts 의
 * ENVELOPE_VERSION (0x01) 이며, 본 상수는 호환 export 용 placeholder.
 * (provisioning.ts 가 import 만 하고 실제 값으로 사용하진 않는다.)
 */
export const ENVELOPE_VERSION_LEGACY_FALLBACK = 0x01;

// CONTRACT(hw-fw): brute-force 백오프 정책. 펌웨어가 'backoff' notify 발화 시
// 앱은 30초 카운트다운 + "QR 다시 스캔" 안내.
export const BACKOFF_DURATION_MS = 30_000;
export const BACKOFF_AFTER_FAILURES = 5;

// CONTRACT(hw-fw): HW 정본 §8 — Status characteristic notify payload.
// 형식: ASCII `"0x{NN}:{label}"` (펌웨어 iconia_protocol.h kProvStatus* 와 동일).
// 본 상수는 하드웨어 wire format 그대로의 문자열을 보관한다. 비교/매핑은
// `parseStatusLine` 만 사용하고 raw 문자열 비교는 금지.
//
// HW 정본 §8 (v1.2) 코드 — 0x00, 0x01..0x0A(핸드셰이크 검증), 0x20..0x25(Wi-Fi 단계),
// 0xFB(session_expired), 0xFE(locked_out), 0xFF(timeout) + legacy 빌드 호환 alias.
// 진행률 정보 코드 0x10..0x17 은 parseStatusLine 으로 일반 처리(별도 상수 불필요).
// legacy alias 는 secure-mode 펌웨어에서는 절대 도달하지 않는다 — App
// provisioning.ts 가 secure 봉투 모델로 전환되면 모두 제거.
export const STATUS_CODE = {
  // ── HW 정본 §8 — 0x00, 0x01..0x0A 핸드셰이크 단계 ───────────────
  /** 0x00 — 자격증명 검증 + Wi-Fi 연결 성공. (HW 정본 §8) */
  PROVISIONING_SUCCESS: '0x00:success',
  /** 0x01 — 본딩 안 된 클라이언트가 secure char write 시도. */
  NOT_BONDED: '0x01:not_bonded',
  /** 0x02 — 봉투 magic/version 불일치. */
  BAD_MAGIC: '0x02:bad_magic',
  /** 0x03 — seq 단조성 위반/누적 길이 초과. */
  BAD_SEQ: '0x03:bad_seq',
  /** 0x04 — last_chunk 30s 내 미수신. */
  CHUNK_TIMEOUT: '0x04:chunk_timeout',
  /** 0x05 — ts_unix 가 ±10분 윈도우 초과. */
  TS_WINDOW: '0x05:ts_window',
  /** 0x06 — (session_nonce, ts) 쌍이 RTC slow-mem replay cache 에 존재. */
  REPLAY: '0x06:replay',
  /** 0x07 — AES-GCM 인증 실패 (key 또는 AAD 또는 ct 변조). */
  AEAD_FAIL: '0x07:aead_fail',
  /** 0x08 — ssid_len/psk_len 형식 위반. */
  BAD_PLAINTEXT: '0x08:bad_plaintext',
  /** 0x09 — Wi-Fi 비밀번호 인증 실패. (HW 정본 §8 deprecated alias — 0x23 권장) */
  WIFI_AUTH_FAIL: '0x09:wifi_auth_fail',
  /** 0x0A — Wi-Fi AP 발견 실패. (HW 정본 §8 deprecated alias — 0x22 권장) */
  WIFI_NO_AP: '0x0A:wifi_no_ap',

  // ── HW 정본 §8 v1.2 — Wi-Fi 단계 실패 세분화 (0x20..0x2F) ───────
  /** 0x20 — OOB seed 채널 QR 형식 오류. */
  BAD_QR_FORMAT: '0x20:bad_qr_format',
  /** 0x21 — 6자리 PIN 또는 OOB pairing 코드 불일치. */
  PIN_MISMATCH: '0x21:pin_mismatch',
  /** 0x22 — 입력된 SSID 가 주변에 없음. (0x0A 정본 대체) */
  SSID_NOT_FOUND: '0x22:ssid_not_found',
  /** 0x23 — Wi-Fi 비밀번호 불일치. (0x09 정본 대체) */
  WIFI_AUTH_FAIL_V2: '0x23:wifi_auth_fail',
  /** 0x24 — 라우터 응답 지연/링크 약함 (자동 재시도 권장). */
  WIFI_TIMEOUT: '0x24:wifi_timeout',
  /** 0x25 — Wi-Fi 는 연결됐으나 DNS/외부 도달 실패. */
  WIFI_NO_INTERNET: '0x25:wifi_no_internet',

  /** 0xFB — 본딩 후 60s 내 credential 미수신 (사용자 입력 지연). (HW 정본 §8 v1.2) */
  SESSION_EXPIRED: '0xFB:session_expired',
  /** 0xFE — 12h hard cap 도달, 라디오 강제 종료. (HW 정본 §5.2) */
  LOCKED_OUT: '0xFE:locked_out',
  /** 0xFF — 2분 광고 윈도우 만료. */
  TIMEOUT: '0xFF:timeout',

  // ── Legacy 평문 빌드 호환 alias (HW 정본 §9 hard cut-over 후 제거 예정) ──
  /** @deprecated 평문 ASCII 진행 status. secure-mode 미정의. */
  ADVERTISING: 'advertising',
  /** @deprecated 평문 ASCII 진행 status. */
  CONNECTED: 'connected',
  /** @deprecated 평문 ASCII 진행 status. secure 모델은 별도 진행 단계 없음. */
  WIFI_CONNECTING: 'wifi_connecting',
  /** @deprecated → `WIFI_AUTH_FAIL` (0x09) 또는 `WIFI_NO_AP` (0x0A). */
  WIFI_FAILED: 'wifi_failed',
  /** @deprecated NVS 저장 실패는 정본 §4 9단계에 미정의 — 펌웨어가 보고하지 않음. */
  NVS_SAVE_FAILED: 'nvs_save_failed',
  /** @deprecated → `BAD_PLAINTEXT` (0x08). */
  INVALID_CREDENTIALS: 'invalid_credentials',
  /** @deprecated → `TS_WINDOW` (0x05) 또는 `REPLAY` (0x06). */
  NONCE_EXPIRED: 'nonce_expired',
  /** @deprecated → `AEAD_FAIL` (0x07). */
  BAD_ENVELOPE: 'bad_envelope',
  /** @deprecated → `LOCKED_OUT` (0xFE). 정본은 12h cap 만 정의, 30s 백오프는 펌웨어 내부. */
  BACKOFF: 'backoff'
} as const;

export type StatusCode = (typeof STATUS_CODE)[keyof typeof STATUS_CODE];

/**
 * 펌웨어가 status notify 로 보낸 ASCII 한 줄을 hex code 와 label 로 분해.
 * `"0x07:aead_fail"` → `{ codeHex: 0x07, label: "aead_fail" }`.
 * 형식 위반 시 null.
 */
export function parseStatusLine(raw: string): { codeHex: number; label: string; did?: string } | null {
  // 펌웨어(v1.3+)는 모든 status 토큰에 `|did=<8hex>` 접미사를 붙인다
  // (예: `0x00:success|did=A1B2C3D4`). 접미사는 선택적으로 허용하고 did 를 캡처한다.
  const m = /^0x([0-9A-Fa-f]{2}):([a-z_]+)(?:\|did=([0-9A-Fa-f]{8}))?$/.exec(raw.trim());
  if (!m) return null;
  const result: { codeHex: number; label: string; did?: string } = {
    codeHex: parseInt(m[1]!, 16),
    label: m[2]!,
  };
  if (m[3]) result.did = m[3].toUpperCase();
  return result;
}

/**
 * 펌웨어가 보내는 status 문자열(`"0x{NN}:{label}"`) 을 사용자 카피로 매핑.
 * HW 정본 §8 (v1.2) 의 종결 코드(0x00..0x0A, 0x20..0x25, 0xFB, 0xFE, 0xFF)를 커버.
 * 진행률 코드 0x10..0x17 은 종결이 아니므로 상위 화면 진행 표시로만 처리.
 * (in-character 톤은 상위 화면에서 SOUL 별로 추가 가공.)
 */
export function describeStatus(status: string): string {
  const parsed = parseStatusLine(status);
  if (!parsed) {
    // raw 문자열 fallback (legacy ASCII status 도 한 단계 호환).
    return '알 수 없는 응답이 왔어요. 다시 시도해 주세요.';
  }
  switch (parsed.codeHex) {
    case 0x00:
      return '인형이 Wi-Fi 에 연결됐어요.';
    case 0x01:
      return '보안 페어링이 끝나지 않았어요. 인형을 다시 깨워서 처음부터 시도해 주세요.';
    case 0x02:
      return '봉투 형식이 맞지 않아요. 앱을 최신 버전으로 업데이트해 주세요.';
    case 0x03:
      return '봉투 전송 순서가 어긋났어요. 다시 시도해 주세요.';
    case 0x04:
      return '인형이 자격증명을 받기 전에 연결이 끊겼어요. 다시 시도해 주세요.';
    case 0x05:
      return '시간이 너무 어긋나요. 휴대폰 시계를 자동 동기화로 켠 뒤 다시 시도해 주세요.';
    case 0x06:
      return '같은 자격증명을 두 번 보냈어요. 인형을 다시 깨워서 시도해 주세요.';
    case 0x07:
      return '인형 인증에 실패했어요. 인형 후면 QR 을 다시 스캔해 주세요.';
    case 0x08:
      return '아이디나 비밀번호 형식이 맞지 않아요. 다시 입력해 주세요.';
    case 0x09:
      return 'Wi-Fi 비밀번호가 맞지 않아요. 다시 확인해 주세요.';
    case 0x0A:
    case 0x22:
      return 'Wi-Fi 가 보이지 않아요. 공유기 가까이서 다시 시도해 주세요.';
    case 0x20:
      return 'QR 인식이 잘 안 됐어요. 인형 후면 QR 을 다시 스캔해 주세요.';
    case 0x21:
      return 'PIN 또는 페어링 코드가 맞지 않아요. 다시 확인해 주세요.';
    case 0x23:
      return 'Wi-Fi 비밀번호가 맞지 않아요. 다시 확인해 주세요.';
    case 0x24:
      return 'Wi-Fi 연결이 너무 느려요. 공유기 가까이서 다시 시도해 주세요.';
    case 0x25:
      return 'Wi-Fi 는 됐는데 인터넷이 안 돼요. 공유기 인터넷 상태를 확인해 주세요.';
    case 0xFB:
      return '시간이 너무 오래 걸렸어요. 인형을 다시 깨워서 처음부터 시도해 주세요.';
    case 0xFE:
      return '인형이 12시간 잠금 모드에 들어갔어요. 그때까지 시도할 수 없어요.';
    case 0xFF:
      return '인형이 잠깐 졸았어요. 다시 깨워서 시도해 주세요.';
    default:
      return '알 수 없는 응답이 왔어요. 다시 시도해 주세요.';
  }
}

/**
 * 펌웨어 status 가 종결(성공/실패)인지 판정.
 * HW 정본 §8 의 13 코드 (`"0x{NN}:{label}"`) 와 legacy ASCII status 를 모두 인식.
 */
export function isTerminalStatus(status: string): boolean {
  const parsed = parseStatusLine(status);
  if (parsed) return true;
  // legacy ASCII fallback.
  return (
    status === STATUS_CODE.PROVISIONING_SUCCESS ||
    status === STATUS_CODE.WIFI_FAILED ||
    status === STATUS_CODE.NVS_SAVE_FAILED ||
    status === STATUS_CODE.INVALID_CREDENTIALS ||
    status === STATUS_CODE.TIMEOUT ||
    status === STATUS_CODE.NONCE_EXPIRED ||
    status === STATUS_CODE.BAD_ENVELOPE ||
    status === STATUS_CODE.BACKOFF ||
    status === STATUS_CODE.NOT_BONDED
  );
}

/** 종결 status 가 성공인지 판정. */
export function isSuccessStatus(status: string): boolean {
  const parsed = parseStatusLine(status);
  if (parsed) return parsed.codeHex === 0x00;
  return status === STATUS_CODE.PROVISIONING_SUCCESS;
}

/**
 * 12 시간 hard cap 잠금(`0xFE:locked_out`) 여부.
 *
 * 주의: legacy ASCII `STATUS_CODE.BACKOFF` 는 펌웨어 내부 30 초 짧은 백오프
 * 시그널이며 12 시간 강제 잠금이 아니다(정본 §F.5.2). 두 의미가 같은 카피로
 * 매핑되면 사용자가 30 초만 기다리면 되는 상황에 "12 시간 잠금" 안내를
 * 받게 되므로, 본 함수는 0xFE 코드만 lockedOut 으로 판정한다.
 */
export function isLockedOutStatus(status: string): boolean {
  const parsed = parseStatusLine(status);
  if (parsed) return parsed.codeHex === 0xFE;
  return false;
}

/**
 * legacy ASCII `'backoff'` 시그널 여부 — 30 초 짧은 백오프(non-terminal
 * 의미를 갖는다). isLockedOutStatus 와 분리.
 */
export function isShortBackoffStatus(status: string): boolean {
  return status === STATUS_CODE.BACKOFF;
}

/** 표시용 광고명에서 short id (XXXX) 추출. AS-prefix 도 인식. */
export function extractShortIdFromAdvertiseName(name: string | null | undefined): string | null {
  return parseAdvertiseName(name)?.shortId ?? null;
}

/**
 * HW Phase 3 (2026-05-21): 광고명 패턴 두 가지 지원.
 *   - 정상: `ICONIA-XXXX`   (XXXX = MAC 하위 4 hex)
 *   - AS 모드: `ICONIA-AS-XXXX` (펌웨어 iconia_as_handoff 가 완료 후 광고)
 *
 * `mode='as'` 인 디바이스는 사용자 UI 에서 "AS 교체 인형" 임을 명시해야 owner
 * 가 잘못 페어링하는 사고를 막을 수 있다 (Numeric Comparison 본딩 외 추가 UX 가드).
 */
export type ParsedAdvertiseName = {
  /**
   * MAC 하위 4 hex short id. 펌웨어가 고정 광고명 `"ICONIA-IOT"` 를 쓰는 빌드에서는
   * 광고명만으로 short id 를 알 수 없으므로 null (실 신원은 capability char / did-hash 로 확정).
   */
  shortId: string | null;
  mode: "normal" | "as";
};

export function parseAdvertiseName(name: string | null | undefined): ParsedAdvertiseName | null {
  if (!name) return null;
  if (!name.startsWith(ADVERTISE_NAME_PREFIX)) return null;
  const tail = name.slice(ADVERTISE_NAME_PREFIX.length);

  // 고정 광고명: "ICONIA-IOT" (펌웨어 setName() 정본). short id 미동봉 — 실 신원은
  // capability char / did-hash 로 확정한다. name-only prefix 매칭으로 충분.
  if (tail === "IOT") {
    return { shortId: null, mode: "normal" };
  }

  // AS 모드: tail = "AS-XXXX"
  if (tail.startsWith("AS-")) {
    const asTail = tail.slice(3);
    if (!/^[0-9A-F]{4}$/i.test(asTail)) return null;
    return { shortId: asTail.toUpperCase(), mode: "as" };
  }

  // 정상: tail = "XXXX"
  if (!/^[0-9A-F]{4}$/i.test(tail)) return null;
  return { shortId: tail.toUpperCase(), mode: "normal" };
}
