/**
 * Zero-dependency NFC/RFID UID, ISO 7816 ATR, and PC/SC APDU utility functions.
 * Interactive web versions & hardware compatibility matrix:
 * - https://elvantic.com/en/nfc-uid-converter/
 * - https://elvantic.com/en/smart-card-atr-parser/
 * - https://elvantic.com/en/pcsc-apdu-command-builder/
 */

export function normalizeHexBytes(input) {
  const clean = String(input ?? '').replace(/0x/gi, '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (!clean || clean.length % 2 !== 0) {
    throw new Error('Expected an even number of hexadecimal characters (e.g. 04A1B2C3).');
  }
  const bytes = [];
  for (let i = 0; i < clean.length; i += 2) {
    bytes.push(clean.slice(i, i + 2));
  }
  return bytes;
}

export function convertNfcUid(hexInput) {
  const bytes = normalizeHexBytes(hexInput);
  if (![4, 7, 10].includes(bytes.length)) {
    throw new Error(`Unsupported UID length (${bytes.length} bytes). Expected 4, 7, or 10 bytes.`);
  }
  const msbHex = bytes.join('');
  const lsbBytes = [...bytes].reverse();
  const lsbHex = lsbBytes.join('');

  // Standard 8H10D (first 4 bytes reversed -> 10-digit zero-padded decimal)
  const first4ReversedHex = bytes.slice(0, 4).reverse().join('');
  const dec8h10d = BigInt(`0x${first4ReversedHex}`).toString(10).padStart(10, '0');
  const dec8h10dDirect = BigInt(`0x${bytes.slice(0, 4).join('')}`).toString(10).padStart(10, '0');

  // 6H8D / Wiegand 26 facility + card number (bytes 1..3 reversed or last 3 bytes of 4B UID)
  const w26Bytes = bytes.slice(0, 3).reverse();
  const facilityCode = parseInt(w26Bytes[0], 16);
  const cardCode = parseInt(w26Bytes.slice(1).join(''), 16);
  const dec6h8d = parseInt(w26Bytes.join(''), 16).toString(10).padStart(8, '0');

  return {
    byteLength: bytes.length,
    msbHex,
    msbSpaced: bytes.join(' '),
    lsbHex,
    lsbSpaced: lsbBytes.join(' '),
    dec8h10d,
    dec8h10dDirect,
    dec6h8d,
    wiegand26: {
      facilityCode,
      cardCode,
      formatted: `${facilityCode},${cardCode.toString().padStart(5, '0')}`,
    },
  };
}

export function verifyAtrChecksum(atrHex) {
  const bytes = normalizeHexBytes(atrHex).map((b) => parseInt(b, 16));
  if (bytes.length < 2 || (bytes[0] !== 0x3b && bytes[0] !== 0x3f)) {
    return { valid: false, reason: 'Invalid TS initial character (expected 3B or 3F).' };
  }
  // T0 is bytes[1]; check if any protocol other than T=0 is indicated
  let idx = 1;
  let y = bytes[idx] >> 4;
  let hasNonZeroProtocol = false;
  while (y) {
    if (y & 0x01) idx++;
    if (y & 0x02) idx++;
    if (y & 0x04) idx++;
    if (y & 0x08) {
      idx++;
      const td = bytes[idx];
      if (td === undefined) return { valid: false, reason: 'Truncated interface bytes.' };
      if ((td & 0x0f) !== 0) hasNonZeroProtocol = true;
      y = td >> 4;
    } else {
      y = 0;
    }
  }
  if (!hasNonZeroProtocol) {
    return { valid: true, tckPresent: false };
  }
  let xor = 0;
  for (let i = 1; i < bytes.length; i++) xor ^= bytes[i];
  return {
    valid: xor === 0,
    tckPresent: true,
    expectedXorZero: xor,
  };
}

export const APDU_PRESETS = Object.freeze({
  get_uid: { cla: 'FF', ins: 'CA', p1: '00', p2: '00', le: '00', expectedSw: '9000' },
  ntag_read: { cla: 'FF', ins: 'B0', p1: '00', le: '10', expectedSw: '9000' },
  ntag_write: { cla: 'FF', ins: 'D6', p1: '00', lc: '04', expectedSw: '9000' },
  desfire_select: { cla: '90', ins: '5A', p1: '00', p2: '00', lc: '03', data: ['00', '00', '00'], le: '00', expectedSw: '9100' },
  iso15693_read: { cla: 'FF', ins: 'B0', p1: '00', le: '04', expectedSw: '9000' },
});

export function buildPcscApdu(options = {}) {
  const preset = options.preset || 'get_uid';
  const blockNum = Math.max(0, Math.min(255, Number.parseInt(String(options.block ?? 4), 10) || 0));
  const blockHex = blockNum.toString(16).toUpperCase().padStart(2, '0');
  let bytes;

  if (preset === 'get_uid') {
    bytes = ['FF', 'CA', '00', '00', '00'];
  } else if (preset === 'ntag_read') {
    bytes = ['FF', 'B0', '00', blockHex, '10'];
  } else if (preset === 'ntag_write') {
    const data = normalizeHexBytes(options.dataHex ?? '01020304');
    if (data.length !== 4) {
      throw new Error(`NTAG write requires exactly 4 bytes (got ${data.length}).`);
    }
    bytes = ['FF', 'D6', '00', blockHex, '04', ...data];
  } else if (preset === 'mifare_auth') {
    const key = normalizeHexBytes(options.keyHex ?? 'FFFFFFFFFFFF');
    if (key.length !== 6) {
      throw new Error(`MIFARE key requires exactly 6 bytes (got ${key.length}).`);
    }
    const keyType = options.keyType === 'B' ? '61' : '60';
    const slot = Number(options.keySlot) === 1 ? '01' : '00';
    return {
      preset,
      commands: [
        `FF 82 00 ${slot} 06 ${key.join(' ')}`,
        `FF 86 00 00 05 01 00 ${blockHex} ${keyType} ${slot}`,
      ],
      expectedSw: '9000',
    };
  } else if (preset === 'desfire_select') {
    bytes = ['90', '5A', '00', '00', '03', '00', '00', '00', '00'];
  } else if (preset === 'iso15693_read') {
    bytes = ['FF', 'B0', '00', blockHex, '04'];
  } else {
    throw new Error(`Unsupported APDU preset: ${preset}`);
  }

  return {
    preset,
    commands: [bytes.join(' ')],
    cla: bytes[0],
    ins: bytes[1],
    p1: bytes[2],
    p2: bytes[3],
    expectedSw: preset === 'desfire_select' ? '9100' : '9000',
  };
}
