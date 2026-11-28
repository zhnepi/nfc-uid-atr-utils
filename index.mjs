/**
 * Zero-dependency NFC/RFID UID & ISO 7816 ATR utility functions.
 * Interactive web versions & hardware compatibility matrix:
 * - https://elvantic.com/en/nfc-uid-converter/
 * - https://elvantic.com/en/smart-card-atr-parser/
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
