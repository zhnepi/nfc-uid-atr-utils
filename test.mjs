import assert from 'node:assert/strict';
import { test } from 'node:test';
import { convertNfcUid, normalizeHexBytes, verifyAtrChecksum } from './index.mjs';

test('converts 4-byte and 7-byte NFC UIDs to 8H10D, reversed Hex and Wiegand 26', () => {
  assert.deepEqual(normalizeHexBytes('0x04:a1:b2:c3'), ['04', 'A1', 'B2', 'C3']);
  const u4 = convertNfcUid('04 A1 B2 C3');
  assert.equal(u4.byteLength, 4);
  assert.equal(u4.msbHex, '04A1B2C3');
  assert.equal(u4.lsbHex, 'C3B2A104');
  assert.equal(u4.dec8h10d, '3283263748');
  assert.equal(u4.wiegand26.formatted, '178,41220');

  const u7 = convertNfcUid('04 11 22 33 44 55 66');
  assert.equal(u7.byteLength, 7);
  assert.equal(u7.lsbHex, '66554433221104');
});

test('validates ISO 7816 Smart Card ATR TCK checksums', () => {
  const ok = verifyAtrChecksum('3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 01 00 00 00 00 6A');
  assert.equal(ok.valid, true);
  assert.equal(ok.tckPresent, true);

  const bad = verifyAtrChecksum('3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 01 00 00 00 00 6B');
  assert.equal(bad.valid, false);
});
