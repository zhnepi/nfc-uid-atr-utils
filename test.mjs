import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildNtag21xProtectionPlan,
  buildPcscApdu,
  calculateNtag424SdmOffsets,
  convertNfcUid,
  normalizeHexBytes,
  verifyAtrChecksum,
} from './index.mjs';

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

test('builds PC/SC APDU frames for UID, NTAG, MIFARE and DESFire', () => {
  const uid = buildPcscApdu({ preset: 'get_uid' });
  assert.deepEqual(uid.commands, ['FF CA 00 00 00']);

  const ntag = buildPcscApdu({ preset: 'ntag_read', block: 16 });
  assert.deepEqual(ntag.commands, ['FF B0 00 10 10']);

  const mf = buildPcscApdu({ preset: 'mifare_auth', block: 4, keyType: 'B', keySlot: 1 });
  assert.equal(mf.commands.length, 2);
  assert.equal(mf.commands[0], 'FF 82 00 01 06 FF FF FF FF FF FF');
  assert.equal(mf.commands[1], 'FF 86 00 00 05 01 00 04 61 01');
});

test('calculates NTAG 424 DNA SDM offsets and NTAG21x lock APDU plans', () => {
  const sdm = calculateNtag424SdmOffsets('https://verify.example.com/tap?uid={UID}&ctr={CTR}&cmac={CMAC}');
  assert.equal(sdm.uidOffset, 34);
  assert.equal(sdm.ctrOffset, 53);
  assert.equal(sdm.cmacOffset, 65);
  assert.match(sdm.changeFileSettingsApdu, /^90 5F 00 00 0F 02 40/);

  const lock213 = buildNtag21xProtectionPlan({ chip: 'ntag213', auth0Page: 4, protectRead: false });
  assert.equal(lock213.commands.length, 4);
  assert.equal(lock213.commands[3], 'FF D6 00 29 04 00 00 00 04');
});
