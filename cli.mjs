#!/usr/bin/env node
import {
  buildNtag21xProtectionPlan,
  buildPcscApdu,
  calculateNtag424SdmOffsets,
  convertNfcUid,
  verifyAtrChecksum,
} from './index.mjs';

const args = process.argv.slice(2);
if (!args.length || args.includes('--help') || args.includes('-h')) {
  console.log(`Usage:
  npx nfc-uid-atr-utils <uid-hex>                     Convert 4/7/10-byte NFC/RFID UID (8H10D, LSB, Wiegand 26)
  npx nfc-uid-atr-utils --atr <atr-hex>               Verify ISO 7816 Smart Card ATR TCK checksum
  npx nfc-uid-atr-utils --apdu <preset> [blk]         Generate PC/SC APDU (get_uid, ntag_read, ntag_write, mifare_auth, desfire_select, iso15693_read)
  npx nfc-uid-atr-utils --sdm <url-template>          Calculate NTAG 424 DNA SUN/SDM byte offsets & ChangeFileSettings APDU
  npx nfc-uid-atr-utils --ntag-lock <chip> [auth0]    Generate NTAG213/215/216 AUTH0 password-protection APDU plan

Online interactive tools:
  UID Converter: https://elvantic.com/en/nfc-uid-converter/
  ATR Parser:    https://elvantic.com/en/smart-card-atr-parser/
  APDU Builder:  https://elvantic.com/en/pcsc-apdu-command-builder/
  NTAG 424 SDM:  https://elvantic.com/en/ntag424-dna-ndef-configurator/`);
  process.exit(0);
}

try {
  if (args[0] === '--atr') {
    const atr = args.slice(1).join(' ');
    console.log(JSON.stringify(verifyAtrChecksum(atr), null, 2));
  } else if (args[0] === '--apdu') {
    const preset = args[1] || 'get_uid';
    const block = args[2] !== undefined ? Number(args[2]) : 4;
    console.log(JSON.stringify(buildPcscApdu({ preset, block }), null, 2));
  } else if (args[0] === '--sdm') {
    console.log(JSON.stringify(calculateNtag424SdmOffsets(args[1]), null, 2));
  } else if (args[0] === '--ntag-lock') {
    const chip = args[1] || 'ntag213';
    const auth0Page = args[2] !== undefined ? Number(args[2]) : 4;
    console.log(JSON.stringify(buildNtag21xProtectionPlan({ chip, auth0Page }), null, 2));
  } else {
    const uid = args.join(' ');
    console.log(JSON.stringify(convertNfcUid(uid), null, 2));
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
