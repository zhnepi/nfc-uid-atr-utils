# nfc-uid-atr-utils

Zero-dependency JavaScript / TypeScript ES module for converting **4-byte, 7-byte, and 10-byte NFC / RFID UIDs** across `MSB Hex`, `LSB Reversed Hex`, `8H10D` (10-digit keyboard-wedge decimal), `6H8D`, and `Wiegand 26` (`FC,Card`), validating **ISO/IEC 7816 Smart Card ATR** `TCK` checksums, and building **PC/SC APDU frames**.

## Online Interactive Browser Tools (No Install Needed)

- **[Online NFC & RFID UID Converter (`8H10D` / Reverse Byte Order / Wiegand 26 / HID Simulator)](https://elvantic.com/en/nfc-uid-converter/)**
- **[Online Smart Card ATR Parser & APDU `SW1 SW2` Status Word Lookup](https://elvantic.com/en/smart-card-atr-parser/)**
- **[PC/SC APDU Command Builder & Keyboard-Wedge OEM Configurator](https://elvantic.com/en/pcsc-apdu-command-builder/)**
- **[NTAG 424 DNA SUN/SDM Offset & NTAG21x Lock APDU Configurator](https://elvantic.com/en/ntag424-dna-ndef-configurator/)**
- **[Side-by-Side 4-Model Smart Card & NFC Reader Spec Comparator & CSV BOM Builder](https://elvantic.com/en/compare-models/)**
- **[Interactive 3-Step NFC & Smart Card Hardware Selector](https://elvantic.com/en/hardware-selector/)**

## Instant CLI Usage

```sh
npx nfc-uid-atr-utils 04A1B2C3
npx nfc-uid-atr-utils --atr "3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 01 00 00 00 00 6A"
npx nfc-uid-atr-utils --apdu ntag_read 4
npx nfc-uid-atr-utils --apdu mifare_auth 4
```

## Why UID Numbers Mismatch Between PC/SC and USB Keyboard Readers

When reading a MIFARE Classic, Ultralight, DESFire EV3, or NTAG21x credential:

1. **PC/SC `GET DATA` (`FF CA 00 00 00`)** returns the raw cascade UID bytes in transmission order (e.g. `04 A1 B2 C3`).
2. **Legacy 13.56 MHz USB HID Keyboard-Wedge Readers** frequently reverse the first 4 bytes (`C3 B2 A1 04`) and convert the 32-bit unsigned integer to a zero-padded 10-digit decimal string (`8H10D`: `3283263748`).

```js
import { convertNfcUid, verifyAtrChecksum } from './index.mjs';

console.log(convertNfcUid('04 A1 B2 C3'));
// {
//   byteLength: 4,
//   msbHex: '04A1B2C3',
//   lsbHex: 'C3B2A104',
//   dec8h10d: '3283263748',
//   dec8h10dDirect: '0077705923',
//   dec6h8d: '11698436',
//   wiegand26: { facilityCode: 178, cardCode: 41220, formatted: '178,41220' }
// }

console.log(verifyAtrChecksum('3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 01 00 00 00 00 6A'));
// { valid: true, tckPresent: true, expectedXorZero: 0 }
```

## Hardware Compatibility & Reference Guides

Building on Linux (`pcsc-lite`), Raspberry Pi, Android, or replacing discontinued `ACR122U` desktop readers?

- [Linux & Raspberry Pi `pcsc-lite` NFC Reader Guide (Ubuntu / Debian / `pn533_usb` fix)](https://elvantic.com/en/use-cases/linux-raspberry-pi-nfc-readers/)
- [ACR122U EOL Replacement & 64-SKU Model Cross-Reference Directory](https://elvantic.com/en/model-cross-reference/)
- [HID OMNIKEY 5022 / 5427 CK Open-Standard Alternatives](https://elvantic.com/en/use-cases/omnikey-5022-5427ck-alternatives/)
- [MIFARE DESFire EV2 / EV3 Readers, SAM Modules & Custom Cards](https://elvantic.com/en/use-cases/mifare-desfire-ev3-readers/)

## License

MIT — Maintained by the engineering team at [Elvantic](https://elvantic.com/en/).
