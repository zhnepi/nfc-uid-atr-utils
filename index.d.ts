export function normalizeHexBytes(input: string): string[];

export interface Wiegand26Result {
  facilityCode: number;
  cardCode: number;
  formatted: string;
}

export interface NfcUidConversionResult {
  byteLength: 4 | 7 | 10;
  msbHex: string;
  msbSpaced: string;
  lsbHex: string;
  lsbSpaced: string;
  dec8h10d: string;
  dec8h10dDirect: string;
  dec6h8d: string;
  wiegand26: Wiegand26Result;
}

export function convertNfcUid(hexInput: string): NfcUidConversionResult;

export interface AtrChecksumResult {
  valid: boolean;
  tckPresent?: boolean;
  expectedXorZero?: number;
  reason?: string;
}

export function verifyAtrChecksum(atrHex: string): AtrChecksumResult;
