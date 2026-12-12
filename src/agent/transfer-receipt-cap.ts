import {createHash} from 'node:crypto';
/** Existing final.v1 canonical receipt representation. Interim common
 * admission limit = min(native 16384, independent witness 8192).
 * No wire/codec change, truncation, or expansion. Count UTF-8 bytes. */
export const TRANSFER_RECEIPT_CAP_V1=8192;
export function assertTransferReceiptExtentV1(extent:number):void{
  if(!Number.isSafeInteger(extent)||extent<1||extent>TRANSFER_RECEIPT_CAP_V1)throw Error('TRANSFER_RECEIPT_TOO_LARGE');
}

/** Bind the exact canonical bytes to the extent and digest presented to the native owner. */
export function assertTransferReceiptBytesV1(bytes:Uint8Array,extent:number,sha256:string):void{
  assertTransferReceiptExtentV1(extent);
  if(bytes.byteLength!==extent||! /^[a-f0-9]{64}$/.test(sha256)||createHash('sha256').update(bytes).digest('hex')!==sha256)throw Error('TRANSFER_ORIGINAL_WRITER_BYTES_MISMATCH');
}
