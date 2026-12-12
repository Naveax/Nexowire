/** Existing final.v1 canonical receipt representation. Interim common
 * admission limit = min(native 16384, independent witness 8192).
 * No wire/codec change, truncation, or expansion. Count UTF-8 bytes. */
export const TRANSFER_RECEIPT_CAP_V1=8192;
export function assertTransferReceiptExtentV1(extent:number):void{
  if(!Number.isSafeInteger(extent)||extent<1||extent>TRANSFER_RECEIPT_CAP_V1)throw Error('TRANSFER_RECEIPT_TOO_LARGE');
}
