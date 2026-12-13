import {createVerifiedOriginalReceiptWriter,type OriginalReceiptWriter,type NativeOriginalReceiptWriter} from './original-receipt-writer.js';
import type {OriginalReceiptSessionEnrollment,OriginalReceiptAuthenticatedExchange} from './original-receipt-host-session.js';
import {assertRecoveryRuntimeClock,type RuntimeClock} from '../security/recovery-runtime-clock.js';

/** Private bootstrap only. No legacy clock fallback or implicit addon load. */
export function createProtectedOriginalReceiptWriter(native:NativeOriginalReceiptWriter,enrollment:OriginalReceiptSessionEnrollment,transport:OriginalReceiptAuthenticatedExchange,clock:RuntimeClock):OriginalReceiptWriter{
  if(process.platform!=='win32')throw Error('TRANSFER_ORIGINAL_WRITER_REQUIRED');
  return createVerifiedOriginalReceiptWriter(native,enrollment,transport,assertRecoveryRuntimeClock(clock));
}
