import {OriginalReceiptWriter,type NativeOriginalReceiptWriter} from './original-receipt-writer.js';
import {VerifiedOriginalReceiptHostSession,type OriginalReceiptSessionEnrollment,type OriginalReceiptAuthenticatedExchange} from './original-receipt-host-session.js';

/** Private bootstrap composition. The native addon and authenticated exchange
 * must already be enrolled by the signed protected runtime. This factory never
 * loads from a path, creates a signer, or infers authority from a status reply.
 * The existing publisher consumes the returned one-operation writer. */
export function createProtectedOriginalReceiptWriter(native:NativeOriginalReceiptWriter,enrollment:OriginalReceiptSessionEnrollment,transport:OriginalReceiptAuthenticatedExchange):OriginalReceiptWriter{
  if(process.platform!=='win32')throw Error('TRANSFER_ORIGINAL_WRITER_REQUIRED');
  const session=new VerifiedOriginalReceiptHostSession(enrollment,transport);
  return new OriginalReceiptWriter(native,session);
}
