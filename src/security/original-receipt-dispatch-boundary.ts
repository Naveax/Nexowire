import type {KeyObject} from 'node:crypto';
import {assertRecoveryRuntimeClock,type RuntimeClock} from './recovery-runtime-clock.js';
import type {ReceiptIssuerEnrollment} from './original-receipt-ack-issuer.js';
import {OriginalTerminalContinuation,type OriginalTransferTerminalScope,type PrimaryTerminalContinuation,type TerminalContinuationEnrollment,type TerminalContinuationBoundary} from './original-terminal-continuation.js';
import {createExactOriginalReceiptAckIssuer,type ExactNativeReceiptBoundary} from './exact-original-receipt-ack-issuer.js';

/** No V10 FINISH mutation adapter remains. The existing AI01 continuation
 * owns prepare/settle exclusively after ADOPT delivery while custody is held.
 * Fresh readback is an explicit independent provider binding: the V11
 * external-only verifyTerminalForNativeOwner MUST NOT be used here.
 * The composition root must independently accept the actual fresh primary
 * + external lock/fence implementation (AI03 V12 or later). Naming a callback
 * "fresh" does not establish trust. No status-to-grant or fallback. */
export type FreshPrimaryReceiptProvider<T extends OriginalTransferTerminalScope> =
  Pick<PrimaryTerminalContinuation<T>,'prepareTerminal'|'settlePrimary'> & {
    verifyFreshPrimaryTerminalForNativeOwner:PrimaryTerminalContinuation<T>['verifyTerminalForNativeOwner'];
  };

export function createSingleProtectedReceiptTerminalChain<T extends OriginalTransferTerminalScope>(
  enrollment:ReceiptIssuerEnrollment, signer:KeyObject,
  terminalEnrollment:TerminalContinuationEnrollment<T>, provider:FreshPrimaryReceiptProvider<T>,
  terminalBoundary:TerminalContinuationBoundary,native:ExactNativeReceiptBoundary,clock:RuntimeClock
){
  assertRecoveryRuntimeClock(clock);
  if(!provider||typeof provider.verifyFreshPrimaryTerminalForNativeOwner!=='function'||
     typeof provider.prepareTerminal!=='function'||typeof provider.settlePrimary!=='function')
    throw Error('NX07_FRESH_PRIMARY_REQUIRED');
  const terminal=new OriginalTerminalContinuation(terminalEnrollment,Object.freeze({
    prepareTerminal:provider.prepareTerminal.bind(provider),
    settlePrimary:provider.settlePrimary.bind(provider),
    verifyTerminalForNativeOwner:provider.verifyFreshPrimaryTerminalForNativeOwner.bind(provider)
  }),terminalBoundary,clock);
  // Only the returned AI01 issuer has mutation entrypoint, and only after
  // ADOPT. FINISH verifies retained raw original proof and distinct CONFIRM
  // signature using the independently enrolled fresh provider.
  return createExactOriginalReceiptAckIssuer(enrollment,signer,terminal,native,clock);
}
