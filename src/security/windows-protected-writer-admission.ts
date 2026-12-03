/**
 * Mandatory product-writer admission boundary for the Windows supervisor.
 * No production protected transport/independent effect issuer is provisioned
 * in this exact. Fail before opening mutable product state. No env switch,
 * receipt-shaped object, caller callback, local lock or legacy permit can
 * install an authority here. STOP/read-only observation do not call this
 * mutation boundary. Positive admission MUST come from the actual protected
 * composition, not from changing this denial to a success return.
 */
export const WINDOWS_PROTECTED_WRITER_ROLES = [
  'PRELOGIN_AGENT','SYSTEM_HUB','NATIVE_AGENT','SCHEDULER_FORWARD','SCHEDULER_RELEASE','MANUAL',
] as const;
export type WindowsProtectedWriterRole = typeof WINDOWS_PROTECTED_WRITER_ROLES[number];

export class WindowsProtectedWriterAdmissionDenied extends Error {
  readonly code='WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED';
  constructor(readonly role:WindowsProtectedWriterRole){
    super('WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: '+role);
    this.name='WindowsProtectedWriterAdmissionDenied';
  }
}
export function requireWindowsProtectedWriterAdmission(
  role:WindowsProtectedWriterRole,existingDenial?:Error,
):never{
  if(!WINDOWS_PROTECTED_WRITER_ROLES.includes(role))
    throw Error('WINDOWS_PROTECTED_WRITER_ROLE_INVALID');
  // Preserve older safety-gate diagnostics for existing callers.
  // A supplied Error is not an admission grant.
  throw existingDenial ?? new WindowsProtectedWriterAdmissionDenied(role);
}
/** Installed launchers have no inherited JS composition. Emit an unconditional
 * denial before PID file changes/Start-Process. No caller-controlled code. */
export function windowsProtectedWriterAdmissionPowerShell(role:WindowsProtectedWriterRole):string{
  if(!WINDOWS_PROTECTED_WRITER_ROLES.includes(role))
    throw Error('WINDOWS_PROTECTED_WRITER_ROLE_INVALID');
  return "throw 'WINDOWS_PROTECTED_WRITER_AUTHORITY_REQUIRED: "+role+"'";
}
