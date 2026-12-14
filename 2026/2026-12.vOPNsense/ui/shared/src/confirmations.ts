// Requirements: CFG-002, DAT-003, GUI-001
// The one place in the GUIs that defines the typed-confirmation phrases
// sent as `confirmation` in API requests (CFG-002) and the minimum
// passphrase length of protected exports and backups. MIN_PASSPHRASE_LEN
// mirrors `vop_contracts::api::MIN_PASSPHRASE_LEN` (asserted against the
// Rust source by test/contract_drift.test.ts); the phrases are the GUI side
// of the controller's confirmation check and must stay identical there.

/** Minimum passphrase length (vop_contracts::api::MIN_PASSPHRASE_LEN). */
export const MIN_PASSPHRASE_LEN = 12;

/** Typed confirmation phrases by action. */
export const CONFIRM = Object.freeze({
  /** Applying a disruptive configuration plan. */
  apply: 'APPLY',
  /** Approving a disruptive approval request. */
  approve: 'APPROVE',
  /** Activating the appliance from the setup wizard. */
  activate: 'ACTIVATE',
  /** Purging the whole cache. */
  purge: 'PURGE',
  /** Forced VM stop. */
  forceStop: 'FORCE STOP',
  /** Restoring a backup. */
  restore: 'RESTORE',
  /** Deactivating and restoring the captured host network. */
  deactivate: 'DEACTIVATE',
  /** Marking a CA generation compromised. */
  compromised: 'COMPROMISED',
  /** Applying disruptive updates. */
  update: 'UPDATE',
  /** Switching the failure policy to fail-open. */
  failOpen: 'FAIL OPEN',
} as const);

/** A confirmation phrase. */
export type ConfirmPhrase = (typeof CONFIRM)[keyof typeof CONFIRM];

