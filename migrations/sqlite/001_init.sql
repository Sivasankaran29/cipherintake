-- CipherIntake SQLite Schema (001_init.sql)
-- Parity with migrations/postgres/001_init.sql (17 tables)

CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  compliance_contact_email TEXT NULL,
  default_timezone TEXT NOT NULL DEFAULT 'UTC',
  vault_status TEXT NOT NULL DEFAULT 'UNINITIALIZED' CHECK (vault_status IN ('UNINITIALIZED', 'INITIALIZED')),
  active_key_version INTEGER NOT NULL DEFAULT 0,
  active_firm_key_fingerprint TEXT NULL,
  auto_lock_minutes INTEGER NOT NULL DEFAULT 15 CHECK (auto_lock_minutes IN (5, 15, 30, 60)),
  default_passcode_required INTEGER NOT NULL DEFAULT 1 CHECK (default_passcode_required IN (0, 1)),
  default_link_expiry_days INTEGER NOT NULL DEFAULT 14,
  default_reminder_cadence TEXT NOT NULL DEFAULT 'STANDARD_2D' CHECK (default_reminder_cadence IN ('OFF', 'GENTLE_3D', 'STANDARD_2D', 'URGENT_24H', 'EXPIRY_MINUS_24H')),
  auto_archive_days INTEGER NOT NULL DEFAULT 30,
  auto_purge_days INTEGER NULL CHECK (auto_purge_days IS NULL OR auto_purge_days IN (90, 180, 365, 2555)),
  legal_hold_override INTEGER NOT NULL DEFAULT 0 CHECK (legal_hold_override IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('OWNER', 'STAFF_REVIEWER')),
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
  vault_key_status TEXT NOT NULL DEFAULT 'UNINITIALIZED' CHECK (vault_key_status IN ('UNINITIALIZED', 'PENDING_KEY_GRANT', 'ACTIVE_GRANTED', 'REVOKED')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_workspace_id ON users(workspace_id);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  ip_address TEXT NULL,
  user_agent TEXT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS staff_invites (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'STAFF_REVIEWER' CHECK (role IN ('OWNER', 'STAFF_REVIEWER')),
  invite_token_hash TEXT NOT NULL UNIQUE,
  invited_by_user_id TEXT NOT NULL REFERENCES users(id),
  expires_at TEXT NOT NULL,
  accepted_at TEXT NULL,
  revoked_at TEXT NULL,
  created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_staff_invites_active_unique
  ON staff_invites(workspace_id, email)
  WHERE accepted_at IS NULL AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS firm_vaults (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL UNIQUE REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  passphrase_epoch INTEGER NOT NULL DEFAULT 1,
  key_ring_epoch INTEGER NOT NULL DEFAULT 1,
  active_key_version INTEGER NOT NULL DEFAULT 1,
  active_firm_key_fingerprint TEXT NOT NULL,
  public_key_versions_json TEXT NOT NULL,
  passphrase_wrapper_json TEXT NOT NULL,
  recovery_wrapper_json TEXT NOT NULL,
  encrypted_workspace_keyring_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  rotated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS staff_personal_vaults (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  passphrase_epoch INTEGER NOT NULL DEFAULT 1,
  personal_key_fingerprint TEXT NOT NULL,
  personal_public_keys_json TEXT NOT NULL,
  passphrase_wrapper_json TEXT NOT NULL,
  recovery_wrapper_json TEXT NOT NULL,
  personal_encrypted_keys_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS staff_key_grants (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  staff_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  personal_key_fingerprint TEXT NOT NULL,
  key_ring_epoch INTEGER NOT NULL,
  included_key_versions_json TEXT NOT NULL,
  grant_envelope_json TEXT NOT NULL,
  granted_by_user_id TEXT NOT NULL REFERENCES users(id),
  granted_at TEXT NOT NULL,
  revoked_at TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_staff_grants_active
  ON staff_key_grants(workspace_id, staff_user_id, revoked_at);

CREATE TABLE IF NOT EXISTS checklist_templates (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
  name TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('TAX', 'KYC_AML', 'LEGAL', 'MEDICAL', 'CUSTOM')),
  description TEXT NOT NULL DEFAULT '',
  items_json TEXT NOT NULL,
  is_archived INTEGER NOT NULL DEFAULT 0 CHECK (is_archived IN (0, 1)),
  created_by_user_id TEXT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_templates_workspace
  ON checklist_templates(workspace_id, is_archived);

CREATE TABLE IF NOT EXISTS document_requests (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  template_id TEXT NULL REFERENCES checklist_templates(id),
  firm_key_version INTEGER NOT NULL,
  firm_key_fingerprint TEXT NOT NULL,
  capability_token_hash TEXT NULL UNIQUE,
  passcode_required INTEGER NOT NULL DEFAULT 1 CHECK (passcode_required IN (0, 1)),
  passcode_hash TEXT NULL,
  passcode_failed_attempts INTEGER NOT NULL DEFAULT 0,
  passcode_locked_until TEXT NULL,
  encrypted_request_metadata_json TEXT NULL,
  request_manifest_signature_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (
    status IN (
      'DRAFT',
      'ACTIVE',
      'PARTIAL_SUBMISSION',
      'IN_REVIEW',
      'REVISION_REQUESTED',
      'COMPLETED',
      'EXPIRED',
      'REVOKED',
      'ARCHIVED',
      'PURGED'
    )
  ),
  expires_at TEXT NOT NULL,
  revoked_at TEXT NULL,
  completed_at TEXT NULL,
  archived_at TEXT NULL,
  purged_at TEXT NULL,
  legal_hold INTEGER NOT NULL DEFAULT 0 CHECK (legal_hold IN (0, 1)),
  reminder_cadence TEXT NOT NULL DEFAULT 'STANDARD_2D' CHECK (reminder_cadence IN ('OFF', 'GENTLE_3D', 'STANDARD_2D', 'URGENT_24H', 'EXPIRY_MINUS_24H')),
  max_reminders INTEGER NOT NULL DEFAULT 5,
  reminders_sent INTEGER NOT NULL DEFAULT 0,
  next_reminder_at TEXT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_req_workspace_status
  ON document_requests(workspace_id, status);

CREATE INDEX IF NOT EXISTS idx_req_reminders
  ON document_requests(status, next_reminder_at);

CREATE TABLE IF NOT EXISTS request_items (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  sort_order INTEGER NOT NULL,
  required INTEGER NOT NULL DEFAULT 1 CHECK (required IN (0, 1)),
  allow_multiple_files INTEGER NOT NULL DEFAULT 0 CHECK (allow_multiple_files IN (0, 1)),
  accepted_formats_json TEXT NOT NULL,
  max_file_size_mb INTEGER NOT NULL DEFAULT 25,
  pdf_min_pages INTEGER NULL,
  pdf_max_pages INTEGER NULL,
  image_min_width_px INTEGER NULL,
  image_min_height_px INTEGER NULL,
  status TEXT NOT NULL DEFAULT 'PENDING_UPLOAD' CHECK (
    status IN (
      'PENDING_UPLOAD',
      'SUBMITTED',
      'UNDER_PREVIEW',
      'APPROVED',
      'REJECTED',
      'REVISION_REQUESTED',
      'PURGED'
    )
  ),
  encrypted_review_note_json TEXT NULL,
  reviewed_by_user_id TEXT NULL REFERENCES users(id),
  reviewed_at TEXT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_items_request
  ON request_items(request_id, sort_order);

CREATE TABLE IF NOT EXISTS submissions (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE,
  item_id TEXT NOT NULL REFERENCES request_items(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  version INTEGER NOT NULL DEFAULT 1,
  firm_key_version INTEGER NOT NULL,
  firm_key_fingerprint TEXT NOT NULL,
  storage_object_key TEXT NULL,
  encrypted_bytes INTEGER NOT NULL,
  ciphertext_sha256 TEXT NOT NULL,
  metadata_sha256 TEXT NOT NULL,
  salted_plaintext_commitment TEXT NOT NULL,
  encrypted_item_metadata_json TEXT NULL,
  receipt_id TEXT NOT NULL,
  submitted_at TEXT NOT NULL,
  purged_at TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_submissions_item
  ON submissions(item_id, version DESC);

CREATE INDEX IF NOT EXISTS idx_submissions_request
  ON submissions(request_id);

CREATE TABLE IF NOT EXISTS submission_receipts (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  request_id TEXT NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE,
  item_id TEXT NOT NULL REFERENCES request_items(id) ON DELETE CASCADE,
  submission_id TEXT NOT NULL UNIQUE REFERENCES submissions(id) ON DELETE CASCADE,
  stage TEXT NOT NULL DEFAULT 'INTAKE_ATTESTATION' CHECK (stage IN ('INTAKE_ATTESTATION', 'FIRM_COUNTERSIGNED')),
  receipt_payload_json TEXT NOT NULL,
  intake_attestation_json TEXT NOT NULL,
  firm_countersignature_json TEXT NULL,
  audit_sequence INTEGER NOT NULL,
  audit_entry_hash TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  countersigned_at TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_receipts_request
  ON submission_receipts(request_id);

CREATE TABLE IF NOT EXISTS reminder_logs (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  request_id TEXT NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE,
  channel TEXT NOT NULL CHECK (channel IN ('EMAIL_SIMULATION', 'WEBHOOK')),
  trigger_type TEXT NOT NULL CHECK (trigger_type IN ('SCHEDULED', 'MANUAL')),
  delivery_status TEXT NOT NULL CHECK (delivery_status IN ('SIMULATED', 'DELIVERED', 'FAILED')),
  payload_preview_json TEXT NOT NULL,
  dispatched_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reminders_request
  ON reminder_logs(request_id, dispatched_at DESC);

CREATE TABLE IF NOT EXISTS firm_audit_heads (
  workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  last_sequence INTEGER NOT NULL DEFAULT 0,
  last_entry_hash TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  sequence INTEGER NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('OWNER', 'STAFF_REVIEWER', 'CLIENT', 'SYSTEM')),
  actor_id TEXT NOT NULL,
  request_id TEXT NULL,
  payload_json TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  checkpoint_signature_json TEXT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (workspace_id, sequence),
  UNIQUE (workspace_id, entry_hash)
);

CREATE INDEX IF NOT EXISTS idx_audit_workspace_event
  ON audit_logs(workspace_id, event_type);

CREATE TABLE IF NOT EXISTS portal_sessions (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  ip_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_portal_sessions_request
  ON portal_sessions(request_id);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  key TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  window_reset_at TEXT NOT NULL,
  locked_until TEXT NULL,
  updated_at TEXT NOT NULL
);

-- Billing: plans, storage limits and manual UPI/GPay payment confirmations
CREATE TABLE IF NOT EXISTS workspace_plans (
  workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  plan TEXT NOT NULL DEFAULT 'FREE' CHECK (plan IN ('FREE', 'PRO')),
  expires_at TEXT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_requests (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  plan TEXT NOT NULL CHECK (plan IN ('PRO')),
  amount_inr INTEGER NOT NULL,
  method TEXT NOT NULL DEFAULT 'UPI_GPAY',
  payer_reference TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
  created_at TEXT NOT NULL,
  reviewed_at TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_payment_requests_workspace ON payment_requests(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_payment_requests_status ON payment_requests(status);
