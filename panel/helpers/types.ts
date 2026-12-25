export type Role = string;

export type IconName =
  | 'folder'
  | 'file'
  | 'users'
  | 'log'
  | 'exit'
  | 'plus'
  | 'upload'
  | 'back'
  | 'remove'
  | 'next'
  | 'code';

export type TargetOs = 'linux' | 'windows' | 'all';
export type UnitKind = 'exec' | 'shell' | 'open';
export type CleanupMode = 'after_exit' | 'keep';

export interface UnitSpec {
  kind: UnitKind;
  entry: string;
  args: string[];
  cleanup: CleanupMode;
  command?: string;
  memexec?: boolean;
}

export type DeliveryMode = 'run' | 'links' | 'both';

export interface ProductManifest {
  id?: string;
  title?: string;
  role?: string;
  mode?: DeliveryMode;
}

export interface BlobDescriptor {
  blob: string;
  size: number;
  text?: boolean;
  sha256?: string;
}

export type DraftFileEntry = string | BlobDescriptor;

export interface DraftSummary {
  name: string;
  count: number;
  revision: string;
}

export interface DraftWorkspace {
  name?: string;
  revision: string;
  dirs: string[];
  files: Record<string, DraftFileEntry>;
}

export interface ProductSummary {
  id: string;
  title: string;
  role: Role | string;
  hash: string;
  unit?: UnitSpec;
  units?: {
    linux?: UnitSpec;
    windows?: UnitSpec;
  };
}

export interface ServerLimits {
  file?: number;
  chunk?: number;
  inline_edit?: number;
}

export type UserTuple = [
  nick: string,
  role: string,
  banned: boolean,
  hwidBound: boolean,
  invitedBy: string | null,
  portalPath?: string,
];

export interface UsersResponse {
  users: UserTuple[];
  products: ProductSummary[];
  drafts: DraftSummary[];
  roles: string[];
  limits: ServerLimits;
}

export interface DeviceInfo {
  os?: string;
  arch?: string;
  host?: string;
  os_user?: string;
  client?: string;
  version?: string;
  id?: string;
}

export interface AuditEvent {
  action: string;
  status: number;
  actor?: string;
  subject?: string;
  at: number;
  peer?: string;
  role?: string;
  device?: DeviceInfo;
  changes?: string[];
}

export interface LogsResponse {
  events: AuditEvent[];
}

export interface InviteRecord {
  tag: string;
  role: string;
  note?: string;
  uses: number;
  max_uses: number;
  used_by?: string[];
  expires_at?: number | null;
  revoked: boolean;
}

export interface InvitesResponse {
  invites: InviteRecord[];
}

export interface InviteCreateResponse {
  code: string;
  invite: InviteRecord;
}

export interface UploadInitResponse {
  id: string;
}

export interface BlobTextResponse {
  text: string;
}

export interface PanelLoginResponse {
  token: string;
}

export interface ClientReleaseInfo {
  platform: 'linux' | 'windows';
  version: string;
  blob: string;
  size: number;
  sha256: string;
  updated_at: number;
}

export interface ClientReleasesResponse {
  releases: ClientReleaseInfo[];
}

export type DialogSelectOption = string | [value: string, label: string];
export type DialogFieldType = null | 'text' | DialogSelectOption[];

export interface DialogFieldExtra {
  required?: boolean;
  optional?: boolean;
  placeholder?: string;
}

export type DialogFieldSpec = [
  key: string,
  caption: string,
  value: string,
  options?: DialogFieldType,
  extra?: DialogFieldExtra,
];
