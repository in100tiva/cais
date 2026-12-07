export type LocaleCode = "pt-BR" | "en" | "zh-CN" | "hi" | "es" | "fr";

export type BuildPack = "auto" | "dockerfile" | "compose" | "railpack" | "static" | "image";

export type UserRole = "owner" | "admin" | "developer" | "intern";

export type RbacAction = "create" | "read" | "update" | "delete";

export interface UserInfo {
  id?: number;
  email?: string;
  name?: string;
  role?: string;
  status?: "invited" | "active" | string;
  avatar_url?: string | null;
  providers?: string[];
  totp_enabled?: boolean;
  recovery_codes_remaining?: number;
  is_legacy_token?: boolean;
  permissions?: Record<string, string[]>;
  last_login_at?: string | null;
  created_at?: string;
}

export interface AuthMeResponse {
  authenticated: boolean;
  user?: UserInfo | null;
}

export interface LoginResponse {
  token: string;
  user?: UserInfo | null;
}

export interface AuthProvidersResponse {
  github: boolean;
  google: boolean;
  has_users: boolean;
}

export interface OAuthExchangeResponse {
  token: string;
  user?: UserInfo | null;
}

export interface TwoFactorCompleteResponse {
  token: string;
  user?: UserInfo | null;
  used_recovery_code?: boolean;
}

export interface MfaChallengeState {
  challenge: string;
  provider?: string;
  email?: string;
}

export interface OAuthProviderConfig {
  provider: "github" | "google" | string;
  enabled: boolean;
  client_id: string;
  has_client_secret: boolean;
  callback_url: string;
  from_env?: boolean;
}

export interface OAuthConfigResponse {
  providers: OAuthProviderConfig[];
}

export interface RbacCrudFlags {
  create: boolean;
  read: boolean;
  update: boolean;
  delete: boolean;
}

export interface RbacRoleInfo {
  role: string;
  label: string;
  description: string;
}

export interface RbacMatrixResource {
  resource: string;
  label?: string;
  permissions: Record<string, RbacCrudFlags>;
}

export interface RbacMatrixResponse {
  roles: RbacRoleInfo[];
  resources: RbacMatrixResource[];
}

export interface HostMetrics {
  cpu_pct: number;
  memory_used_mb: number;
  memory_total_mb: number;
  disk_used_gb: number;
  disk_total_gb: number;
  uptime_secs: number;
}

export interface Project {
  id: number;
  name: string;
  slug?: string;
  description?: string | null;
  created_at?: string;
}

export interface Environment {
  id: number;
  project_id: number;
  name: string;
  slug?: string;
  created_at?: string;
}

export interface AppView {
  id: number;
  name: string;
  source_kind: "image" | "git" | string;
  source: string;
  git_ref?: string | null;
  port?: number | null;
  host_port?: number | null;
  container?: string | null;
  domain?: string | null;
  /** Domínio que abre o app (principal de app_domains; sem ele, `domain`). */
  primary_domain?: string | null;
  upstream?: string | null;
  auto_deploy: boolean;
  health_path: string;
  health_timeout_secs: number;
  health_status_max: number;
  drain_secs: number;
  memory_mb?: number | null;
  cpus?: number | null;
  pids_limit: number;
  live_fence?: number;
  environment_id?: number | null;
  build_pack?: BuildPack | string | null;
  base_directory?: string | null;
  publish_directory?: string | null;
  watch_paths?: string[] | string | null;
  pre_deploy_cmd?: string | null;
  post_deploy_cmd?: string | null;
  disable_build_cache?: boolean;
  images_to_keep?: number | null;
  compose_yaml?: string | null;
  registry_id?: number | null;
  secret_provider_id?: number | null;
  secret_namespace?: string | null;
  secret_mode?: "native" | "pull" | "zero_exposure" | string;
  secret_offline_policy?: "cache" | "fail_closed" | string;
  cf_zone_id?: string | null;
  cf_tunnel_enabled?: boolean;
  cf_access_enabled?: boolean;
  cf_purge_on_deploy?: boolean;
  github_app_id?: number | null;
  pr_previews_enabled?: boolean;
  node_id?: number | null;
  env_keys: string[];
  build_env_keys: string[];
  build_secret_keys: string[];
  has_git_token: boolean;
  latest_deployment_id?: number | null;
}

export interface Deployment {
  id: number;
  app_id: number;
  kind: "deploy" | "destroy" | string;
  commit_sha?: string | null;
  status: "queued" | "running" | "succeeded" | "failed" | "cancelled" | string;
  stage?: string;
  image_tag?: string | null;
  error?: string | null;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
}

export interface AppDomain {
  id: number;
  app_id: number;
  domain: string;
  is_primary: boolean;
  /** Domínio automático `<app>.<domínio base>`. */
  is_default?: boolean;
  redirect_www?: "to_www" | "to_apex" | string | null;
  has_basic_auth?: boolean;
  basic_auth_hash?: string | null;
  maintenance_mode: boolean;
  port_override?: number | null;
}

export interface AppVolume {
  id: number;
  app_id: number;
  name: string;
  container_path: string;
  read_only?: boolean;
  /** Nome real no Docker (`cais-vol-<app>-<nome>`); igual a `name` nos volumes legados. */
  docker_name?: string;
  /** O container antigo para antes de o novo subir (banco em arquivo). */
  exclusive?: boolean;
  /** Criado antes do isolamento por app: o nome é global no Docker. */
  legacy?: boolean;
  /** Outros apps que montam o mesmo volume. */
  shared_with?: string[];
  created_at?: string;
}

export interface OrphanVolume {
  name: string;
  app: string;
}

export interface InlineFile {
  id: number;
  app_id: number;
  container_path: string;
  content?: string;
  mode: number;
  size_bytes?: number;
  created_at?: string;
}

export interface SharedEnv {
  id: number;
  key: string;
  scope?: string;
  is_secret?: boolean;
  created_at?: string;
}

export interface ScheduledTask {
  id: number;
  app_id: number;
  name: string;
  cron_expr: string;
  schedule?: string;
  command: string;
  timeout_secs?: number;
  enabled: boolean;
  consecutive_failures?: number;
  last_run_at?: string | number | null;
  last_status?: string | null;
}

export type DatabaseEngine = "postgres" | "redis" | "mysql" | "mariadb" | "mongodb";

export interface ManagedDatabase {
  id: number;
  name: string;
  kind: DatabaseEngine | string;
  version?: string;
  pgvector?: boolean;
  environment_id?: number | null;
  container?: string | null;
  status?: string;
  internal_host?: string | null;
  internal_port?: number | null;
  public_port?: number | null;
  created_at?: string;
}

export interface OneClickTemplate {
  slug: string;
  name: string;
  category?: string;
  description?: string;
  image?: string | null;
  port?: number | null;
  ports?: number[];
  volumes?: string[];
  wires?: string[] | Record<string, string>;
  compose_yaml?: string | null;
  default_domain_needed?: boolean;
}

export interface BackupTarget {
  id: number;
  name: string;
  kind: "s3" | "r2" | "local" | string;
  endpoint?: string | null;
  region?: string | null;
  bucket?: string | null;
  prefix?: string | null;
  created_at?: string;
}

export interface BackupSchedule {
  id: number;
  name: string;
  target_id: number;
  source_kind: "database" | "volume" | "cais_db" | string;
  source_id?: number | null;
  cron_expr: string;
  cron?: string;
  retain_count?: number | null;
  retain_days?: number | null;
  enabled: boolean;
  last_run_at?: string | number | null;
}

export interface BackupRun {
  id: number;
  schedule_id?: number | null;
  target_id?: number | null;
  status: string;
  object_key?: string | null;
  size_bytes?: number | null;
  error?: string | null;
  started_at?: string;
  finished_at?: string | null;
}

export type NotificationKind =
  | "telegram"
  | "discord"
  | "slack"
  | "ntfy"
  | "resend"
  | "smtp"
  | "webhook";

export interface NotificationChannel {
  id: number;
  name: string;
  kind: NotificationKind | string;
  enabled: boolean;
  created_at?: string;
}

export interface UptimeCheck {
  id: number;
  name: string;
  kind: "http" | "tcp" | string;
  target: string;
  interval_secs: number;
  app_id?: number | null;
  status?: "up" | "down" | "unknown" | string;
  last_status?: string | null;
  last_latency_ms?: number | null;
  last_checked_at?: string | null;
  uptime_pct?: number | null;
}

export interface IntegrationItem {
  id?: string | number;
  kind?: string;
  provider?: string;
  name?: string;
  status?: "connected" | "configured" | "available" | "planned" | string;
  enabled?: boolean;
  description?: string;
  state?: Record<string, unknown>;
  state_json?: string;
  details?: Record<string, string | number | boolean | null>;
}

export interface CloudflareZone {
  zone_id: string;
  account_id: string;
  name: string;
  plan?: string;
  record_count: number;
  synced_at?: string;
}

export type SecretProviderKind =
  | "keyhybrid"
  | "infisical"
  | "doppler"
  | "hashicorp_vault"
  | "onepassword";

export interface SecretProviderItem {
  id: number;
  name: string;
  kind: SecretProviderKind | string;
  enabled: boolean;
  created_at?: string;
}

export interface GitHubAppItem {
  id: number;
  app_id: number;
  slug: string;
  name: string;
  html_url: string;
  installation_id?: number | null;
  created_at?: string;
}

export interface ClusterNode {
  id: number;
  name: string;
  address: string;
  agent_url: string;
  tailscale_ip?: string | null;
  role: "deployment" | "build" | "both" | string;
  status: string;
  last_seen_at?: string | null;
  created_at?: string;
}

export interface SettingsData {
  hook_domain: string | null;
  hook_url: string | null;
  apps_base_domain?: string | null;
  language?: LocaleCode | string | null;
  trusted_proxies?: string | null;
  cf_access_team_domain?: string | null;
  cf_access_aud?: string | null;
}

export interface Registry {
  id: number;
  name: string;
  url: string;
  username?: string | null;
  created_at?: string;
}

export interface ApiTokenItem {
  id: number;
  name: string;
  scope: "read" | "deploy" | "write" | "admin" | string;
  prefix?: string | null;
  expires_at?: string | null;
  last_used_at?: string | null;
  created_at?: string;
}

export interface AuditLogItem {
  id: number;
  actor?: string | null;
  action: string;
  target?: string | null;
  detail?: string | null;
  ip?: string | null;
  created_at: string;
}

export interface CleanupReport {
  ran: boolean;
  disk_used_pct?: number | null;
  output?: string;
}

export interface TotpSetupResponse {
  secret: string;
  otpauth_uri: string;
}

export interface TotpVerifyResponse {
  enabled: boolean;
  recovery_codes?: string[];
}

export interface TotpRecoveryRegenerateResponse {
  recovery_codes: string[];
}
