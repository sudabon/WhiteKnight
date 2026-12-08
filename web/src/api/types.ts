import { isRecord } from "@/api/client"

export const projectStates = [
  "created", "investigating", "awaiting_approval", "verifying",
  "reporting", "done", "failed", "cancelled",
] as const
export type ProjectState = (typeof projectStates)[number]

export type Failure = { code: string; message: string }
export type Transition = { from: ProjectState | null; to: ProjectState; at: string; actor: string }

export type ProjectSummary = {
  id: string
  name: string
  state: ProjectState
  failure: Failure | null
  created_by: string
  created_at: string
  state_changed_at: string
}

export type Project = ProjectSummary & {
  start_url: string
  updated_at: string
  allowed_api_domains: string[]
  allowed_internal_cidrs: string[] | null
  rate_limit_rps: number
  max_concurrency: number
  request_timeout_seconds: number
  transitions: Transition[]
}

export type ProjectPage = { items: ProjectSummary[]; next_cursor: string | null }

export function isProjectState(value: unknown): value is ProjectState {
  return projectStates.some((state) => state === value)
}

export function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string")
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string"
}

function isNullableNumber(value: unknown): value is number | null {
  return value === null || typeof value === "number"
}

function isStringArrayRecord(value: unknown): value is Record<string, string[]> {
  return isRecord(value) && Object.values(value).every(isStringArray)
}

function isFailure(value: unknown): value is Failure {
  return isRecord(value) && typeof value.code === "string" && typeof value.message === "string"
}

function isTransition(value: unknown): value is Transition {
  return isRecord(value) && (value.from === null || isProjectState(value.from)) &&
    isProjectState(value.to) && typeof value.at === "string" && typeof value.actor === "string"
}

function isProjectSummary(value: unknown): value is ProjectSummary {
  return isRecord(value) && typeof value.id === "string" && typeof value.name === "string" &&
    isProjectState(value.state) && (value.failure === null || isFailure(value.failure)) &&
    typeof value.created_by === "string" && typeof value.created_at === "string" &&
    typeof value.state_changed_at === "string"
}

export function isProject(value: unknown): value is Project {
  if (!isRecord(value)) return false
  const fields = value
  return isProjectSummary(value) && typeof fields.start_url === "string" &&
    typeof fields.updated_at === "string" && isStringArray(fields.allowed_api_domains) &&
    (fields.allowed_internal_cidrs === null || isStringArray(fields.allowed_internal_cidrs)) &&
    typeof fields.rate_limit_rps === "number" && typeof fields.max_concurrency === "number" &&
    typeof fields.request_timeout_seconds === "number" &&
    Array.isArray(fields.transitions) && fields.transitions.every(isTransition)
}

export function isProjectPage(value: unknown): value is ProjectPage {
  return isRecord(value) && Array.isArray(value.items) && value.items.every(isProjectSummary) &&
    isNullableString(value.next_cursor)
}

export type InvestigateResponse = {
  project_id: string
  state: ProjectState
}

export function isInvestigateResponse(value: unknown): value is InvestigateResponse {
  return isRecord(value) && typeof value.project_id === "string" && isProjectState(value.state)
}

// --- Auth contexts (#9) ---

export const authContextKinds = ["bearer", "cookie", "apikey"] as const
export type AuthContextKind = (typeof authContextKinds)[number]

export type HeaderPreview = { name: string; value: string }

export type AuthContext = {
  name: string
  kind: AuthContextKind
  secret: string
  header_name?: string
  cookie_name?: string
  credential_headers: string[]
  credential_preview: HeaderPreview[]
  known_object_ids: Record<string, string[]>
  created_by: string
  created_at: string
}

export type AuthContextListResponse = {
  auth_contexts: AuthContext[]
}

function isAuthContextKind(value: unknown): value is AuthContextKind {
  return authContextKinds.some((kind) => kind === value)
}

function isHeaderPreview(value: unknown): value is HeaderPreview {
  return isRecord(value) && typeof value.name === "string" && typeof value.value === "string"
}

export function isAuthContext(value: unknown): value is AuthContext {
  return isRecord(value) && typeof value.name === "string" && isAuthContextKind(value.kind) &&
    typeof value.secret === "string" &&
    (value.header_name === undefined || typeof value.header_name === "string") &&
    (value.cookie_name === undefined || typeof value.cookie_name === "string") &&
    isStringArray(value.credential_headers) &&
    Array.isArray(value.credential_preview) && value.credential_preview.every(isHeaderPreview) &&
    isStringArrayRecord(value.known_object_ids) &&
    typeof value.created_by === "string" && typeof value.created_at === "string"
}

export function isAuthContextList(value: unknown): value is AuthContextListResponse {
  return isRecord(value) && Array.isArray(value.auth_contexts) && value.auth_contexts.every(isAuthContext)
}

// --- Candidates, warnings, object types, and approvals (#10) ---

export type SourceRef = { file: string; line: number }
export type EndpointSummary = { id: string; method: string; path_template: string }
export type ReasonView = { code: string; message: string }
export type RenderedHeader = { name: string; value: string; placeholder?: boolean }

export type RenderedRequest = {
  auth_ctx: string
  method: string
  url: string
  headers: RenderedHeader[]
  body: string
  body_encoding: string
  note: string
}

export type PlanView = {
  base_url: string
  plan_hash: string
  requests: RenderedRequest[]
}

export const approvalStatuses = ["none", "approved", "invalidated"] as const
export type ApprovalStatus = (typeof approvalStatuses)[number]

export type ApprovalStatusView = {
  status: ApprovalStatus
  approved_by: string | null
  approved_at: string | null
  plan_hash: string | null
  via: string | null
  destructive_confirmed: boolean | null
}

export type CandidateItem = {
  id: string
  class: string
  endpoint: EndpointSummary
  source_ref: SourceRef
  rationale: string
  tentative_severity: string
  destructive: boolean
  approvable: boolean
  unapprovable_reason: ReasonView | null
  plan: PlanView | null
  approval: ApprovalStatusView
}

export const warningSources = ["normalization", "static_analysis", "investigation"] as const
export type WarningSource = (typeof warningSources)[number]

export type WarningItem = {
  code: string
  message: string
  source: WarningSource
  source_ref: SourceRef | null
  endpoint_id: string | null
}

export type EndpointParamRef = { endpoint_id: string; param: string }

export type ObjectTypeEntry = {
  kind: string
  id_field: string
  id_params: EndpointParamRef[]
  owner_fields: string[]
  tenant_fields: string[]
  confidence: string
  hinted_by: string[]
}

export type CandidatesResponse = {
  project_id: string
  state: ProjectState
  candidates: CandidateItem[]
  warnings: WarningItem[]
  object_types: ObjectTypeEntry[]
}

export type ApprovedEntry = { candidate_id: string; plan_hash: string; via: string }
export type SkippedEntry = { candidate_id: string; reason: string }

export type ApproveResponse = {
  approved: ApprovedEntry[]
  unchanged: string[]
  skipped: SkippedEntry[]
  approved_total: number
}

function isSourceRef(value: unknown): value is SourceRef {
  return isRecord(value) && typeof value.file === "string" && typeof value.line === "number"
}

function isEndpointSummary(value: unknown): value is EndpointSummary {
  return isRecord(value) && typeof value.id === "string" &&
    typeof value.method === "string" && typeof value.path_template === "string"
}

function isReasonView(value: unknown): value is ReasonView {
  return isRecord(value) && typeof value.code === "string" && typeof value.message === "string"
}

function isRenderedHeader(value: unknown): value is RenderedHeader {
  return isRecord(value) && typeof value.name === "string" && typeof value.value === "string" &&
    (value.placeholder === undefined || typeof value.placeholder === "boolean")
}

function isRenderedRequest(value: unknown): value is RenderedRequest {
  return isRecord(value) && typeof value.auth_ctx === "string" && typeof value.method === "string" &&
    typeof value.url === "string" &&
    Array.isArray(value.headers) && value.headers.every(isRenderedHeader) &&
    typeof value.body === "string" && typeof value.body_encoding === "string" &&
    typeof value.note === "string"
}

function isPlanView(value: unknown): value is PlanView {
  return isRecord(value) && typeof value.base_url === "string" && typeof value.plan_hash === "string" &&
    Array.isArray(value.requests) && value.requests.every(isRenderedRequest)
}

function isApprovalStatusView(value: unknown): value is ApprovalStatusView {
  return isRecord(value) && approvalStatuses.some((status) => status === value.status) &&
    isNullableString(value.approved_by) && isNullableString(value.approved_at) &&
    isNullableString(value.plan_hash) && isNullableString(value.via) &&
    (value.destructive_confirmed === null || typeof value.destructive_confirmed === "boolean")
}

function isCandidateItem(value: unknown): value is CandidateItem {
  return isRecord(value) && typeof value.id === "string" && typeof value.class === "string" &&
    isEndpointSummary(value.endpoint) && isSourceRef(value.source_ref) &&
    typeof value.rationale === "string" && typeof value.tentative_severity === "string" &&
    typeof value.destructive === "boolean" && typeof value.approvable === "boolean" &&
    (value.unapprovable_reason === null || isReasonView(value.unapprovable_reason)) &&
    (value.plan === null || isPlanView(value.plan)) &&
    isApprovalStatusView(value.approval)
}

function isWarningItem(value: unknown): value is WarningItem {
  return isRecord(value) && typeof value.code === "string" && typeof value.message === "string" &&
    warningSources.some((source) => source === value.source) &&
    (value.source_ref === null || isSourceRef(value.source_ref)) &&
    isNullableString(value.endpoint_id)
}

function isEndpointParamRef(value: unknown): value is EndpointParamRef {
  return isRecord(value) && typeof value.endpoint_id === "string" && typeof value.param === "string"
}

function isObjectTypeEntry(value: unknown): value is ObjectTypeEntry {
  return isRecord(value) && typeof value.kind === "string" && typeof value.id_field === "string" &&
    Array.isArray(value.id_params) && value.id_params.every(isEndpointParamRef) &&
    isStringArray(value.owner_fields) && isStringArray(value.tenant_fields) &&
    typeof value.confidence === "string" && isStringArray(value.hinted_by)
}

export function isCandidatesResponse(value: unknown): value is CandidatesResponse {
  return isRecord(value) && typeof value.project_id === "string" && isProjectState(value.state) &&
    Array.isArray(value.candidates) && value.candidates.every(isCandidateItem) &&
    Array.isArray(value.warnings) && value.warnings.every(isWarningItem) &&
    Array.isArray(value.object_types) && value.object_types.every(isObjectTypeEntry)
}

function isApprovedEntry(value: unknown): value is ApprovedEntry {
  return isRecord(value) && typeof value.candidate_id === "string" &&
    typeof value.plan_hash === "string" && typeof value.via === "string"
}

function isSkippedEntry(value: unknown): value is SkippedEntry {
  return isRecord(value) && typeof value.candidate_id === "string" && typeof value.reason === "string"
}

export function isApproveResponse(value: unknown): value is ApproveResponse {
  return isRecord(value) &&
    Array.isArray(value.approved) && value.approved.every(isApprovedEntry) &&
    isStringArray(value.unchanged) &&
    Array.isArray(value.skipped) && value.skipped.every(isSkippedEntry) &&
    typeof value.approved_total === "number"
}

// --- Verification and findings (#11) ---

export type StartVerifyResponse = {
  project_id: string
  state: ProjectState
  run_id: string
  candidate_count: number
}

export function isStartVerifyResponse(value: unknown): value is StartVerifyResponse {
  return isRecord(value) && typeof value.project_id === "string" && isProjectState(value.state) &&
    typeof value.run_id === "string" && typeof value.candidate_count === "number"
}

export const verdicts = ["vulnerable", "not_vulnerable", "inconclusive"] as const
export type Verdict = (typeof verdicts)[number]

export type VerifyProgress = { total: number; completed: number }
export type FindingsSummary = { vulnerable: number; not_vulnerable: number; inconclusive: number }
export type LLMNote = { origin: string; text: string; model?: string }

export type FindingView = {
  id: string
  candidate_id: string
  class: string
  endpoint_id: string
  source_ref: SourceRef
  tentative_severity: string
  destructive: boolean
  verdict: Verdict
  reason_code: string | null
  reasoning: string | null
  llm_note: LLMNote | null
  plan_hash: string
  exchange_count: number
  started_at: string
  finished_at: string
  detail_error?: string
}

export type FindingsListResponse = {
  project_id: string
  state: ProjectState
  progress: VerifyProgress
  summary: FindingsSummary | null
  findings: FindingView[] | null
}

export type ExchangeRequest = {
  method: string
  url: string
  headers: Record<string, string[]>
  body: string
  body_encoding: string
  body_truncated: boolean
}

export type ExchangeResponse = {
  status: number
  headers: Record<string, string[]>
  body: string
  body_encoding: string
  body_truncated: boolean
}

export type ExchangeView = {
  seq: number
  plan_index: number | null
  auth_ctx: string
  audit_exchange_id: string | null
  request: ExchangeRequest | null
  response: ExchangeResponse | null
  error_kind: string | null
  started_at: string
  duration_ms: number
  network_duration_ms: number | null
  detail_error?: string
}

export type FindingDetailView = FindingView & {
  exchanges: ExchangeView[]
}

function isVerdict(value: unknown): value is Verdict {
  return verdicts.some((verdict) => verdict === value)
}

function isVerifyProgress(value: unknown): value is VerifyProgress {
  return isRecord(value) && typeof value.total === "number" && typeof value.completed === "number"
}

function isFindingsSummary(value: unknown): value is FindingsSummary {
  return isRecord(value) && typeof value.vulnerable === "number" &&
    typeof value.not_vulnerable === "number" && typeof value.inconclusive === "number"
}

function isLLMNote(value: unknown): value is LLMNote {
  return isRecord(value) && typeof value.origin === "string" && typeof value.text === "string" &&
    (value.model === undefined || typeof value.model === "string")
}

function isFindingView(value: unknown): value is FindingView {
  return isRecord(value) && typeof value.id === "string" && typeof value.candidate_id === "string" &&
    typeof value.class === "string" && typeof value.endpoint_id === "string" &&
    isSourceRef(value.source_ref) && typeof value.tentative_severity === "string" &&
    typeof value.destructive === "boolean" && isVerdict(value.verdict) &&
    isNullableString(value.reason_code) && isNullableString(value.reasoning) &&
    (value.llm_note === null || isLLMNote(value.llm_note)) &&
    typeof value.plan_hash === "string" && typeof value.exchange_count === "number" &&
    typeof value.started_at === "string" && typeof value.finished_at === "string" &&
    (value.detail_error === undefined || typeof value.detail_error === "string")
}

export function isFindingsListResponse(value: unknown): value is FindingsListResponse {
  return isRecord(value) && typeof value.project_id === "string" && isProjectState(value.state) &&
    isVerifyProgress(value.progress) &&
    (value.summary === null || isFindingsSummary(value.summary)) &&
    (value.findings === null || (Array.isArray(value.findings) && value.findings.every(isFindingView)))
}

function isExchangeRequest(value: unknown): value is ExchangeRequest {
  return isRecord(value) && typeof value.method === "string" && typeof value.url === "string" &&
    isStringArrayRecord(value.headers) && typeof value.body === "string" &&
    typeof value.body_encoding === "string" && typeof value.body_truncated === "boolean"
}

function isExchangeResponse(value: unknown): value is ExchangeResponse {
  return isRecord(value) && typeof value.status === "number" &&
    isStringArrayRecord(value.headers) && typeof value.body === "string" &&
    typeof value.body_encoding === "string" && typeof value.body_truncated === "boolean"
}

function isExchangeView(value: unknown): value is ExchangeView {
  return isRecord(value) && typeof value.seq === "number" && isNullableNumber(value.plan_index) &&
    typeof value.auth_ctx === "string" && isNullableString(value.audit_exchange_id) &&
    (value.request === null || isExchangeRequest(value.request)) &&
    (value.response === null || isExchangeResponse(value.response)) &&
    isNullableString(value.error_kind) && typeof value.started_at === "string" &&
    typeof value.duration_ms === "number" && isNullableNumber(value.network_duration_ms) &&
    (value.detail_error === undefined || typeof value.detail_error === "string")
}

export function isFindingDetailView(value: unknown): value is FindingDetailView {
  if (!isRecord(value)) return false
  const exchanges = value.exchanges
  return isFindingView(value) && Array.isArray(exchanges) && exchanges.every(isExchangeView)
}

// --- Report (#14) ---

export const reportFormats = ["json", "markdown", "html"] as const
export type ReportFormat = (typeof reportFormats)[number]

export type ReportCounts = {
  vulnerable: number
  inconclusive: number
  not_vulnerable: number
}

export type GenerateReportResponse = {
  project_id: string
  generation: number
  generated_at: string
  generated_by: string
  state: ProjectState
  formats: ReportFormat[]
  counts: ReportCounts
}

function isReportFormat(value: unknown): value is ReportFormat {
  return reportFormats.some((format) => format === value)
}

export function isGenerateReportResponse(value: unknown): value is GenerateReportResponse {
  return isRecord(value) && typeof value.project_id === "string" &&
    typeof value.generation === "number" && typeof value.generated_at === "string" &&
    typeof value.generated_by === "string" && isProjectState(value.state) &&
    Array.isArray(value.formats) && value.formats.every(isReportFormat) &&
    isFindingsSummary(value.counts)
}

// --- Audit (#3) ---

export const auditTypes = [
  "http_exchange", "scope_decision", "approval",
  "tool_invocation", "state_transition", "auth_context_change",
] as const
export type AuditType = (typeof auditTypes)[number]

export type AuditEvent = {
  id: string
  project_id: string
  type: AuditType
  occurred_at: string
  actor: { kind: "operator" | "system"; id?: string }
  summary: unknown
  detail: unknown
  detail_error?: string
}
export type AuditPage = { events: AuditEvent[]; next_cursor: string | null }

function isAuditEvent(value: unknown): value is AuditEvent {
  return isRecord(value) && typeof value.id === "string" && typeof value.project_id === "string" &&
    auditTypes.some((type) => type === value.type) && typeof value.occurred_at === "string" &&
    isRecord(value.actor) && (value.actor.kind === "operator" || value.actor.kind === "system") &&
    (value.actor.id === undefined || typeof value.actor.id === "string") &&
    "summary" in value && "detail" in value &&
    (value.detail_error === undefined || typeof value.detail_error === "string")
}

export function isAuditPage(value: unknown): value is AuditPage {
  return isRecord(value) && Array.isArray(value.events) && value.events.every(isAuditEvent) &&
    isNullableString(value.next_cursor)
}

// --- LLM usage (#5) ---

export const llmStages = ["investigating", "verifying", "reporting"] as const
export type LlmStage = (typeof llmStages)[number]
export const usageFields = [
  "calls", "succeeded", "failed", "input_tokens", "output_tokens", "estimated_calls", "duration_ms",
] as const
export type UsageField = (typeof usageFields)[number]
export type UsageCounts = Record<UsageField, number>
export type StageUsage = UsageCounts & { stage: LlmStage }

export type CostForecast = {
  pricing: string
  currency: string
  input_per_1m: number
  output_per_1m: number
  total: number
  by_stage: Record<LlmStage, number>
}

export type Usage = {
  project_id: string
  llm_enabled: boolean
  model: string
  totals: UsageCounts
  by_stage: StageUsage[]
  has_estimated: boolean
  cost_forecasts: CostForecast[]
}

function isUsageCounts(value: unknown): value is UsageCounts {
  return isRecord(value) && usageFields.every((field) => typeof value[field] === "number")
}

function isStageUsage(value: unknown): value is StageUsage {
  return isRecord(value) && llmStages.some((stage) => stage === value.stage) && isUsageCounts(value)
}

function isForecast(value: unknown): value is CostForecast {
  if (!isRecord(value) || !isRecord(value.by_stage)) return false
  const stages = value.by_stage
  return typeof value.pricing === "string" && typeof value.currency === "string" &&
    typeof value.input_per_1m === "number" && typeof value.output_per_1m === "number" &&
    typeof value.total === "number" && llmStages.every((stage) => typeof stages[stage] === "number")
}

export function isLlmUsage(value: unknown): value is Usage {
  if (!isRecord(value) || !Array.isArray(value.by_stage) || !value.by_stage.every(isStageUsage)) return false
  const stages = value.by_stage
  return typeof value.project_id === "string" && typeof value.llm_enabled === "boolean" &&
    typeof value.model === "string" && typeof value.has_estimated === "boolean" && isUsageCounts(value.totals) &&
    llmStages.every((stage) => stages.some((entry) => entry.stage === stage)) &&
    Array.isArray(value.cost_forecasts) && value.cost_forecasts.every(isForecast)
}
