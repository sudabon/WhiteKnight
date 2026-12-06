import { fetchChecked } from "@/api/client"
import { projectPath } from "@/api/endpoints/projects"
import { isAuditPage } from "@/api/types"
import type { AuditType } from "@/api/types"

export type AuditFilter = { types: AuditType[]; since: string; until: string }

export function listAudit(id: string, filter: AuditFilter, cursor: string | null, signal: AbortSignal) {
  const params = new URLSearchParams()
  if (filter.types.length) params.set("type", filter.types.join(","))
  if (filter.since) params.set("since", filter.since)
  if (filter.until) params.set("until", filter.until)
  if (cursor !== null) params.set("cursor", cursor)
  const query = params.size ? `?${params}` : ""
  return fetchChecked(`${projectPath(id)}/audit${query}`, isAuditPage, { signal })
}
