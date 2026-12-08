import { fetchChecked } from "@/api/client"
import { projectPath } from "@/api/endpoints/projects"
import {
  isFindingDetailView,
  isFindingsListResponse,
  isStartVerifyResponse,
} from "@/api/types"
import type { Verdict } from "@/api/types"

export function startVerification(projectId: string) {
  return fetchChecked(`${projectPath(projectId)}/verify`, isStartVerifyResponse, {
    method: "POST",
  })
}

export function listFindings(projectId: string, selectedVerdicts: Verdict[] = [], signal?: AbortSignal) {
  const params = new URLSearchParams()
  if (selectedVerdicts.length > 0) params.set("verdict", selectedVerdicts.join(","))
  const query = params.size ? `?${params}` : ""
  return fetchChecked(`${projectPath(projectId)}/findings${query}`, isFindingsListResponse, { signal })
}

export function getFindingDetail(projectId: string, findingId: string, signal?: AbortSignal) {
  return fetchChecked(
    `${projectPath(projectId)}/findings/${encodeURIComponent(findingId)}`,
    isFindingDetailView,
    { signal },
  )
}
