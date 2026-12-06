import { fetchChecked } from "@/api/client"
import { projectPath } from "@/api/endpoints/projects"
import { isApproveResponse, isCandidatesResponse } from "@/api/types"

export function getCandidates(projectId: string, signal?: AbortSignal) {
  return fetchChecked(`${projectPath(projectId)}/candidates`, isCandidatesResponse, { signal })
}

export function postApprovals(projectId: string, body: unknown) {
  return fetchChecked(`${projectPath(projectId)}/approvals`, isApproveResponse, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  })
}
