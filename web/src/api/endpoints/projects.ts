import { fetchChecked } from "@/api/client"
import { isInvestigateResponse, isProject, isProjectPage } from "@/api/types"
import type { ProjectState } from "@/api/types"

export function projectPath(id: string) {
  return `/projects/${encodeURIComponent(id)}`
}

export function listProjects(state: ProjectState | "", cursor: string | null, signal: AbortSignal) {
  const params = new URLSearchParams()
  if (state) params.set("state", state)
  if (cursor !== null) params.set("cursor", cursor)
  const query = params.size ? `?${params}` : ""
  return fetchChecked("/projects" + query, isProjectPage, { signal })
}

export function getProject(id: string, signal: AbortSignal) {
  return fetchChecked(projectPath(id), isProject, { signal })
}

export function createProject(formData: FormData) {
  return fetchChecked("/projects", isProject, { method: "POST", body: formData })
}

export function startInvestigation(id: string) {
  return fetchChecked(`${projectPath(id)}/investigate`, isInvestigateResponse, { method: "POST" })
}

export function cancelProject(id: string) {
  return fetchChecked(`${projectPath(id)}/cancel`, isProject, { method: "POST" })
}
