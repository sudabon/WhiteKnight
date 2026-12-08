import { apiFetch, fetchChecked } from "@/api/client"
import { projectPath } from "@/api/endpoints/projects"
import { isAuthContext, isAuthContextList } from "@/api/types"
import type { AuthContextKind } from "@/api/types"

export type RegisterAuthContextPayload = {
  name: string
  kind: AuthContextKind
  secret: string
  header_name?: string
  cookie_name?: string
  known_object_ids?: Record<string, string[]>
}

export function listAuthContexts(projectId: string, signal: AbortSignal) {
  return fetchChecked(`${projectPath(projectId)}/auth-contexts`, isAuthContextList, { signal })
}

export function registerAuthContext(projectId: string, payload: RegisterAuthContextPayload) {
  return fetchChecked(`${projectPath(projectId)}/auth-contexts`, isAuthContext, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  })
}

export async function deleteAuthContext(projectId: string, name: string): Promise<void> {
  await apiFetch(`${projectPath(projectId)}/auth-contexts/${encodeURIComponent(name)}`, {
    method: "DELETE",
  })
}
