import type { QueryClient } from "@tanstack/react-query"
import { ApiError } from "@/api/client"
import type { ErrorDetail } from "@/api/client"

export type MappedFieldErrors = {
  byField: Record<string, string[]>
  unmatched: ErrorDetail[]
}

export function mapFieldErrors(
  error: unknown,
  resolveKey: (field: string) => string | null,
): MappedFieldErrors {
  const byField: Record<string, string[]> = {}
  const unmatched: ErrorDetail[] = []
  if (!(error instanceof ApiError)) return { byField, unmatched }
  for (const detail of error.details) {
    const key = resolveKey(detail.field)
    if (key === null) {
      unmatched.push(detail)
    } else {
      byField[key] = [...(byField[key] ?? []), detail.reason]
    }
  }
  return { byField, unmatched }
}

export function refreshOnInvalidState(
  queryClient: QueryClient,
  projectId: string,
  error: unknown,
): boolean {
  if (error instanceof ApiError && error.status === 409 && error.code === "invalid_state") {
    void queryClient.invalidateQueries({ queryKey: ["project", projectId], exact: true })
    void queryClient.invalidateQueries({ queryKey: ["project-resources", projectId] })
    return true
  }
  return false
}
