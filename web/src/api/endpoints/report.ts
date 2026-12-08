import { apiFetchBlob, fetchChecked } from "@/api/client"
import { projectPath } from "@/api/endpoints/projects"
import { isGenerateReportResponse } from "@/api/types"
import type { ReportFormat } from "@/api/types"

export function generateReport(projectId: string, formats: ReportFormat[]) {
  return fetchChecked(`${projectPath(projectId)}/report`, isGenerateReportResponse, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ formats }),
  })
}

export function downloadReport(projectId: string, format: ReportFormat) {
  return apiFetchBlob(`${projectPath(projectId)}/report/${encodeURIComponent(format)}`, {
    method: "GET",
  })
}
