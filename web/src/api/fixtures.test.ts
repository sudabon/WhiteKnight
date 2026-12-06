import { expect, it } from "vitest"
import approval from "@/api/__fixtures__/approval.json"
import audit from "@/api/__fixtures__/audit.json"
import authContexts from "@/api/__fixtures__/auth-contexts.json"
import candidates from "@/api/__fixtures__/candidates.json"
import findingDetail from "@/api/__fixtures__/finding-detail.json"
import findings from "@/api/__fixtures__/findings.json"
import llmUsage from "@/api/__fixtures__/llm-usage.json"
import project from "@/api/__fixtures__/project.json"
import projects from "@/api/__fixtures__/projects.json"
import report from "@/api/__fixtures__/report.json"
import {
  isApproveResponse,
  isAuditPage,
  isAuthContextList,
  isCandidatesResponse,
  isFindingDetailView,
  isFindingsListResponse,
  isGenerateReportResponse,
  isLlmUsage,
  isProject,
  isProjectPage,
} from "@/api/types"

it.each([
  ["project", project, isProject],
  ["projects", projects, isProjectPage],
  ["auth-contexts", authContexts, isAuthContextList],
  ["candidates", candidates, isCandidatesResponse],
  ["approval", approval, isApproveResponse],
  ["findings", findings, isFindingsListResponse],
  ["finding-detail", findingDetail, isFindingDetailView],
  ["audit", audit, isAuditPage],
  ["llm-usage", llmUsage, isLlmUsage],
  ["report", report, isGenerateReportResponse],
])("validates the %s fixture with its runtime guard", (_, fixture, guard) => {
  expect(guard(fixture)).toBe(true)
})
