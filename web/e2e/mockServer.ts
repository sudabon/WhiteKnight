import type { Page } from "@playwright/test"
import auditFixture from "../src/api/__fixtures__/audit.json" with { type: "json" }
import authContextsFixture from "../src/api/__fixtures__/auth-contexts.json" with { type: "json" }
import candidatesFixture from "../src/api/__fixtures__/candidates.json" with { type: "json" }
import findingDetailFixture from "../src/api/__fixtures__/finding-detail.json" with { type: "json" }
import findingsFixture from "../src/api/__fixtures__/findings.json" with { type: "json" }
import llmUsageFixture from "../src/api/__fixtures__/llm-usage.json" with { type: "json" }
import projectFixture from "../src/api/__fixtures__/project.json" with { type: "json" }
import reportFixture from "../src/api/__fixtures__/report.json" with { type: "json" }
import type {
  AuthContext,
  CandidateItem,
  Project,
  ReportFormat,
} from "../src/api/types"

export const reportBytes: Record<ReportFormat, Buffer> = {
  json: Buffer.from(JSON.stringify({ project_id: "p-1", findings: ["f-1"] }, null, 2), "utf8"),
  markdown: Buffer.from("# WhiteKnight Report\n\n- Finding f-1 (vulnerable)\n", "utf8"),
  html: Buffer.from("<!doctype html><html><body><h1>WhiteKnight Report</h1></body></html>\n", "utf8"),
}

export type MockServerState = {
  token: string
  expired: boolean
  projects: Project[]
  authContexts: AuthContext[]
  candidates: CandidateItem[]
  receivedApprovals: unknown[]
  receivedAuthPosts: unknown[]
  investigatePolls: number
  verifyPolls: number
  generatedFormats: ReportFormat[]
}

export async function installMockServer(
  page: Page,
  options: { token?: string; initialProjects?: Project[] } = {},
): Promise<MockServerState> {
  const state: MockServerState = {
    token: options.token ?? "e2e-operator-token",
    expired: false,
    projects: structuredClone(options.initialProjects ?? []),
    authContexts: structuredClone(authContextsFixture.auth_contexts) as AuthContext[],
    candidates: structuredClone(candidatesFixture.candidates) as CandidateItem[],
    receivedApprovals: [],
    receivedAuthPosts: [],
    investigatePolls: 0,
    verifyPolls: 0,
    generatedFormats: [],
  }

  await page.route("**/api/v1/**", async (route) => {
    const req = route.request()
    const url = new URL(req.url())
    const path = url.pathname.replace(/^\/api\/v1/, "")
    const method = req.method()

    const auth = req.headers().authorization
    if (state.expired || auth !== `Bearer ${state.token}`) {
      await route.fulfill({
        status: 401,
        json: { error: { code: "unauthorized", message: "authentication required" } },
      })
      return
    }

    // GET /projects
    if (method === "GET" && path === "/projects") {
      const stateFilter = url.searchParams.get("state")
      const items = stateFilter
        ? state.projects.filter((p) => p.state === stateFilter)
        : state.projects
      await route.fulfill({ json: { items, next_cursor: null } })
      return
    }

    // POST /projects
    if (method === "POST" && path === "/projects") {
      const created: Project = {
        ...(structuredClone(projectFixture) as Project),
        id: "p-1",
        name: "shop-api",
        state: "created",
      }
      state.projects = [created, ...state.projects.filter((p) => p.id !== created.id)]
      await route.fulfill({ status: 201, json: created })
      return
    }

    // Project-scoped routes
    const projectMatch = /^\/projects\/([^/]+)(.*)$/.exec(path)
    if (!projectMatch) {
      await route.fulfill({
        status: 404,
        json: { error: { code: "not_found", message: "not found" } },
      })
      return
    }

    const projectId = decodeURIComponent(projectMatch[1])
    const subPath = projectMatch[2]
    const proj = state.projects.find((p) => p.id === projectId)
    if (!proj) {
      await route.fulfill({
        status: 404,
        json: { error: { code: "not_found", message: "project not found" } },
      })
      return
    }

    // GET /projects/:id
    if (method === "GET" && subPath === "") {
      if (proj.state === "investigating") {
        state.investigatePolls++
        if (state.investigatePolls >= 1) {
          proj.state = "awaiting_approval"
        }
      } else if (proj.state === "verifying" && state.verifyPolls >= 2) {
        proj.state = "reporting"
      }
      await route.fulfill({ json: proj })
      return
    }

    // POST /projects/:id/cancel
    if (method === "POST" && subPath === "/cancel") {
      proj.state = "cancelled"
      await route.fulfill({ json: proj })
      return
    }

    // POST /projects/:id/investigate
    if (method === "POST" && subPath === "/investigate") {
      proj.state = "investigating"
      state.investigatePolls = 0
      await route.fulfill({
        status: 202,
        json: { project_id: proj.id, state: "investigating" },
      })
      return
    }

    // GET /projects/:id/auth-contexts
    if (method === "GET" && subPath === "/auth-contexts") {
      await route.fulfill({ json: { auth_contexts: state.authContexts } })
      return
    }

    // POST /projects/:id/auth-contexts
    if (method === "POST" && subPath === "/auth-contexts") {
      const body = req.postDataJSON() as {
        name: string
        kind: AuthContext["kind"]
        header_name?: string
        cookie_name?: string
        known_object_ids?: Record<string, string[]>
      }
      state.receivedAuthPosts.push(body)
      const created: AuthContext = {
        name: body.name,
        kind: body.kind,
        secret: "****",
        ...(body.header_name ? { header_name: body.header_name } : {}),
        ...(body.cookie_name ? { cookie_name: body.cookie_name } : {}),
        credential_headers:
          body.kind === "bearer"
            ? ["Authorization"]
            : body.kind === "cookie"
              ? ["Cookie"]
              : [body.header_name ?? "X-API-Key"],
        credential_preview:
          body.kind === "bearer"
            ? [{ name: "Authorization", value: `Bearer {{auth:${body.name}}}` }]
            : body.kind === "cookie"
              ? [{ name: "Cookie", value: `${body.cookie_name ?? "sid"}={{auth:${body.name}}}` }]
              : [{ name: body.header_name ?? "X-API-Key", value: `{{auth:${body.name}}}` }],
        known_object_ids: body.known_object_ids ?? {},
        created_by: "operator",
        created_at: "2026-01-01T00:05:00.000Z",
      }
      state.authContexts = [...state.authContexts, created]
      await route.fulfill({ status: 201, json: created })
      return
    }

    // DELETE /projects/:id/auth-contexts/:name
    const authDeleteMatch = /^\/auth-contexts\/([^/]+)$/.exec(subPath)
    if (method === "DELETE" && authDeleteMatch) {
      const targetName = decodeURIComponent(authDeleteMatch[1])
      state.authContexts = state.authContexts.filter((c) => c.name !== targetName)
      await route.fulfill({ status: 204 })
      return
    }

    // GET /projects/:id/candidates
    if (method === "GET" && subPath === "/candidates") {
      await route.fulfill({
        json: {
          project_id: proj.id,
          state: proj.state,
          candidates: state.candidates,
          warnings: candidatesFixture.warnings,
          object_types: candidatesFixture.object_types,
        },
      })
      return
    }

    // POST /projects/:id/approvals
    if (method === "POST" && subPath === "/approvals") {
      const body = req.postDataJSON() as {
        classes?: string[]
        candidates?: { id: string; plan_hash: string; confirm_destructive?: boolean }[]
      }
      state.receivedApprovals.push(body)

      const approved: { candidate_id: string; plan_hash: string; via: string }[] = []
      const unchanged: string[] = []
      const skipped: { candidate_id: string; reason: string }[] = []

      if (body.classes) {
        for (const c of state.candidates) {
          if (!body.classes.includes(c.class)) continue
          if (!c.approvable || !c.plan) {
            skipped.push({ candidate_id: c.id, reason: "not_approvable" })
            continue
          }
          if (c.destructive) {
            skipped.push({ candidate_id: c.id, reason: "destructive_requires_candidate_approval" })
            continue
          }
          if (c.approval.status === "approved") {
            unchanged.push(c.id)
            continue
          }
          c.approval = {
            status: "approved",
            approved_by: "operator",
            approved_at: "2026-01-01T00:08:00.000Z",
            plan_hash: c.plan.plan_hash,
            via: "class",
            destructive_confirmed: false,
          }
          approved.push({ candidate_id: c.id, plan_hash: c.plan.plan_hash, via: "class" })
        }
      } else if (body.candidates) {
        for (const item of body.candidates) {
          const c = state.candidates.find((cand) => cand.id === item.id)
          if (!c || !c.plan) continue
          c.approval = {
            status: "approved",
            approved_by: "operator",
            approved_at: "2026-01-01T00:09:00.000Z",
            plan_hash: item.plan_hash,
            via: "candidate",
            destructive_confirmed: Boolean(item.confirm_destructive),
          }
          approved.push({ candidate_id: c.id, plan_hash: item.plan_hash, via: "candidate" })
        }
      }

      const approvedTotal = state.candidates.filter((c) => c.approval.status === "approved").length
      await route.fulfill({
        json: { approved, unchanged, skipped, approved_total: approvedTotal },
      })
      return
    }

    // POST /projects/:id/verify
    if (method === "POST" && subPath === "/verify") {
      const approvedCount = state.candidates.filter((c) => c.approval.status === "approved").length
      proj.state = "verifying"
      state.verifyPolls = 0
      await route.fulfill({
        status: 202,
        json: {
          project_id: proj.id,
          state: "verifying",
          run_id: "run-1",
          candidate_count: approvedCount,
        },
      })
      return
    }

    // GET /projects/:id/findings
    if (method === "GET" && subPath === "/findings") {
      if (proj.state === "verifying") {
        state.verifyPolls++
        const total = state.candidates.filter((c) => c.approval.status === "approved").length || 3
        const completed = Math.min(total, state.verifyPolls)
        await route.fulfill({
          json: {
            project_id: proj.id,
            state: "verifying",
            progress: { total, completed },
            summary: null,
            findings: null,
          },
        })
        return
      }
      const verdictParam = url.searchParams.get("verdict")
      const allowed = verdictParam ? new Set(verdictParam.split(",")) : null
      const filtered = allowed
        ? findingsFixture.findings.filter((f) => allowed.has(f.verdict))
        : findingsFixture.findings
      await route.fulfill({
        json: {
          ...findingsFixture,
          project_id: proj.id,
          state: proj.state,
          findings: filtered,
        },
      })
      return
    }

    // GET /projects/:id/findings/:findingId
    const findingMatch = /^\/findings\/([^/]+)$/.exec(subPath)
    if (method === "GET" && findingMatch) {
      await route.fulfill({ json: findingDetailFixture })
      return
    }

    // POST /projects/:id/report
    if (method === "POST" && subPath === "/report") {
      const body = req.postDataJSON() as { formats?: ReportFormat[] }
      state.generatedFormats = body.formats ?? ["json", "markdown", "html"]
      proj.state = "done"
      await route.fulfill({
        status: 201,
        json: {
          ...reportFixture,
          project_id: proj.id,
          formats: state.generatedFormats,
        },
      })
      return
    }

    // GET /projects/:id/report/:format
    const reportDownloadMatch = /^\/report\/(json|markdown|html)$/.exec(subPath)
    if (method === "GET" && reportDownloadMatch) {
      const format = reportDownloadMatch[1] as ReportFormat
      if (!state.generatedFormats.includes(format)) {
        await route.fulfill({
          status: 404,
          json: { error: { code: "not_found", message: "report format not found" } },
        })
        return
      }
      const ext = format === "markdown" ? "md" : format
      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type":
            format === "json"
              ? "application/json"
              : format === "markdown"
                ? "text/markdown; charset=utf-8"
                : "text/html; charset=utf-8",
          "Content-Disposition": `attachment; filename="whiteknight-${proj.id}-gen1.${ext}"`,
        },
        body: reportBytes[format],
      })
      return
    }

    // GET /projects/:id/audit
    if (method === "GET" && subPath === "/audit") {
      await route.fulfill({ json: auditFixture })
      return
    }

    // GET /projects/:id/llm-usage
    if (method === "GET" && subPath === "/llm-usage") {
      await route.fulfill({ json: llmUsageFixture })
      return
    }

    await route.fulfill({
      status: 404,
      json: { error: { code: "not_found", message: `unhandled mock route ${method} ${path}` } },
    })
  })

  return state
}
