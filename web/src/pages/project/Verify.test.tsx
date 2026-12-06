import { act, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import candidatesFixture from "@/api/__fixtures__/candidates.json"
import findingsFixture from "@/api/__fixtures__/findings.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

function approvedCandidates(count: number) {
  return {
    ...candidatesFixture,
    candidates: candidatesFixture.candidates.map((c, idx) =>
      idx < count && c.approvable
        ? {
            ...c,
            approval: {
              status: "approved",
              approved_by: "operator",
              approved_at: "2026-01-01T00:05:00.000Z",
              plan_hash: c.plan?.plan_hash ?? null,
              via: "candidate",
              destructive_confirmed: c.destructive,
            },
          }
        : c,
    ),
  }
}

beforeEach(() => tokenStore.set("verify-test-token"))
afterEach(() => {
  vi.useRealTimers()
  tokenStore.clear()
})

it("confirms verification start, displays verifying state and polls progress until reporting", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let verifyCalls = 0
  let currentState = "awaiting_approval"
  let completed = 1

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: currentState })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(approvedCandidates(4))),
    http.post(`${endpoint}/verify`, () => {
      verifyCalls++
      currentState = "verifying"
      return HttpResponse.json(
        { project_id: "p-1", state: "verifying", run_id: "run-1", candidate_count: 3 },
        { status: 202 },
      )
    }),
    http.get(`${endpoint}/findings`, () => {
      if (currentState === "verifying") {
        return HttpResponse.json({
          project_id: "p-1",
          state: "verifying",
          progress: { total: 3, completed },
          summary: null,
          findings: null,
        })
      }
      return HttpResponse.json(findingsFixture)
    }),
  )

  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  renderApp("/projects/p-1/candidates")

  await user.click(await screen.findByRole("button", { name: "検証を開始" }))
  const dialog = screen.getByRole("alertdialog")
  expect(within(dialog).getByText(/承認済みの候補数: 3 件/)).toBeVisible()
  expect(within(dialog).getByText("api.shop.example.com")).toBeVisible()
  expect(within(dialog).getByText(/実際のリクエストが送信されます/)).toBeVisible()

  await user.click(within(dialog).getByRole("button", { name: "検証の開始を確定" }))

  expect(verifyCalls).toBe(1)
  expect(await screen.findByText(/進捗: 1\/3/)).toBeVisible()
  expect(screen.getByText(/対象候補数: 3 件/)).toBeVisible()

  completed = 2
  await act(async () => { await vi.advanceTimersByTimeAsync(2500) })
  expect(await screen.findByText(/進捗: 2\/3/)).toBeVisible()

  currentState = "reporting"
  await act(async () => { await vi.advanceTimersByTimeAsync(2500) })
  expect(await screen.findByRole("heading", { name: "所見" })).toBeVisible()
})

it("shows distinct messages for 409 conflict codes and refetches candidates", async () => {
  const seenMessages = new Set<string>()
  const codes = ["no_approved_candidates", "plan_integrity_mismatch", "invalid_state"] as const

  for (const code of codes) {
    let candidateFetches = 0
    server.use(
      http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
      http.get(`${endpoint}/candidates`, () => {
        candidateFetches++
        return HttpResponse.json(approvedCandidates(2))
      }),
      http.post(`${endpoint}/verify`, () =>
        HttpResponse.json(
          { error: { code, message: `server error ${code}` } },
          { status: 409 },
        ),
      ),
    )

    const user = userEvent.setup()
    const view = renderApp("/projects/p-1/candidates")
    await user.click(await screen.findByRole("button", { name: "検証を開始" }))
    await user.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "検証の開始を確定" }))

    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent(code)
    const firstParagraph = alert.querySelector("p")?.textContent ?? ""
    expect(firstParagraph.length).toBeGreaterThan(0)
    seenMessages.add(firstParagraph)
    expect(candidateFetches).toBeGreaterThanOrEqual(2)
    view.unmount()
  }

  expect(seenMessages.size).toBe(3)
})

it("shows audit_unavailable failure when verification fails", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let failed = false

  server.use(
    http.get(endpoint, () =>
      HttpResponse.json(
        failed
          ? {
              ...project,
              state: "failed",
              failure: { code: "audit_unavailable", message: "audit sink failed" },
            }
          : { ...project, state: "verifying" },
      ),
    ),
    http.get(`${endpoint}/findings`, () =>
      HttpResponse.json({
        project_id: "p-1",
        state: "verifying",
        progress: { total: 3, completed: 1 },
        summary: null,
        findings: null,
      }),
    ),
  )

  renderApp("/projects/p-1/findings")
  expect(await screen.findByText(/進捗: 1\/3/)).toBeVisible()

  failed = true
  await act(async () => { await vi.advanceTimersByTimeAsync(2500) })
  expect(await screen.findByText("audit_unavailable")).toBeVisible()
  expect(screen.getByText("audit sink failed")).toBeVisible()
})
