import { act, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("actions-test-token"))
afterEach(() => {
  vi.useRealTimers()
  tokenStore.clear()
})

it("sends one cancellation after confirming and updates the displayed state", async () => {
  let mutations = 0
  let complete: (() => void) | undefined
  const responseReady = new Promise<void>((resolve) => { complete = resolve })
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "verifying" })),
    http.post(`${endpoint}/cancel`, async () => {
      mutations++
      await responseReady
      return HttpResponse.json({ ...project, state: "cancelled" })
    }),
  )

  renderApp("/projects/p-1")
  const user = userEvent.setup()
  await user.click(await screen.findByRole("button", { name: "プロジェクトを取り消す" }))
  const dialog = screen.getByRole("alertdialog")
  expect(within(dialog).getByText(/元に戻せません/)).toBeVisible()
  const confirm = within(dialog).getByRole("button", { name: "取り消しを確定" })
  await user.click(confirm)
  expect(confirm).toBeDisabled()
  await user.click(confirm)
  complete?.()
  expect(await screen.findByText("cancelled")).toBeVisible()
  expect(mutations).toBe(1)
})

it("sends no cancellation when the dialog is dismissed", async () => {
  let mutations = 0
  server.use(
    http.get(endpoint, () => HttpResponse.json(project)),
    http.post(`${endpoint}/cancel`, () => {
      mutations++
      return HttpResponse.json({ ...project, state: "cancelled" })
    }),
  )
  renderApp("/projects/p-1")
  await userEvent.click(await screen.findByRole("button", { name: "プロジェクトを取り消す" }))
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "閉じる" }))
  expect(screen.queryByRole("alertdialog")).toBeNull()
  expect(mutations).toBe(0)
})

it("shows an invalid-state response and refreshes the project", async () => {
  let state = "created"
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state })),
    http.post(`${endpoint}/cancel`, () => {
      state = "done"
      return HttpResponse.json(
        { error: { code: "invalid_state", message: "The project is done" } }, { status: 409 },
      )
    }),
  )
  renderApp("/projects/p-1")
  await userEvent.click(await screen.findByRole("button", { name: "プロジェクトを取り消す" }))
  await userEvent.click(screen.getByRole("button", { name: "取り消しを確定" }))
  expect(await screen.findByText("done")).toBeVisible()
  expect(screen.getByText("invalid_state")).toBeVisible()
  expect(screen.getByRole("button", { name: "プロジェクトを取り消す" })).toBeDisabled()
})

it("starts investigation, shows investigating status, and begins polling", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let investigateCalls = 0
  let getCalls = 0
  let currentState = "created"

  server.use(
    http.get(endpoint, () => {
      getCalls++
      return HttpResponse.json({ ...project, state: currentState })
    }),
    http.post(`${endpoint}/investigate`, () => {
      investigateCalls++
      currentState = "investigating"
      return HttpResponse.json({ project_id: "p-1", state: "investigating" }, { status: 202 })
    }),
  )

  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  renderApp("/projects/p-1")
  const startButton = await screen.findByRole("button", { name: "調査を開始" })
  await user.click(startButton)

  expect(await screen.findByText("investigating")).toBeVisible()
  expect(screen.getByText(/調査を実行中です/)).toBeVisible()
  expect(investigateCalls).toBe(1)

  const callsAfterStart = getCalls
  await act(async () => { await vi.advanceTimersByTimeAsync(2500) })
  expect(getCalls).toBeGreaterThan(callsAfterStart)
})

it("displays failure details and stops polling when investigation fails", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  let getCalls = 0
  let failed = false

  server.use(
    http.get(endpoint, () => {
      getCalls++
      if (failed) {
        return HttpResponse.json({
          ...project,
          state: "failed",
          failure: { code: "static_analysis_timeout", message: "semgrep timed out after 300s" },
        })
      }
      return HttpResponse.json({ ...project, state: "investigating" })
    }),
  )

  renderApp("/projects/p-1")
  expect(await screen.findByText("investigating")).toBeVisible()

  failed = true
  await act(async () => { await vi.advanceTimersByTimeAsync(2500) })
  expect(await screen.findByText("static_analysis_timeout")).toBeVisible()
  expect(screen.getByText("semgrep timed out after 300s")).toBeVisible()

  const callsAtFailure = getCalls
  await act(async () => { await vi.advanceTimersByTimeAsync(6000) })
  expect(getCalls).toBe(callsAtFailure)
})
