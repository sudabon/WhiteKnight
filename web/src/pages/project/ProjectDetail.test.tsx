import { act, screen, within } from "@testing-library/react"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"
beforeEach(() => tokenStore.set("detail-test-token"))
afterEach(() => {
  vi.useRealTimers()
  tokenStore.clear()
})

it("polls every two seconds while investigating and stops at the next state", async () => {
  vi.useFakeTimers()
  let requests = 0
  let state = "investigating"
  server.use(http.get(endpoint, () => {
    requests++
    return HttpResponse.json({ ...project, state })
  }))
  const advance = (duration: number) => act(() => vi.advanceTimersByTimeAsync(duration))

  renderApp("/projects/p-1")
  await advance(100)
  expect(within(screen.getByRole("main")).getByText("investigating")).toBeVisible()
  expect(requests).toBe(1)
  await advance(1_500)
  expect(requests).toBe(1)
  await advance(500)
  expect(requests).toBe(2)

  state = "awaiting_approval"
  await advance(2_000)
  expect(screen.getByText("awaiting_approval")).toBeVisible()
  expect(requests).toBe(3)
  await advance(6_000)
  expect(requests).toBe(3)
})

it("displays project settings and its failure reason", async () => {
  server.use(http.get(endpoint, () => HttpResponse.json({
    ...project,
    state: "failed",
    failure: { code: "openapi_invalid", message: "仕様を読み取れませんでした" },
  })))
  renderApp("/projects/p-1")
  expect(await screen.findByRole("heading", { name: project.name })).toBeVisible()
  expect(screen.getByText(project.start_url)).toBeVisible()
  expect(screen.getByText("openapi_invalid")).toBeVisible()
  expect(screen.getByText("仕様を読み取れませんでした")).toBeVisible()
  expect(screen.getByRole("heading", { name: "遷移履歴" })).toBeVisible()
})

it("shows a missing-project message for a 404", async () => {
  server.use(http.get(endpoint, () => HttpResponse.json(
    { error: { code: "not_found", message: "project not found" } }, { status: 404 },
  )))
  renderApp("/projects/p-1")
  expect(await screen.findByText("プロジェクトが見つかりません。")).toBeVisible()
})
