import { fireEvent, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import audit from "@/api/__fixtures__/audit.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1/audit"

beforeEach(() => {
  tokenStore.set("audit-test-token")
  server.use(http.get("*/api/v1/projects/p-1", () => HttpResponse.json(project)))
})
afterEach(() => {
  tokenStore.clear()
  vi.unstubAllEnvs()
})

it("sends selected types and local time as UTC and appends the next page", async () => {
  vi.stubEnv("TZ", "Asia/Tokyo")
  const queries: URLSearchParams[] = []
  server.use(http.get(endpoint, ({ request }) => {
    const query = new URL(request.url).searchParams
    queries.push(query)
    if (!query.has("type")) return HttpResponse.json({ events: [], next_cursor: null })
    const event = query.has("cursor") ? audit.events[1] : audit.events[0]
    return HttpResponse.json({ events: [event], next_cursor: query.has("cursor") ? null : "c1" })
  }))
  renderApp("/projects/p-1/audit")
  await screen.findByText("監査イベントはありません。")
  const filters = screen.getByRole("group", { name: "種別" })
  await userEvent.click(within(filters).getByLabelText(/scope_decision/))
  await userEvent.click(within(filters).getByLabelText(/http_exchange/))
  fireEvent.change(screen.getByLabelText("開始日時"), { target: { value: "2026-01-01T09:00" } })
  fireEvent.change(screen.getByLabelText("終了日時"), { target: { value: "2026-01-01T10:00" } })
  await userEvent.click(screen.getByRole("button", { name: "絞り込む" }))
  await screen.findByText(/"state": "created"/)
  expect(queries[1].get("type")).toBe("scope_decision,http_exchange")
  expect(queries[1].get("since")).toBe("2026-01-01T00:00:00Z")
  expect(queries[1].get("until")).toBe("2026-01-01T01:00:00Z")
  await userEvent.click(screen.getByRole("button", { name: "続きを読み込む" }))
  expect(await screen.findByText("記録されたイベント")).toBeVisible()
  expect(screen.getByText(/"state": "created"/)).toBeVisible()
  expect(queries[2].get("cursor")).toBe("c1")
  expect(queries[2].get("type")).toBe("scope_decision,http_exchange")
})

it("shows formatted details and keeps other events visible after decryption fails", async () => {
  server.use(http.get(endpoint, () => HttpResponse.json(audit)))
  renderApp("/projects/p-1/audit")
  expect(await screen.findByText(/詳細を復号できませんでした/)).toBeVisible()
  await userEvent.click(screen.getByText("詳細を表示"))
  expect(screen.getByText(/"change": "project created"/)).toBeVisible()
})
