import { screen } from "@testing-library/react"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import candidatesFixture from "@/api/__fixtures__/candidates.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("candidates-test-token"))
afterEach(() => tokenStore.clear())

it("renders dry-run requests with placeholder badges, raw base64 bodies, and all requests in order", async () => {
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
  )

  renderApp("/projects/p-1/candidates")

  expect(await screen.findByText("Authorization: Bearer {{auth:userA}}")).toBeVisible()
  expect(screen.getAllByText(/プレースホルダ（実値ではありません）/).length).toBeGreaterThanOrEqual(1)

  // Both requests of c-1 appear in plan order
  const baseline = screen.getByText("userA 自身の注文を取得するベースライン")
  const crossUser = screen.getByText("userB で userA の注文 ID 1001 を参照")
  expect(baseline.compareDocumentPosition(crossUser) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()

  // Full 64-character plan_hash is displayed
  expect(screen.getByText("1111111111111111111111111111111111111111111111111111111111111111")).toBeVisible()

  // base64 body is displayed raw without decoding
  expect(screen.getByText("eyJhY3Rpb24iOiJkZWxldGUifQ==")).toBeVisible()
  expect(screen.getByText(/base64（復号せずそのまま表示）/)).toBeVisible()
  expect(screen.queryByText('{"action":"delete"}')).toBeNull()
})

it("displays unapprovable reason and omits approval controls for unapprovable candidates", async () => {
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
  )

  renderApp("/projects/p-1/candidates")

  expect(await screen.findByText("not_plannable")).toBeVisible()
  expect(screen.getByText("order の ID ヒントを持つ非匿名コンテキストが2つ未満")).toBeVisible()
  expect(screen.queryByRole("checkbox", { name: "候補 c-3 を選択" })).toBeNull()
  expect(screen.queryByRole("button", { name: /c-3/ })).toBeNull()
})

it("does not call candidates API while project is investigating", async () => {
  let candidateRequests = 0
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "investigating" })),
    http.get(`${endpoint}/candidates`, () => {
      candidateRequests++
      return HttpResponse.json(candidatesFixture)
    }),
  )

  renderApp("/projects/p-1/candidates")

  expect(await screen.findByText(/調査の完了後に候補と検証計画が表示されます/)).toBeVisible()
  expect(candidateRequests).toBe(0)
})
