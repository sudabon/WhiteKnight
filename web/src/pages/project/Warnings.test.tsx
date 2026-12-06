import { screen, within } from "@testing-library/react"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import candidatesFixture from "@/api/__fixtures__/candidates.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("warnings-test-token"))
afterEach(() => tokenStore.clear())

it("groups warnings by source, displays object types, and keeps approval controls enabled", async () => {
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
  )

  renderApp("/projects/p-1/candidates")

  const warningsSection = (await screen.findByRole("heading", { name: /調査警告 \(4 件\)/ })).closest("section")!
  expect(within(warningsSection).getByRole("heading", { name: /static_analysis.*\(2 件\)/ })).toBeVisible()
  expect(within(warningsSection).getByText("route_not_in_openapi")).toBeVisible()
  expect(within(warningsSection).getByText("routes.go:30")).toBeVisible()
  expect(within(warningsSection).getByText("endpoint_without_handler")).toBeVisible()
  expect(within(warningsSection).getByText("GET /reports")).toBeVisible()

  // Object types table displays all required fields
  const objTable = screen.getByRole("table", { name: "オブジェクト種別" })
  expect(within(objTable).getByText("order")).toBeVisible()
  expect(within(objTable).getByText("user_id")).toBeVisible()
  expect(within(objTable).getByText("tenant_id")).toBeVisible()
  expect(within(objTable).getByText("high")).toBeVisible()
  expect(within(objTable).getByText("userA")).toBeVisible()

  // Approval actions remain enabled despite warnings
  expect(screen.getByRole("checkbox", { name: "候補 c-1 を選択" })).toBeEnabled()
})

it("shows empty notice when there are zero warnings", async () => {
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () =>
      HttpResponse.json({ ...candidatesFixture, warnings: [] }),
    ),
  )

  renderApp("/projects/p-1/candidates")

  expect(await screen.findByText("調査警告はありません。")).toBeVisible()
})
