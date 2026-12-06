import { screen, within } from "@testing-library/react"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import usage from "@/api/__fixtures__/llm-usage.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1/llm-usage"
beforeEach(() => {
  tokenStore.set("usage-test-token")
  server.use(http.get("*/api/v1/projects/p-1", () => HttpResponse.json(project)))
})
afterEach(() => tokenStore.clear())

it("shows the estimate notice, totals, and the server's forecasts", async () => {
  server.use(http.get(endpoint, () => HttpResponse.json(usage)))
  renderApp("/projects/p-1/llm-usage")
  expect(await screen.findByText("推定値を含みます。")).toBeVisible()
  expect(screen.getByText("model-1")).toBeVisible()
  expect(screen.getByText("commercial-a")).toBeVisible()
  expect(screen.getByText("10.5 USD")).toBeVisible()
  expect(screen.getByText("300")).toBeVisible()
  const rows = within(screen.getByRole("table", { name: "工程別使用量" })).getAllByRole("rowheader")
  expect(rows.map((row) => row.textContent)).toEqual([
    "調査 (investigating)", "検証 (verifying)", "レポート (reporting)",
  ])
})

it("shows when the LLM is disabled", async () => {
  server.use(http.get(endpoint, () => HttpResponse.json({
    ...usage, llm_enabled: false, model: "", cost_forecasts: [],
  })))
  renderApp("/projects/p-1/llm-usage")
  expect(await screen.findByText("LLM は無効です。")).toBeVisible()
})
