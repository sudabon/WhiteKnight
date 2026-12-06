import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, expect, it } from "vitest"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const token = "operator-session-test-token"
const emptyList = { items: [], next_cursor: null }
const unauthorized = () => HttpResponse.json(
  { error: { code: "unauthorized", message: "authentication required" } },
  { status: 401 },
)

afterEach(() => {
  tokenStore.clear()
  sessionStorage.clear()
})

async function submitToken() {
  const user = userEvent.setup()
  await user.type(screen.getByLabelText("オペレータトークン"), token)
  await user.click(screen.getByRole("button", { name: "ログイン" }))
}

it("validates the token before storing it and restores the session on remount", async () => {
  const loginRequests: (string | null)[] = []
  server.use(http.get("*/api/v1/projects", ({ request }) => {
    if (new URL(request.url).searchParams.get("limit") === "1") {
      loginRequests.push(request.headers.get("Authorization"))
      expect(sessionStorage.getItem("wk.operator_token")).toBeNull()
    }
    return HttpResponse.json(emptyList)
  }))
  const view = renderApp()
  expect(screen.getByLabelText("オペレータトークン")).toHaveAttribute("type", "password")
  await submitToken()
  expect(await screen.findByRole("heading", { name: "プロジェクト一覧" })).toBeVisible()
  expect(loginRequests).toEqual([`Bearer ${token}`])
  expect(sessionStorage.getItem("wk.operator_token")).toBe(token)
  expect(document.cookie).not.toContain(token)
  expect(JSON.stringify(localStorage)).not.toContain(token)
  expect(window.location.href).not.toContain(token)
  view.unmount()

  renderApp()
  expect(await screen.findByRole("heading", { name: "プロジェクト一覧" })).toBeVisible()
  expect(loginRequests).toHaveLength(1)
})

it("keeps the login page open when the token is invalid", async () => {
  server.use(http.get("*/api/v1/projects", unauthorized))
  renderApp("/login")
  await submitToken()
  expect(await screen.findByRole("alert")).toHaveTextContent("トークンが無効")
  expect(sessionStorage.getItem("wk.operator_token")).toBeNull()
  expect(screen.getByLabelText("オペレータトークン")).toHaveValue("")
})

it("clears the session and query cache when a protected request returns 401", async () => {
  tokenStore.set(token)
  server.use(http.get("*/api/v1/projects", unauthorized))
  const { queryClient } = renderApp("/projects")
  queryClient.setQueryData(["old"], { name: "cached project" })
  expect(await screen.findByRole("alert")).toHaveTextContent("再ログイン")
  expect(sessionStorage.getItem("wk.operator_token")).toBeNull()
  expect(queryClient.getQueryCache().getAll()).toEqual([])
})

it("logs out and does not fetch projects after logout", async () => {
  let requests = 0
  tokenStore.set(token)
  server.use(http.get("*/api/v1/projects", () => {
    requests++
    return HttpResponse.json(emptyList)
  }))
  const { queryClient } = renderApp("/projects")
  expect(await screen.findByText("プロジェクトはありません。")).toBeVisible()
  await userEvent.click(screen.getByRole("button", { name: "ログアウト" }))
  expect(await screen.findByLabelText("オペレータトークン")).toBeVisible()
  await waitFor(() => expect(queryClient.getQueryCache().getAll()).toEqual([]))
  expect(sessionStorage.getItem("wk.operator_token")).toBeNull()
  expect(requests).toBe(1)
})
