import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import authContextsFixture from "@/api/__fixtures__/auth-contexts.json"
import candidatesFixture from "@/api/__fixtures__/candidates.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("known-ids-test-token"))
afterEach(() => tokenStore.clear())

it("displays object_types in awaiting_approval and submits selected kind with string IDs", async () => {
  let postedBody: unknown = null

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/auth-contexts`, () => HttpResponse.json(authContextsFixture)),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
    http.post(`${endpoint}/auth-contexts`, async ({ request }) => {
      postedBody = await request.json()
      return HttpResponse.json(
        {
          name: "userB",
          kind: "bearer",
          secret: "****",
          credential_headers: ["Authorization"],
          credential_preview: [{ name: "Authorization", value: "Bearer {{auth:userB}}" }],
          known_object_ids: { order: ["2001", "2002"] },
          created_by: "operator",
          created_at: "2026-01-01T00:05:00.000Z",
        },
        { status: 201 },
      )
    }),
  )

  renderApp("/projects/p-1/auth-contexts")
  const user = userEvent.setup()

  expect(await screen.findByText(/order — ID パラメータ: GET \/orders\/\{id\} \(id\)/)).toBeVisible()
  expect(screen.getByText(/ヒント登録済み: userA/)).toBeVisible()

  await user.type(screen.getByLabelText(/名前 \(name\)/), "userB")
  await user.type(screen.getByLabelText(/資格情報 \(secret\)/), "tok-userB-001")
  await user.click(screen.getByRole("button", { name: "ID ヒントを追加" }))

  const kindSelect = screen.getByLabelText("オブジェクト種別 1")
  expect(kindSelect.tagName).toBe("SELECT")
  await user.selectOptions(kindSelect, "order")
  await user.type(screen.getByLabelText("ID 一覧 1"), " 2001 \n\n 2002 ")

  await user.click(screen.getByRole("button", { name: "認証コンテキストを登録" }))
  // Confirm awaiting_approval replan notice dialog
  const dialog = await screen.findByRole("alertdialog")
  await user.click(within(dialog).getByRole("button", { name: "変更を確定" }))

  expect(postedBody).toEqual({
    name: "userB",
    kind: "bearer",
    secret: "tok-userB-001",
    known_object_ids: { order: ["2001", "2002"] },
  })
})

it("does not call candidates API in created state and provides free-text kind input with format help", async () => {
  let candidateRequests = 0

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "created" })),
    http.get(`${endpoint}/auth-contexts`, () => HttpResponse.json({ auth_contexts: [] })),
    http.get(`${endpoint}/candidates`, () => {
      candidateRequests++
      return HttpResponse.json(candidatesFixture)
    }),
  )

  renderApp("/projects/p-1/auth-contexts")
  const user = userEvent.setup()

  expect(await screen.findByText(/調査の完了後に分かります/)).toBeVisible()
  expect(screen.getByText(/単数形の snake_case/)).toBeVisible()

  await user.click(screen.getByRole("button", { name: "ID ヒントを追加" }))
  const kindInput = screen.getByLabelText("オブジェクト種別 1")
  expect(kindInput.tagName).toBe("INPUT")
  expect(candidateRequests).toBe(0)
})
