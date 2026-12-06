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

beforeEach(() => tokenStore.set("replan-test-token"))
afterEach(() => tokenStore.clear())

function candidatesWithTwoApproved() {
  return {
    ...candidatesFixture,
    candidates: candidatesFixture.candidates.map((c, idx) =>
      idx < 2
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

it("warns with approved count before deleting in awaiting_approval and shows invalidated count after", async () => {
  let deleteCalls = 0
  let candidateFetches = 0
  let deleted = false

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/auth-contexts`, () =>
      HttpResponse.json({
        auth_contexts: deleted
          ? authContextsFixture.auth_contexts.filter((c) => c.name !== "userA")
          : authContextsFixture.auth_contexts,
      }),
    ),
    http.get(`${endpoint}/candidates`, () => {
      candidateFetches++
      if (!deleted) return HttpResponse.json(candidatesWithTwoApproved())
      return HttpResponse.json({
        ...candidatesFixture,
        candidates: candidatesFixture.candidates.map((c, idx) =>
          idx === 0
            ? {
                ...c,
                approval: {
                  status: "invalidated",
                  approved_by: null,
                  approved_at: null,
                  plan_hash: null,
                  via: null,
                  destructive_confirmed: null,
                },
              }
            : c,
        ),
      })
    }),
    http.delete(`${endpoint}/auth-contexts/userA`, () => {
      deleteCalls++
      deleted = true
      return new HttpResponse(null, { status: 204 })
    }),
  )

  renderApp("/projects/p-1/auth-contexts")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("button", { name: "userA を削除" }))
  const dialog = screen.getByRole("alertdialog")
  expect(within(dialog).getByText(/全候補の検証計画が再生成されます/)).toBeVisible()
  expect(within(dialog).getByText(/承認は無効化され/)).toBeVisible()
  expect(within(dialog).getByText(/現在の承認済み候補: 2 件/)).toBeVisible()

  await user.click(within(dialog).getByRole("button", { name: "変更を確定" }))

  expect(await screen.findByText(/承認が無効化された候補 \(invalidated\): 2 件/)).toBeVisible()
  expect(deleteCalls).toBe(1)
  expect(candidateFetches).toBeGreaterThanOrEqual(2)
})

it("sends no request when cancelling the replan notice dialog", async () => {
  let postCalls = 0
  let deleteCalls = 0

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/auth-contexts`, () => HttpResponse.json(authContextsFixture)),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesWithTwoApproved())),
    http.post(`${endpoint}/auth-contexts`, () => {
      postCalls++
      return HttpResponse.json(authContextsFixture.auth_contexts[0], { status: 201 })
    }),
    http.delete(`${endpoint}/auth-contexts/userA`, () => {
      deleteCalls++
      return new HttpResponse(null, { status: 204 })
    }),
  )

  renderApp("/projects/p-1/auth-contexts")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("button", { name: "userA を削除" }))
  const dialog = screen.getByRole("alertdialog")
  await user.click(within(dialog).getByRole("button", { name: "中止" }))

  expect(screen.queryByRole("alertdialog")).toBeNull()
  expect(postCalls).toBe(0)
  expect(deleteCalls).toBe(0)
})

it("does not show the replan notice dialog when registering in created state", async () => {
  let postCalls = 0

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "created" })),
    http.get(`${endpoint}/auth-contexts`, () => HttpResponse.json({ auth_contexts: [] })),
    http.post(`${endpoint}/auth-contexts`, () => {
      postCalls++
      return HttpResponse.json(authContextsFixture.auth_contexts[0], { status: 201 })
    }),
  )

  renderApp("/projects/p-1/auth-contexts")
  const user = userEvent.setup()

  await user.type(await screen.findByLabelText(/名前 \(name\)/), "userA")
  await user.type(screen.getByLabelText(/資格情報 \(secret\)/), "tok-secret")
  await user.click(screen.getByRole("button", { name: "認証コンテキストを登録" }))

  expect(screen.queryByRole("alertdialog")).toBeNull()
  expect(postCalls).toBe(1)
})
