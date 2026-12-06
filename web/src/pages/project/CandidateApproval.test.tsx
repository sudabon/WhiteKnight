import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import candidatesFixture from "@/api/__fixtures__/candidates.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("candidate-approval-test-token"))
afterEach(() => tokenStore.clear())

it("submits multiple selected non-destructive candidates with their displayed plan hashes", async () => {
  let postedBody: unknown = null

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
    http.post(`${endpoint}/approvals`, async ({ request }) => {
      postedBody = await request.json()
      return HttpResponse.json({
        approved: [
          {
            candidate_id: "c-1",
            plan_hash: candidatesFixture.candidates[0].plan!.plan_hash,
            via: "candidate",
          },
          {
            candidate_id: "c-4",
            plan_hash: candidatesFixture.candidates[3].plan!.plan_hash,
            via: "candidate",
          },
        ],
        unchanged: [],
        skipped: [],
        approved_total: 2,
      })
    }),
  )

  renderApp("/projects/p-1/candidates")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("checkbox", { name: "候補 c-1 を選択" }))
  await user.click(screen.getByRole("checkbox", { name: "候補 c-4 を選択" }))
  await user.click(screen.getByRole("button", { name: /選択した候補を承認 \(2 件\)/ }))

  expect(await screen.findByRole("status")).toHaveTextContent("承認済み合計: 2 件")
  expect(postedBody).toEqual({
    candidates: [
      { id: "c-1", plan_hash: candidatesFixture.candidates[0].plan!.plan_hash },
      { id: "c-4", plan_hash: candidatesFixture.candidates[3].plan!.plan_hash },
    ],
  })
})

it("maps 422 approval_rejected details to candidate IDs, states nothing was approved, and refetches", async () => {
  let fetches = 0

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => {
      fetches++
      return HttpResponse.json(candidatesFixture)
    }),
    http.post(`${endpoint}/approvals`, () =>
      HttpResponse.json(
        {
          error: {
            code: "approval_rejected",
            message: "plan hash mismatch",
            details: [{ field: "candidates[0]", reason: "plan_hash_mismatch" }],
          },
        },
        { status: 422 },
      ),
    ),
  )

  renderApp("/projects/p-1/candidates")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("checkbox", { name: "候補 c-1 を選択" }))
  await user.click(screen.getByRole("button", { name: /選択した候補を承認 \(1 件\)/ }))

  const alert = await screen.findByRole("alert")
  expect(alert).toHaveTextContent("c-1: plan_hash_mismatch")
  expect(alert).toHaveTextContent("何も承認されていません")
  expect(fetches).toBeGreaterThanOrEqual(2)
})

it("re-approves an invalidated candidate with its current plan hash", async () => {
  let postedBody: unknown = null

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
    http.post(`${endpoint}/approvals`, async ({ request }) => {
      postedBody = await request.json()
      return HttpResponse.json({
        approved: [
          {
            candidate_id: "c-4",
            plan_hash: candidatesFixture.candidates[3].plan!.plan_hash,
            via: "candidate",
          },
        ],
        unchanged: [],
        skipped: [],
        approved_total: 1,
      })
    }),
  )

  renderApp("/projects/p-1/candidates")
  const user = userEvent.setup()

  // c-4 has approval.status === "invalidated" in fixture
  await user.click(await screen.findByRole("checkbox", { name: "候補 c-4 を選択" }))
  await user.click(screen.getByRole("button", { name: /選択した候補を承認 \(1 件\)/ }))

  expect(await screen.findByRole("status")).toHaveTextContent("c-4")
  expect(postedBody).toEqual({
    candidates: [
      { id: "c-4", plan_hash: candidatesFixture.candidates[3].plan!.plan_hash },
    ],
  })
})
