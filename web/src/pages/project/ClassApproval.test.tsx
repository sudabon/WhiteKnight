import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import approvalFixture from "@/api/__fixtures__/approval.json"
import candidatesFixture from "@/api/__fixtures__/candidates.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("class-approval-test-token"))
afterEach(() => tokenStore.clear())

it("approves selected classes and displays approved and skipped candidates", async () => {
  let postedBody: unknown = null
  const customCandidates = {
    ...candidatesFixture,
    candidates: [
      { ...candidatesFixture.candidates[0], id: "c-1", class: "x_safe", destructive: false },
      { ...candidatesFixture.candidates[1], id: "c-2", class: "x_destructive", destructive: true },
    ],
  }

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(customCandidates)),
    http.post(`${endpoint}/approvals`, async ({ request }) => {
      postedBody = await request.json()
      return HttpResponse.json(approvalFixture)
    }),
  )

  renderApp("/projects/p-1/candidates")
  const user = userEvent.setup()

  const classSection = (await screen.findByRole("heading", { name: "クラス単位の承認" })).closest("section")!
  await user.click(within(classSection).getByLabelText("x_safe"))
  await user.click(within(classSection).getByLabelText("x_destructive"))

  expect(within(classSection).getByText(/破壊的候補はクラス単位では承認されず/)).toBeVisible()
  expect(within(classSection).getByText(/承認見込み 1 件/)).toBeVisible()

  await user.click(within(classSection).getByRole("button", { name: "選択したクラスを承認" }))

  const status = await screen.findByRole("status")
  expect(status).toHaveTextContent("c-1")
  expect(status).toHaveTextContent("c-2: destructive_requires_candidate_approval")
  expect(postedBody).toEqual({ classes: ["x_safe", "x_destructive"] })
})

it("aborts class approval when plan_hash changed between display and pre-send refetch", async () => {
  let approvalCalls = 0
  let fetches = 0

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => {
      fetches++
      if (fetches === 1) return HttpResponse.json(candidatesFixture)
      return HttpResponse.json({
        ...candidatesFixture,
        candidates: candidatesFixture.candidates.map((c) =>
          c.id === "c-1" && c.plan
            ? { ...c, plan: { ...c.plan, plan_hash: "9999999999999999999999999999999999999999999999999999999999999999" } }
            : c,
        ),
      })
    }),
    http.post(`${endpoint}/approvals`, () => {
      approvalCalls++
      return HttpResponse.json(approvalFixture)
    }),
  )

  renderApp("/projects/p-1/candidates")
  const user = userEvent.setup()

  const classSection = (await screen.findByRole("heading", { name: "クラス単位の承認" })).closest("section")!
  await user.click(within(classSection).getByLabelText("bola"))
  await user.click(within(classSection).getByRole("button", { name: "選択したクラスを承認" }))

  const alert = await screen.findByRole("alert")
  expect(alert).toHaveTextContent(/計画が更新されたため送信を中止/)
  expect(alert).toHaveTextContent("c-1")
  expect(approvalCalls).toBe(0)
})
