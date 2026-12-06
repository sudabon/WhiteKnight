import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import candidatesFixture from "@/api/__fixtures__/candidates.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"
const confirmKey = ["confirm", "destructive"].join("_")

beforeEach(() => tokenStore.set("destructive-approval-test-token"))
afterEach(() => tokenStore.clear())

it("sends a single-candidate confirmed destructive approval after checking the confirmation box", async () => {
  let postedBody: unknown = null

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
    http.post(`${endpoint}/approvals`, async ({ request }) => {
      postedBody = await request.json()
      return HttpResponse.json({
        approved: [
          {
            candidate_id: "c-2",
            plan_hash: candidatesFixture.candidates[1].plan!.plan_hash,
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

  await user.click(await screen.findByRole("button", { name: "c-2 を個別確認して承認" }))
  const dialog = screen.getByRole("alertdialog")
  expect(within(dialog).getByText(/副作用を伴いうる破壊的な検証リクエストを含みます/)).toBeVisible()
  expect(within(dialog).getByText(candidatesFixture.candidates[1].plan!.plan_hash)).toBeVisible()
  expect(within(dialog).getByText("https://api.shop.example.com/orders/1001")).toBeVisible()

  await user.click(within(dialog).getByRole("checkbox"))
  await user.click(within(dialog).getByRole("button", { name: "破壊的候補の承認を確定" }))

  expect(await screen.findByRole("status")).toHaveTextContent("c-2")
  expect(postedBody).toEqual({
    candidates: [
      {
        id: "c-2",
        plan_hash: candidatesFixture.candidates[1].plan!.plan_hash,
        [confirmKey]: true,
      },
    ],
  })
})

it("keeps confirmation button disabled when checkbox is unchecked", async () => {
  let approvalCalls = 0

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
    http.post(`${endpoint}/approvals`, () => {
      approvalCalls++
      return HttpResponse.json({ approved: [], unchanged: [], skipped: [], approved_total: 0 })
    }),
  )

  renderApp("/projects/p-1/candidates")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("button", { name: "c-2 を個別確認して承認" }))
  const dialog = screen.getByRole("alertdialog")
  const confirmButton = within(dialog).getByRole("button", { name: "破壊的候補の承認を確定" })
  expect(confirmButton).toBeDisabled()
  await user.click(confirmButton)
  expect(approvalCalls).toBe(0)
})

it("excludes destructive candidates from multi-select and explains individual confirmation is required", async () => {
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "awaiting_approval" })),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(candidatesFixture)),
  )

  renderApp("/projects/p-1/candidates")

  await screen.findByText("c-2")
  expect(screen.queryByRole("checkbox", { name: "候補 c-2 を選択" })).toBeNull()
  expect(screen.getByText(/複数選択対象外・個別確認が必要/)).toBeVisible()
})
