import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import findingDetailFixture from "@/api/__fixtures__/finding-detail.json"
import findingsFixture from "@/api/__fixtures__/findings.json"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("findings-test-token"))
afterEach(() => tokenStore.clear())

it("filters by verdict query while preserving summary counts", async () => {
  const verdictQueries: (string | null)[] = []

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "reporting" })),
    http.get(`${endpoint}/findings`, ({ request }) => {
      const verdictParam = new URL(request.url).searchParams.get("verdict")
      verdictQueries.push(verdictParam)
      if (!verdictParam) return HttpResponse.json(findingsFixture)
      const allowed = new Set(verdictParam.split(","))
      return HttpResponse.json({
        ...findingsFixture,
        findings: findingsFixture.findings.filter((f) => allowed.has(f.verdict)),
      })
    }),
  )

  renderApp("/projects/p-1/findings")
  const user = userEvent.setup()

  const summary = await screen.findByLabelText("判定サマリー")
  expect(summary).toHaveTextContent("1")

  await user.click(screen.getByLabelText("脆弱性あり (vulnerable)"))
  await user.click(screen.getByLabelText("判定不能 (inconclusive)"))

  expect(await screen.findByText("c-1")).toBeVisible()
  expect(verdictQueries).toContain("vulnerable,inconclusive")
  expect(screen.queryByText("c-2")).toBeNull()
  // Summary counts remain unchanged
  expect(within(summary).getAllByText("1")).toHaveLength(3)
})

it("distinguishes LLM notes from deterministic verdicts", async () => {
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "reporting" })),
    http.get(`${endpoint}/findings`, () => HttpResponse.json(findingsFixture)),
  )

  renderApp("/projects/p-1/findings")

  const noteText = await screen.findByText("この応答は脆弱性を示している")
  const noteContainer = noteText.closest("aside")!
  expect(within(noteContainer).getByText(/LLM による参考注記であり、判定結果ではありません/)).toBeVisible()

  const findingCard = noteContainer.closest("li")!
  expect(within(findingCard).getByText("判定不能 (inconclusive)")).toBeVisible()
  expect(within(findingCard).getByText("応答時間差が閾値未満でした。")).toBeVisible()
})

it("displays evidence exchanges in seq order with base64, truncation, and detail_error notices", async () => {
  const detailWithError = {
    ...findingDetailFixture,
    detail_error: "decryption_failed",
    exchanges: [
      findingDetailFixture.exchanges[2],
      findingDetailFixture.exchanges[0],
      findingDetailFixture.exchanges[1],
    ],
  }

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "reporting" })),
    http.get(`${endpoint}/findings`, () => HttpResponse.json(findingsFixture)),
    http.get(`${endpoint}/findings/f-1`, () => HttpResponse.json(detailWithError)),
  )

  renderApp("/projects/p-1/findings")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("button", { name: "証拠交信を表示 (3 件)" }))

  const ex1 = await screen.findByText("交信 #1")
  const ex2 = screen.getByText("交信 #2")
  const ex3 = screen.getByText("交信 #3")
  expect(ex1.compareDocumentPosition(ex2) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  expect(ex2.compareDocumentPosition(ex3) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()

  expect(screen.getByText("ex-audit-1")).toBeVisible()
  expect(screen.getByText("ex-audit-2")).toBeVisible()
  expect(screen.getByText("ex-audit-3")).toBeVisible()
  expect(screen.getByText(/計画エントリ位置 \(plan_index\): 0/)).toBeVisible()
  expect(screen.getByText(/計画エントリ位置 \(plan_index\): 1/)).toBeVisible()
  expect(screen.getByText(/計画エントリ位置 \(plan_index\): 2/)).toBeVisible()

  // base64 and truncation notices
  expect(screen.getByText("AQIDBA==")).toBeVisible()
  expect(screen.getAllByText(/base64（復号せずそのまま表示）/).length).toBeGreaterThanOrEqual(1)
  expect(screen.getByText(/切り詰め済み \(body_truncated\)/)).toBeVisible()

  // error_kind and detail_error
  expect(screen.getByText("timeout")).toBeVisible()
  expect(screen.getByText(/所見の詳細を読み込めませんでした \(decryption_failed\)/)).toBeVisible()
})
