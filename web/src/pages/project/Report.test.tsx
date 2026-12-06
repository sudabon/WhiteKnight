import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import project from "@/api/__fixtures__/project.json"
import reportFixture from "@/api/__fixtures__/report.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("report-test-token"))
afterEach(() => {
  vi.restoreAllMocks()
  tokenStore.clear()
})

it("generates reports for selected formats, shows generation and counts, and refreshes state to done", async () => {
  let postedBody: unknown = null
  let currentState = "reporting"

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: currentState })),
    http.post(`${endpoint}/report`, async ({ request }) => {
      postedBody = await request.json()
      currentState = "done"
      return HttpResponse.json(
        { ...reportFixture, formats: ["json", "html"] },
        { status: 201 },
      )
    }),
  )

  renderApp("/projects/p-1/report")
  const user = userEvent.setup()

  // Uncheck markdown so only json and html remain selected
  await user.click(await screen.findByLabelText("Markdown (markdown)"))
  await user.click(screen.getByRole("button", { name: "レポートを生成" }))

  const result = await screen.findByRole("status")
  expect(result).toHaveTextContent("世代: 1")
  expect(result).toHaveTextContent("vulnerable: 1")
  expect(await screen.findByText("done")).toBeVisible()
  expect(postedBody).toEqual({ formats: ["json", "html"] })
})

it("downloads HTML report with Authorization as application/octet-stream without inserting markup into DOM", async () => {
  let receivedAuth: string | null = null
  const createdBlobs: Blob[] = []
  const createObjectURL = vi.spyOn(URL, "createObjectURL").mockImplementation((obj: Blob | MediaSource) => {
    if (obj instanceof Blob) createdBlobs.push(obj)
    return "blob:whiteknight-test-url"
  })
  const revokeObjectURL = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {})
  const anchorClick = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {})

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "done" })),
    http.get(`${endpoint}/report/html`, ({ request }) => {
      receivedAuth = request.headers.get("Authorization")
      return new HttpResponse(
        '<!doctype html><html><body><div id="injected-report">REPORT</div><script>alert(1)</script></body></html>',
        {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Disposition": 'attachment; filename="whiteknight-p-1-gen1.html"',
          },
        },
      )
    }),
  )

  const { container } = renderApp("/projects/p-1/report")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("button", { name: "HTML (html) をダウンロード" }))

  expect(receivedAuth).toBe("Bearer report-test-token")
  expect(createObjectURL).toHaveBeenCalledTimes(1)
  expect(createdBlobs).toHaveLength(1)
  expect(createdBlobs[0].type).toBe("application/octet-stream")
  expect(anchorClick).toHaveBeenCalledTimes(1)
  expect(revokeObjectURL).toHaveBeenCalledWith("blob:whiteknight-test-url")
  expect(container.querySelector("#injected-report")).toBeNull()
  expect(container.querySelectorAll("script")).toHaveLength(0)
})

it("shows missing-format message on 404 without saving a file, and shows conflict on report_in_progress", async () => {
  const createObjectURL = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:unused")

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "done" })),
    http.get(`${endpoint}/report/markdown`, () =>
      HttpResponse.json(
        { error: { code: "not_found", message: "report format not found" } },
        { status: 404 },
      ),
    ),
    http.post(`${endpoint}/report`, () =>
      HttpResponse.json(
        { error: { code: "report_in_progress", message: "report generation already running" } },
        { status: 409 },
      ),
    ),
  )

  renderApp("/projects/p-1/report")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("button", { name: "Markdown (markdown) をダウンロード" }))
  expect(await screen.findByText(/最新世代に Markdown \(markdown\) 形式のレポートはありません/)).toBeVisible()
  expect(createObjectURL).not.toHaveBeenCalled()

  await user.click(screen.getByRole("button", { name: "レポートを生成" }))
  expect(await screen.findByText(/他のレポート生成が実行中です/)).toBeVisible()
})
