import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, expect, it } from "vitest"
import audit from "@/api/__fixtures__/audit.json"
import authContexts from "@/api/__fixtures__/auth-contexts.json"
import candidates from "@/api/__fixtures__/candidates.json"
import findingDetail from "@/api/__fixtures__/finding-detail.json"
import findings from "@/api/__fixtures__/findings.json"
import usage from "@/api/__fixtures__/llm-usage.json"
import project from "@/api/__fixtures__/project.json"
import report from "@/api/__fixtures__/report.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const markup = "<script>alert(1)</script><img src=x onerror=alert(2)>"
const svgPayload = '"><svg onload=alert(1)>'
const targetUrl = "https://api.example.com/orders/1"
const javascriptUrl = "javascript:alert(1)"
const endpoint = "*/api/v1/projects/p-1"

afterEach(() => tokenStore.clear())

function expectTextOnly(container: HTMLElement) {
  expect(container.querySelectorAll("script, svg, img, iframe")).toHaveLength(0)
  for (const element of container.querySelectorAll("*")) {
    expect(element.getAttributeNames().filter((key) => key.startsWith("on"))).toEqual([])
    for (const key of ["href", "src"]) {
      const value = element.getAttribute(key)
      if (value !== null) expect(new URL(value, location.href).origin).toBe(location.origin)
    }
  }
}

function setupTaintedHandlers(state = "done") {
  const taintedProject = {
    ...project,
    state,
    name: svgPayload,
    start_url: targetUrl,
    created_by: javascriptUrl,
    failure: { code: "err", message: markup },
  }
  const taintedAuthContexts = {
    auth_contexts: [
      {
        ...authContexts.auth_contexts[0],
        name: svgPayload,
        credential_preview: [{ name: "Authorization", value: markup }],
        known_object_ids: { order: [javascriptUrl, targetUrl] },
        created_by: markup,
      },
    ],
  }
  const taintedCandidates = {
    ...candidates,
    candidates: [
      {
        ...candidates.candidates[0],
        rationale: markup,
        plan: {
          ...candidates.candidates[0].plan!,
          base_url: targetUrl,
          requests: [
            {
              ...candidates.candidates[0].plan!.requests[0],
              url: targetUrl,
              headers: [{ name: "X-Test", value: svgPayload }],
              body: markup,
              note: javascriptUrl,
            },
          ],
        },
      },
    ],
    warnings: [
      {
        ...candidates.warnings[0],
        message: markup,
        endpoint_id: javascriptUrl,
      },
    ],
    object_types: [
      {
        ...candidates.object_types[0],
        kind: svgPayload,
      },
    ],
  }
  const taintedFindings = {
    ...findings,
    findings: [
      {
        ...findings.findings[0],
        reasoning: markup,
        llm_note: { origin: "llm", text: svgPayload, model: javascriptUrl },
      },
    ],
  }
  const taintedFindingDetail = {
    ...findingDetail,
    reasoning: markup,
    exchanges: [
      {
        ...findingDetail.exchanges[0],
        request: {
          ...findingDetail.exchanges[0].request!,
          url: targetUrl,
          body: javascriptUrl,
        },
        response: {
          ...findingDetail.exchanges[0].response!,
          body: markup,
        },
      },
    ],
  }

  server.use(
    http.get("*/api/v1/projects", () =>
      HttpResponse.json({ items: [taintedProject], next_cursor: null }),
    ),
    http.get(endpoint, () => HttpResponse.json(taintedProject)),
    http.get(`${endpoint}/auth-contexts`, () => HttpResponse.json(taintedAuthContexts)),
    http.get(`${endpoint}/candidates`, () => HttpResponse.json(taintedCandidates)),
    http.get(`${endpoint}/findings`, () => HttpResponse.json(taintedFindings)),
    http.get(`${endpoint}/findings/f-1`, () => HttpResponse.json(taintedFindingDetail)),
    http.post(`${endpoint}/report`, () =>
      HttpResponse.json({ ...report, generated_by: markup }, { status: 201 }),
    ),
    http.get(`${endpoint}/audit`, () =>
      HttpResponse.json({
        events: [{ ...audit.events[0], summary: markup, detail: { url: targetUrl, js: javascriptUrl } }],
        next_cursor: null,
      }),
    ),
    http.get(`${endpoint}/llm-usage`, () =>
      HttpResponse.json({ ...usage, model: javascriptUrl }),
    ),
  )
}

it.each([
  { path: "/projects", expected: svgPayload },
  { path: "/projects/p-1", expected: targetUrl },
  { path: "/projects/p-1/auth-contexts", expected: `Authorization: ${markup}` },
  { path: "/projects/p-1/candidates", expected: targetUrl },
  { path: "/projects/p-1/findings", expected: markup },
  { path: "/projects/p-1/audit", expected: markup },
  { path: "/projects/p-1/llm-usage", expected: javascriptUrl },
])("renders tainted server data strictly as plain text on $path", async ({ path, expected }) => {
  tokenStore.set("display-test-token")
  setupTaintedHandlers("done")
  const { container } = renderApp(path)
  const matches = await screen.findAllByText(expected, { exact: true })
  expect(matches.length).toBeGreaterThanOrEqual(1)
  expectTextOnly(container)
})

it("renders tainted evidence exchange response body and report metadata strictly as text", async () => {
  tokenStore.set("display-test-token")
  setupTaintedHandlers("done")
  const { container } = renderApp("/projects/p-1/findings")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("button", { name: /証拠交信を表示/ }))
  expect(await screen.findByText(`GET ${targetUrl}`)).toBeVisible()
  expect(screen.getAllByText(markup).length).toBeGreaterThanOrEqual(1)
  expect(screen.getByText(javascriptUrl)).toBeVisible()
  expectTextOnly(container)
})

it("renders tainted report generation result as plain text", async () => {
  tokenStore.set("display-test-token")
  setupTaintedHandlers("reporting")
  const { container } = renderApp("/projects/p-1/report")
  const user = userEvent.setup()

  await user.click(await screen.findByRole("button", { name: "レポートを生成" }))
  expect(await screen.findByRole("status")).toHaveTextContent(markup)
  expectTextOnly(container)
})

it("shows the proxy error's status without rendering the response body", async () => {
  tokenStore.set("display-test-token")
  server.use(http.get("*/api/v1/projects", () => HttpResponse.html(markup, { status: 502 })))
  const { container } = renderApp("/projects")
  expect(await screen.findByRole("alert")).toHaveTextContent("http_502")
  expect(container).not.toHaveTextContent(markup)
  expectTextOnly(container)
})
