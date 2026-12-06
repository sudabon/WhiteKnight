import { useMutation, useQueryClient } from "@tanstack/react-query"
import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import { ApiError, apiFetch } from "@/api/client"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { mapFieldErrors, refreshOnInvalidState } from "@/lib/formErrors"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"
import { QueryClientProvider } from "@tanstack/react-query"
import { render } from "@testing-library/react"
import { createQueryClient } from "@/api/queryClient"

beforeEach(() => tokenStore.set("errors-test-token"))
afterEach(() => tokenStore.clear())

it("refetches project state and updates controls on 409 invalid_state", async () => {
  let currentState = "created"
  server.use(
    http.get("*/api/v1/projects/p-1", () => HttpResponse.json({ ...project, state: currentState })),
    http.post("*/api/v1/projects/p-1/cancel", () => {
      currentState = "done"
      return HttpResponse.json(
        { error: { code: "invalid_state", message: "project is already done" } },
        { status: 409 },
      )
    }),
  )

  renderApp("/projects/p-1")
  const user = userEvent.setup()
  await user.click(await screen.findByRole("button", { name: "プロジェクトを取り消す" }))
  await user.click(screen.getByRole("button", { name: "取り消しを確定" }))

  expect(await screen.findByText("done")).toBeVisible()
  expect(screen.getByRole("alert")).toHaveTextContent("invalid_state")
  expect(screen.getByRole("alert")).toHaveTextContent("project is already done")
  expect(screen.getByRole("button", { name: "プロジェクトを取り消す" })).toBeDisabled()
})

it("prevents duplicate requests while a state-changing mutation is pending", async () => {
  let requests = 0
  let finish: (() => void) | undefined
  const gate = new Promise<void>((resolve) => { finish = resolve })
  server.use(
    http.post("*/api/v1/projects/p-1/approvals", async () => {
      requests++
      await gate
      return HttpResponse.json({ ok: true })
    }),
  )

  function ActionProbe() {
    const queryClient = useQueryClient()
    const mutation = useMutation({
      mutationFn: () => apiFetch("/projects/p-1/approvals", { method: "POST" }),
      onError: (err) => { refreshOnInvalidState(queryClient, "p-1", err) },
    })
    return (
      <Button type="button" disabled={mutation.isPending} onClick={() => mutation.mutate()}>
        承認する
      </Button>
    )
  }

  render(
    <QueryClientProvider client={createQueryClient()}>
      <ActionProbe />
    </QueryClientProvider>,
  )
  const user = userEvent.setup()
  const button = screen.getByRole("button", { name: "承認する" })
  await user.click(button)
  expect(button).toBeDisabled()
  await user.click(button)
  finish?.()
  expect(requests).toBe(1)
})

it("shows 502 status without rendering HTML response body as markup", async () => {
  const htmlBody = "<html><script>alert(1)</script></html>"
  server.use(
    http.get("*/api/v1/projects", () => HttpResponse.html(htmlBody, { status: 502 })),
  )
  const { container } = renderApp("/projects")
  const alert = await screen.findByRole("alert")
  expect(alert).toHaveTextContent("http_502")
  expect(alert).toHaveTextContent("502")
  expect(container.querySelectorAll("script")).toHaveLength(0)
})

it("maps 422 details to fields and lists unmatched details in ErrorPanel", () => {
  const err = new ApiError(422, "invalid_request", "validation failed", [
    { field: "name", reason: "must not be empty" },
    { field: "unknown_field", reason: "unexpected" },
  ])
  const mapped = mapFieldErrors(err, (field) => (field === "name" ? "name" : null))
  expect(mapped.byField).toEqual({ name: ["must not be empty"] })
  expect(mapped.unmatched).toEqual([{ field: "unknown_field", reason: "unexpected" }])

  render(<ErrorPanel error={err} details={mapped.unmatched} />)
  const alert = screen.getByRole("alert")
  expect(alert).toHaveTextContent("invalid_request")
  expect(alert).toHaveTextContent("unknown_field — unexpected")
  expect(alert).not.toHaveTextContent("must not be empty")
})
