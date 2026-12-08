import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

beforeEach(() => tokenStore.set("list-test-token"))
afterEach(() => tokenStore.clear())

it("loads the next cursor and appends projects in the server's order", async () => {
  const queries: string[] = []
  server.use(http.get("*/api/v1/projects", ({ request }) => {
    const url = new URL(request.url)
    queries.push(url.search)
    if (url.searchParams.get("cursor") === "c1") {
      return HttpResponse.json({
        items: [{ ...project, id: "p-2", name: "2 件目" }], next_cursor: null,
      })
    }
    return HttpResponse.json({ items: [project], next_cursor: "c1" })
  }))
  renderApp("/projects")
  expect(await screen.findByRole("link", { name: project.name })).toHaveAttribute("href", "/projects/p-1")
  await userEvent.click(screen.getByRole("button", { name: "続きを読み込む" }))
  expect(await screen.findByRole("link", { name: "2 件目" })).toBeVisible()
  const links = within(screen.getByRole("table")).getAllByRole("link")
  expect(links.map((link) => link.textContent)).toEqual([project.name, "2 件目"])
  expect(queries).toEqual(["", "?cursor=c1"])
  expect(screen.queryByRole("button", { name: "続きを読み込む" })).toBeNull()
})

it("requests the selected state and replaces the previous list", async () => {
  server.use(http.get("*/api/v1/projects", ({ request }) => {
    const state = new URL(request.url).searchParams.get("state")
    const items = state === "awaiting_approval"
      ? [{ ...project, id: "p-2", name: "承認を待つプロジェクト", state }]
      : [project]
    return HttpResponse.json({ items, next_cursor: null })
  }))
  renderApp("/projects")
  expect(await screen.findByRole("link", { name: project.name })).toBeVisible()
  await userEvent.selectOptions(screen.getByLabelText("状態で絞り込む"), "awaiting_approval")
  expect(await screen.findByRole("link", { name: "承認を待つプロジェクト" })).toBeVisible()
  expect(screen.queryByRole("link", { name: project.name })).toBeNull()
})
