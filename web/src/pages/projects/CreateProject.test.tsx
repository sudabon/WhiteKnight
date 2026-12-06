import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it } from "vitest"
import project from "@/api/__fixtures__/project.json"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

beforeEach(() => tokenStore.set("create-project-test-token"))
afterEach(() => tokenStore.clear())

function makeZipFile() {
  return new File(["PK\x03\x04"], "app.zip", { type: "application/zip" })
}

function makeOpenApiFile() {
  return new File(["openapi: 3.1.0\n"], "openapi.yaml", { type: "application/yaml" })
}

function parseMultipart(contentType: string, body: string) {
  const match = /boundary=([^\s;]+)/.exec(contentType)
  if (!match) throw new Error(`Missing multipart boundary in ${contentType}`)
  const boundary = match[1].replace(/^"|"$/g, "")
  return body
    .split(`--${boundary}`)
    .slice(1, -1)
    .map((chunk) => {
      const normalized = chunk.replace(/^\r?\n/, "").replace(/\r?\n$/, "")
      const sep = normalized.indexOf("\r\n\r\n")
      const splitAt = sep >= 0 ? sep : normalized.indexOf("\n\n")
      const headerText = normalized.slice(0, splitAt)
      const value = normalized.slice(splitAt + (sep >= 0 ? 4 : 2))
      const nameMatch = /name="([^"]+)"/.exec(headerText)
      const filenameMatch = /filename="([^"]*)"/.exec(headerText)
      return {
        name: nameMatch?.[1] ?? "",
        filename: filenameMatch?.[1] ?? null,
        headerText,
        value,
      }
    })
}

it("builds a 3-part multipart request with filename-less metadata and omits optional defaults", async () => {
  let parts: ReturnType<typeof parseMultipart> = []

  server.use(
    http.post("*/api/v1/projects", async ({ request }) => {
      const contentType = request.headers.get("content-type") ?? ""
      const rawMultipart = await request.text()
      parts = parseMultipart(contentType, rawMultipart)
      return HttpResponse.json({ ...project, id: "p-1", name: "shop-api", state: "created" }, { status: 201 })
    }),
    http.get("*/api/v1/projects/p-1", () =>
      HttpResponse.json({ ...project, id: "p-1", name: "shop-api", state: "created" }),
    ),
  )

  renderApp("/projects/new")
  const user = userEvent.setup()

  await user.type(screen.getByLabelText(/プロジェクト名/), "shop-api")
  await user.type(screen.getByLabelText(/開始 URL/), "https://shop.example.com/")
  await user.type(screen.getByLabelText(/許可ドメイン/), "  api.shop.example.com  \n\n")
  await user.upload(screen.getByLabelText(/ソース zip/), makeZipFile())
  await user.upload(screen.getByLabelText(/OpenAPI/), makeOpenApiFile())
  await user.click(screen.getByRole("button", { name: "内容を確認して作成" }))

  const dialog = screen.getByRole("alertdialog")
  expect(within(dialog).getByText(/作成後はプロジェクト設定を変更できません/)).toBeVisible()
  expect(within(dialog).getByText(/能動送信を許可する唯一の根拠/)).toBeVisible()
  expect(within(dialog).getByText("api.shop.example.com")).toBeVisible()

  await user.click(within(dialog).getByRole("button", { name: "作成を確定" }))

  expect(await screen.findByRole("heading", { name: "shop-api" })).toBeVisible()
  expect(screen.getByText("created")).toBeVisible()
  expect(parts.map((p) => p.name)).toEqual(["metadata", "source_zip", "openapi_yaml"])
  expect(parts[0].filename).toBeNull()
  expect(JSON.parse(parts[0].value)).toEqual({
    name: "shop-api",
    start_url: "https://shop.example.com/",
    allowed_api_domains: ["api.shop.example.com"],
  })
  expect(parts[1].filename).not.toBeNull()
  expect(parts[2].filename).not.toBeNull()
})

it("shows source_zip error near the file input and preserves other inputs", async () => {
  server.use(
    http.post("*/api/v1/projects", () =>
      HttpResponse.json(
        {
          error: {
            code: "source_zip_unsafe_entry",
            message: 'entry "../evil.txt": parent directory reference',
            details: [
              { field: "allowed_api_domains[1]", reason: "invalid domain" },
            ],
          },
        },
        { status: 422 },
      ),
    ),
  )

  renderApp("/projects/new")
  const user = userEvent.setup()

  await user.type(screen.getByLabelText(/プロジェクト名/), "shop-api")
  await user.type(screen.getByLabelText(/開始 URL/), "https://shop.example.com/")
  await user.type(screen.getByLabelText(/許可ドメイン/), "api.shop.example.com\nbad domain")
  await user.upload(screen.getByLabelText(/ソース zip/), makeZipFile())
  await user.upload(screen.getByLabelText(/OpenAPI/), makeOpenApiFile())
  await user.click(screen.getByRole("button", { name: "内容を確認して作成" }))
  await user.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "作成を確定" }))

  const zipLabel = screen.getByLabelText(/ソース zip/).closest("label")!
  expect(await within(zipLabel).findByText("source_zip_unsafe_entry")).toBeVisible()
  expect(within(zipLabel).getByText(/entry "\.\.\/evil\.txt": parent directory reference/)).toBeVisible()

  const domainsLabel = screen.getByLabelText(/許可ドメイン/).closest("label")!
  expect(within(domainsLabel).getByText(/2 行目: invalid domain/)).toBeVisible()

  expect(screen.getByLabelText(/プロジェクト名/)).toHaveValue("shop-api")
  expect(screen.getByLabelText(/開始 URL/)).toHaveValue("https://shop.example.com/")
})

it("does not submit when the OpenAPI file is missing", async () => {
  let requests = 0
  server.use(
    http.post("*/api/v1/projects", () => {
      requests++
      return HttpResponse.json(project, { status: 201 })
    }),
  )

  renderApp("/projects/new")
  const user = userEvent.setup()

  await user.type(screen.getByLabelText(/プロジェクト名/), "shop-api")
  await user.type(screen.getByLabelText(/開始 URL/), "https://shop.example.com/")
  await user.type(screen.getByLabelText(/許可ドメイン/), "api.shop.example.com")
  await user.upload(screen.getByLabelText(/ソース zip/), makeZipFile())
  await user.click(screen.getByRole("button", { name: "内容を確認して作成" }))

  expect(screen.getByText(/OpenAPI ファイルを選択してください/)).toBeVisible()
  expect(screen.queryByRole("alertdialog")).toBeNull()
  expect(requests).toBe(0)
})
