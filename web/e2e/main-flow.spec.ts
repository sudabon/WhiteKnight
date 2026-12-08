import { readFileSync } from "node:fs"
import candidatesFixture from "../src/api/__fixtures__/candidates.json" with { type: "json" }
import { expect, test } from "./fixtures"
import { installMockServer, reportBytes } from "./mockServer"

test("completes the full operator workflow from login through report downloads and audit", async ({ page }) => {
  const mock = await installMockServer(page)

  // 1. Login
  await page.goto("/")
  await page.getByLabel("オペレータトークン").fill(mock.token)
  await page.getByRole("button", { name: "ログイン" }).click()
  await expect(page.getByRole("heading", { name: "プロジェクト一覧" })).toBeVisible()

  // 2. Create project
  await page.getByRole("link", { name: "プロジェクトを作成" }).click()
  await page.getByLabel(/プロジェクト名/).fill("shop-api")
  await page.getByLabel(/開始 URL/).fill("https://shop.example.com/")
  await page.getByLabel(/許可ドメイン/).fill("api.shop.example.com")
  await page.getByLabel(/ソース zip/).setInputFiles({
    name: "app.zip",
    mimeType: "application/zip",
    buffer: Buffer.from("PK\x03\x04"),
  })
  await page.getByLabel(/OpenAPI/).setInputFiles({
    name: "openapi.yaml",
    mimeType: "application/yaml",
    buffer: Buffer.from("openapi: 3.1.0\n"),
  })
  await page.getByRole("button", { name: "内容を確認して作成" }).click()
  const createDialog = page.getByRole("alertdialog")
  await expect(createDialog).toContainText("api.shop.example.com")
  await createDialog.getByRole("button", { name: "作成を確定" }).click()
  await expect(page.getByRole("heading", { name: "shop-api" })).toBeVisible()

  // 3. Start investigation -> awaiting_approval
  await page.getByRole("button", { name: "調査を開始" }).click()
  await expect(page.getByText("awaiting_approval")).toBeVisible({ timeout: 10000 })

  // 4. Register auth context in awaiting_approval (with replan notice dialog)
  await page.getByRole("link", { name: "認証コンテキスト" }).click()
  await page.getByLabel(/名前 \(name\)/).fill("userB")
  await page.getByLabel(/資格情報 \(secret\)/).fill("tok-userB-001")
  await page.getByRole("button", { name: "認証コンテキストを登録" }).click()
  const replanDialog = page.getByRole("alertdialog")
  await expect(replanDialog).toContainText("全候補の検証計画が再生成されます")
  await replanDialog.getByRole("button", { name: "変更を確定" }).click()
  await expect(page.getByText("Authorization: Bearer {{auth:userB}}")).toBeVisible()

  // 5. Candidates & Approvals: class approval, candidate approval, destructive individual approval
  await page.getByRole("link", { name: "候補と承認" }).click()
  await expect(page.getByText("Authorization: Bearer {{auth:userA}}")).toBeVisible()

  // 5a. Class approval (bola)
  const classSection = page.locator("section", { has: page.getByRole("heading", { name: "クラス単位の承認" }) })
  await classSection.getByLabel("bola", { exact: true }).check()
  await classSection.getByRole("button", { name: "選択したクラスを承認" }).click()
  await expect(page.getByText(/承認済み合計: 1 件/)).toBeVisible()

  // 5b. Candidate approval (c-4, invalidated -> re-approved with plan_hash)
  await page.getByRole("checkbox", { name: "候補 c-4 を選択" }).check()
  await page.getByRole("button", { name: /選択した候補を承認 \(1 件\)/ }).click()
  await expect(page.getByText(/承認済み合計: 2 件/)).toBeVisible()

  // 5c. Destructive candidate individual confirmation (c-2)
  await page.getByRole("button", { name: "c-2 を個別確認して承認" }).click()
  const destructiveDialog = page.getByRole("alertdialog")
  await expect(destructiveDialog).toContainText(candidatesFixture.candidates[1].plan!.plan_hash)
  await destructiveDialog.getByRole("checkbox").check()
  await destructiveDialog.getByRole("button", { name: "破壊的候補の承認を確定" }).click()
  await expect(page.getByText(/承認済み合計: 3 件/)).toBeVisible()

  // Verify received approval request bodies match spec
  expect(mock.receivedApprovals).toEqual([
    { classes: ["bola"] },
    {
      candidates: [
        { id: "c-4", plan_hash: candidatesFixture.candidates[3].plan!.plan_hash },
      ],
    },
    {
      candidates: [
        {
          id: "c-2",
          plan_hash: candidatesFixture.candidates[1].plan!.plan_hash,
          confirm_destructive: true,
        },
      ],
    },
  ])

  // 6. Start verification -> progress -> findings detail
  await page.getByRole("button", { name: "検証を開始" }).click()
  const verifyDialog = page.getByRole("alertdialog")
  await expect(verifyDialog).toContainText("承認済みの候補数: 3 件")
  await verifyDialog.getByRole("button", { name: "検証の開始を確定" }).click()

  await expect(page.getByText(/進捗:/)).toBeVisible()
  await expect(page.getByRole("heading", { name: "所見" })).toBeVisible({ timeout: 10000 })
  await page.getByRole("button", { name: "証拠交信を表示 (3 件)" }).click()
  await expect(page.getByText("ex-audit-1")).toBeVisible()
  await expect(page.getByText("ex-audit-3")).toBeVisible()

  // 7. Report generation & 3-format downloads (byte-for-byte match)
  await page.getByRole("link", { name: "レポート" }).click()
  await page.getByRole("button", { name: "レポートを生成" }).click()
  await expect(page.getByText("done")).toBeVisible()

  for (const [format, label] of [
    ["json", "JSON (json) をダウンロード"],
    ["markdown", "Markdown (markdown) をダウンロード"],
    ["html", "HTML (html) をダウンロード"],
  ] as const) {
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: label }).click(),
    ])
    const downloadPath = await download.path()
    expect(downloadPath).not.toBeNull()
    const content = readFileSync(downloadPath!)
    expect(content.equals(reportBytes[format])).toBe(true)
  }

  // 8. Audit log & LLM usage
  await page.getByRole("link", { name: "監査ログ" }).click()
  await expect(page.getByRole("heading", { name: "監査ログ" })).toBeVisible()
  await expect(page.getByText("記録されたイベント")).toBeVisible()

  await page.getByRole("link", { name: "LLM 使用量" }).click()
  await expect(page.getByRole("heading", { name: "LLM 使用量" })).toBeVisible()
  await expect(page.getByText("10.5 USD")).toBeVisible()
})
