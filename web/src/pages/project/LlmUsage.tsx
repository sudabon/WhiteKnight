import { useQuery } from "@tanstack/react-query"
import { useOutletContext } from "react-router"
import { fetchChecked } from "@/api/client"
import { projectPath } from "@/api/endpoints/projects"
import { isLlmUsage, llmStages, usageFields } from "@/api/types"
import type { Project } from "@/api/types"
import { ErrorPanel } from "@/components/ErrorPanel"

const stageLabels = { investigating: "調査", verifying: "検証", reporting: "レポート" }
const countLabels = {
  calls: "呼び出し", succeeded: "成功", failed: "失敗",
  input_tokens: "入力トークン", output_tokens: "出力トークン",
  estimated_calls: "推定を含む呼び出し", duration_ms: "所要時間 (ms)",
}

export function LlmUsage() {
  const { id } = useOutletContext<Project>()
  const query = useQuery({
    queryKey: ["project-resources", id, "llm-usage"],
    queryFn: ({ signal }) => fetchChecked(`${projectPath(id)}/llm-usage`, isLlmUsage, { signal }),
  })
  if (query.isPending) return <p role="status" className="text-muted">LLM 使用量を読み込んでいます…</p>
  if (query.isError) return <ErrorPanel error={query.error} />
  const usage = query.data

  return (
    <section className="grid min-w-0 gap-4" aria-labelledby="usage-heading">
      <h2 id="usage-heading" className="text-lg font-semibold">LLM 使用量</h2>
      <div className="grid gap-4 rounded-lg border border-border bg-card p-5 text-sm">
        <div className="flex flex-wrap items-baseline gap-x-6 gap-y-2">
          <p>{usage.llm_enabled ? "LLM は有効です。" : "LLM は無効です。"}</p>
          <p>モデル <code className="ml-1 break-words">{usage.model || "—"}</code></p>
          {usage.has_estimated && <p className="font-medium text-amber-900">推定値を含みます。</p>}
        </div>
        <h3 className="font-semibold">合計</h3>
        <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          {usageFields.map((key) => (
            <div key={key} className="border-t border-border pt-2">
              <dt className="text-xs text-muted">{countLabels[key]}</dt>
              <dd className="mt-1 text-base font-semibold tabular-nums">{usage.totals[key]}</dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="overflow-auto rounded-lg border border-border bg-card">
        <table aria-label="工程別使用量" className="w-full text-left text-sm">
          <thead className="bg-background text-xs text-muted">
            <tr>
              <th className="px-4 py-3" scope="col">工程</th>
              {usageFields.map((key) => <th key={key} className="px-4 py-3" scope="col">{countLabels[key]}</th>)}
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {llmStages.map((stage) => {
              const counts = usage.by_stage.find((entry) => entry.stage === stage)
              return (
                <tr key={stage}>
                  <th className="px-4 py-3 font-medium" scope="row">{stageLabels[stage]} ({stage})</th>
                  {usageFields.map((key) => <td key={key} className="px-4 py-3 tabular-nums">{counts?.[key] ?? "—"}</td>)}
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {usage.cost_forecasts.length > 0 && (
        <section className="grid gap-3">
          <h3 className="font-semibold">費用予測</h3>
          {usage.cost_forecasts.map((forecast) => (
            <div key={forecast.pricing} className="grid gap-3 rounded-lg border border-border bg-card p-5 text-sm">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h4 className="break-words font-semibold">{forecast.pricing}</h4>
                <span className="font-semibold tabular-nums">{forecast.total} {forecast.currency}</span>
              </div>
              <dl className="grid gap-3 sm:grid-cols-2">
                <div><dt className="text-muted">入力単価 (100 万トークン)</dt><dd>{forecast.input_per_1m} {forecast.currency}</dd></div>
                <div><dt className="text-muted">出力単価 (100 万トークン)</dt><dd>{forecast.output_per_1m} {forecast.currency}</dd></div>
                {llmStages.map((stage) => (
                  <div key={stage}>
                    <dt className="text-muted">{stageLabels[stage]} ({stage})</dt>
                    <dd>{forecast.by_stage[stage]} {forecast.currency}</dd>
                  </div>
                ))}
              </dl>
            </div>
          ))}
        </section>
      )}
    </section>
  )
}
