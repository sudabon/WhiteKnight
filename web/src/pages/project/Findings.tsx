import { useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { useLocation, useOutletContext } from "react-router"
import { getFindingDetail, listFindings } from "@/api/endpoints/verify"
import { verdicts } from "@/api/types"
import type { ExchangeView, FindingView, Project, Verdict } from "@/api/types"
import { BodyView } from "@/components/BodyView"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { canPollVerifyProgress, getStateActions } from "@/domain/stateActions"
import { formatTime } from "@/lib/time"

const verdictLabels: Record<Verdict, string> = {
  vulnerable: "脆弱性あり (vulnerable)",
  not_vulnerable: "問題なし (not_vulnerable)",
  inconclusive: "判定不能 (inconclusive)",
}

function renderHeaders(headers: Record<string, string[]>) {
  const entries = Object.entries(headers)
  if (entries.length === 0) return <p className="text-xs text-muted">(ヘッダなし)</p>
  return (
    <ul className="grid gap-0.5 font-mono text-xs">
      {entries.flatMap(([name, values]) =>
        values.map((value, idx) => (
          <li key={`${name}-${idx}`} className="break-all">
            {name}: {value}
          </li>
        )),
      )}
    </ul>
  )
}

function ExchangeCard({ exchange }: { exchange: ExchangeView }) {
  return (
    <li className="grid gap-3 rounded-md border border-border bg-background p-4 text-xs">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span className="font-semibold">交信 #{exchange.seq}</span>
        <span>計画エントリ位置 (plan_index): {exchange.plan_index ?? "—"}</span>
        <span>認証コンテキスト: <code>{exchange.auth_ctx}</code></span>
        <span>監査交信 ID: <code className="break-all">{exchange.audit_exchange_id ?? "—"}</code></span>
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-muted tabular-nums">
        <span>送信開始: {formatTime(exchange.started_at)}</span>
        <span>所要時間: {exchange.duration_ms} ms</span>
        <span>
          ネットワーク計測: {exchange.network_duration_ms !== null ? `${exchange.network_duration_ms} ms` : "—"}
        </span>
      </div>
      {exchange.detail_error && (
        <p className="text-red-800">
          この交信の詳細を読み込めませんでした ({exchange.detail_error})。
        </p>
      )}
      {exchange.request && (
        <div className="grid gap-2 rounded border border-border bg-card p-3">
          <p className="font-semibold">要求 (Request)</p>
          <p className="font-mono break-all">
            {exchange.request.method} {exchange.request.url}
          </p>
          {renderHeaders(exchange.request.headers)}
          <BodyView
            body={exchange.request.body}
            encoding={exchange.request.body_encoding}
            truncated={exchange.request.body_truncated}
          />
        </div>
      )}
      {exchange.response ? (
        <div className="grid gap-2 rounded border border-border bg-card p-3">
          <p className="font-semibold">応答 (Response) — HTTP {exchange.response.status}</p>
          {renderHeaders(exchange.response.headers)}
          <BodyView
            body={exchange.response.body}
            encoding={exchange.response.body_encoding}
            truncated={exchange.response.body_truncated}
          />
        </div>
      ) : exchange.error_kind ? (
        <div className="rounded border border-amber-300 bg-amber-50 p-3 text-amber-950">
          通信エラー種別 (error_kind): <code className="font-semibold">{exchange.error_kind}</code>
        </div>
      ) : null}
    </li>
  )
}

function FindingDetailPanel({ projectId, findingId }: { projectId: string; findingId: string }) {
  const detailQuery = useQuery({
    queryKey: ["project-resources", projectId, "finding-detail", findingId],
    queryFn: ({ signal }) => getFindingDetail(projectId, findingId, signal),
  })

  if (detailQuery.isPending) return <p role="status" className="text-xs text-muted">証拠交信を読み込んでいます…</p>
  if (detailQuery.error) return <ErrorPanel error={detailQuery.error} />
  const detail = detailQuery.data
  const orderedExchanges = [...detail.exchanges].sort((a, b) => a.seq - b.seq)

  return (
    <div className="grid gap-3 border-t border-border pt-3">
      {detail.detail_error && (
        <p className="text-xs font-medium text-red-800">
          所見の詳細を読み込めませんでした ({detail.detail_error})。
        </p>
      )}
      <h4 className="text-xs font-semibold">証拠交信 ({orderedExchanges.length} 件・送信順)</h4>
      {orderedExchanges.length === 0 ? (
        <p className="text-xs text-muted">記録された証拠交信はありません。</p>
      ) : (
        <ol className="grid gap-3">
          {orderedExchanges.map((ex) => (
            <ExchangeCard key={ex.seq} exchange={ex} />
          ))}
        </ol>
      )}
    </div>
  )
}

function FindingCard({ projectId, finding }: { projectId: string; finding: FindingView }) {
  const [expanded, setExpanded] = useState(false)
  const isVulnerable = finding.verdict === "vulnerable"

  return (
    <li
      className={
        isVulnerable
          ? "grid min-w-0 gap-3 rounded-lg border-2 border-red-400 bg-card p-5 text-sm"
          : "grid min-w-0 gap-3 rounded-lg border border-border bg-card p-5 text-sm"
      }
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={
              isVulnerable
                ? "rounded bg-red-100 px-2.5 py-0.5 text-xs font-semibold text-red-900"
                : finding.verdict === "inconclusive"
                  ? "rounded bg-amber-100 px-2.5 py-0.5 text-xs font-semibold text-amber-950"
                  : "rounded bg-emerald-100 px-2.5 py-0.5 text-xs font-semibold text-emerald-900"
            }
          >
            {verdictLabels[finding.verdict]}
          </span>
          <code className="font-semibold">{finding.candidate_id}</code>
          <span className="rounded bg-background px-2 py-0.5 font-mono text-xs">{finding.class}</span>
          <span className="rounded bg-background px-2 py-0.5 text-xs">暫定重大度: {finding.tentative_severity}</span>
          {finding.destructive && (
            <span className="rounded bg-red-100 px-2 py-0.5 text-xs font-semibold text-red-900">破壊的</span>
          )}
        </div>
        <Button type="button" variant="outline" onClick={() => setExpanded((prev) => !prev)}>
          {expanded ? "証拠交信を閉じる" : `証拠交信を表示 (${finding.exchange_count} 件)`}
        </Button>
      </div>

      <dl className="grid gap-2 text-xs sm:grid-cols-2">
        <div>
          <dt className="text-muted">エンドポイント ID</dt>
          <dd className="font-mono break-all">{finding.endpoint_id}</dd>
        </div>
        <div>
          <dt className="text-muted">ソース位置 (source_ref)</dt>
          <dd className="font-mono break-all">
            {finding.source_ref.file}:{finding.source_ref.line}
          </dd>
        </div>
        <div>
          <dt className="text-muted">理由コード (reason_code)</dt>
          <dd className="font-mono">{finding.reason_code ?? "—"}</dd>
        </div>
        <div>
          <dt className="text-muted">証拠交信件数 / 実行期間</dt>
          <dd className="tabular-nums">
            {finding.exchange_count} 件 ({formatTime(finding.started_at)} 〜 {formatTime(finding.finished_at)})
          </dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="text-muted">計画ハッシュ (plan_hash)</dt>
          <dd className="font-mono break-all">{finding.plan_hash}</dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="text-muted">判定根拠 (reasoning)</dt>
          <dd className="whitespace-pre-wrap break-words">{finding.reasoning ?? "—"}</dd>
        </div>
      </dl>

      {finding.detail_error && (
        <p className="rounded bg-red-50 p-2 text-xs text-red-900">
          詳細を読み込めませんでした ({finding.detail_error})。
        </p>
      )}

      {finding.llm_note && (
        <aside className="grid gap-1 rounded-md border border-slate-300 bg-slate-50 p-3 text-xs">
          <p className="font-semibold text-slate-800">
            LLM 注記（LLM による参考注記であり、判定結果ではありません）
            {finding.llm_note.model ? ` — model: ${finding.llm_note.model}` : ""}
          </p>
          <p className="whitespace-pre-wrap break-words text-slate-900">{finding.llm_note.text}</p>
        </aside>
      )}

      {expanded && <FindingDetailPanel projectId={projectId} findingId={finding.id} />}
    </li>
  )
}

export function Findings() {
  const project = useOutletContext<Project>()
  const { id, state } = project
  const location = useLocation()
  const navState = location.state as { startedCandidateCount?: number } | null
  const actions = getStateActions(state)
  const isVerifying = canPollVerifyProgress(state)

  const [selectedVerdicts, setSelectedVerdicts] = useState<Verdict[]>([])

  const query = useQuery({
    queryKey: ["project-resources", id, "findings", isVerifying ? [] : selectedVerdicts],
    queryFn: ({ signal }) => listFindings(id, isVerifying ? [] : selectedVerdicts, signal),
    enabled: isVerifying || actions.viewFindings,
    refetchInterval: isVerifying ? 2000 : false,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
  })

  if (isVerifying) {
    const progress = query.data?.progress
    const candidateCount = navState?.startedCandidateCount ?? progress?.total
    return (
      <section className="grid min-w-0 gap-4" aria-labelledby="findings-heading">
        <h2 id="findings-heading" className="text-lg font-semibold">検証の進捗</h2>
        <div role="status" className="grid gap-2 rounded-lg border border-blue-200 bg-blue-50 p-5 text-sm text-blue-950">
          <p className="font-semibold">検証を実行中です (verifying)</p>
          {candidateCount !== undefined && <p>対象候補数: {candidateCount} 件</p>}
          {progress ? (
            <p className="text-base font-semibold tabular-nums">
              進捗: {progress.completed}/{progress.total}
            </p>
          ) : (
            <p>進捗を取得しています…</p>
          )}
        </div>
        {query.error && <ErrorPanel error={query.error} />}
      </section>
    )
  }

  if (!actions.viewFindings) {
    return (
      <section className="grid min-w-0 gap-4" aria-labelledby="findings-heading">
        <h2 id="findings-heading" className="text-lg font-semibold">所見</h2>
        <p className="rounded-lg border border-border bg-card p-5 text-sm text-muted">
          {state === "failed" || state === "cancelled"
            ? "この状態では所見を閲覧できません。詳細は監査ログで確認してください。"
            : "検証が完了すると所見が表示されます。"}
        </p>
      </section>
    )
  }

  const summary = query.data?.summary
  const findings = query.data?.findings ?? []

  return (
    <section className="grid min-w-0 gap-5" aria-labelledby="findings-heading">
      <h2 id="findings-heading" className="text-lg font-semibold">所見</h2>

      {query.isPending && <p role="status" className="text-muted">所見を読み込んでいます…</p>}
      {query.error && <ErrorPanel error={query.error} />}

      {summary && (
        <dl className="grid gap-3 rounded-lg border border-border bg-card p-5 sm:grid-cols-3" aria-label="判定サマリー">
          <div className="rounded border border-red-200 bg-red-50 p-3">
            <dt className="text-xs font-medium text-red-900">脆弱性あり (vulnerable)</dt>
            <dd className="mt-1 text-xl font-semibold tabular-nums text-red-950">{summary.vulnerable}</dd>
          </div>
          <div className="rounded border border-amber-200 bg-amber-50 p-3">
            <dt className="text-xs font-medium text-amber-900">判定不能 (inconclusive)</dt>
            <dd className="mt-1 text-xl font-semibold tabular-nums text-amber-950">{summary.inconclusive}</dd>
          </div>
          <div className="rounded border border-emerald-200 bg-emerald-50 p-3">
            <dt className="text-xs font-medium text-emerald-900">問題なし (not_vulnerable)</dt>
            <dd className="mt-1 text-xl font-semibold tabular-nums text-emerald-950">{summary.not_vulnerable}</dd>
          </div>
        </dl>
      )}

      <fieldset className="flex flex-wrap gap-4 rounded-lg border border-border bg-card p-4 text-sm">
        <legend className="px-1 text-xs font-medium text-muted">判定で絞り込む</legend>
        {verdicts.map((v) => (
          <label key={v} className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={selectedVerdicts.includes(v)}
              onChange={(event) => {
                const checked = event.currentTarget.checked
                setSelectedVerdicts((prev) =>
                  checked ? [...prev, v] : prev.filter((item) => item !== v),
                )
              }}
            />
            <span>{verdictLabels[v]}</span>
          </label>
        ))}
      </fieldset>

      {query.isSuccess && findings.length === 0 && (
        <p className="rounded-lg border border-border bg-card p-5 text-sm text-muted">
          該当する所見はありません。
        </p>
      )}

      {findings.length > 0 && (
        <ol className="grid gap-4">
          {findings.map((finding) => (
            <FindingCard key={finding.id} projectId={id} finding={finding} />
          ))}
        </ol>
      )}
    </section>
  )
}
