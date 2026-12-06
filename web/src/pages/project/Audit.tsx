import { useInfiniteQuery } from "@tanstack/react-query"
import { useState } from "react"
import type { FormEvent } from "react"
import { useOutletContext } from "react-router"
import { listAudit } from "@/api/endpoints/audit"
import type { AuditFilter } from "@/api/endpoints/audit"
import { auditTypes } from "@/api/types"
import type { AuditType, Project } from "@/api/types"
import { ErrorPanel } from "@/components/ErrorPanel"
import { TextBlock } from "@/components/TextBlock"
import { Button } from "@/components/ui/button"
import { formatTime, localTimeToUTC } from "@/lib/time"

const labels: Record<AuditType, string> = {
  http_exchange: "HTTP 交信",
  scope_decision: "スコープ判定",
  approval: "承認",
  tool_invocation: "ツール呼び出し",
  state_transition: "状態遷移",
  auth_context_change: "認証コンテキスト変更",
}

export function Audit() {
  const { id } = useOutletContext<Project>()
  const [draftTypes, setDraftTypes] = useState<AuditType[]>([])
  const [filter, setFilter] = useState<AuditFilter>({ types: [], since: "", until: "" })
  const [formError, setFormError] = useState("")
  const query = useInfiniteQuery({
    queryKey: ["project-resources", id, "audit", filter],
    queryFn: ({ pageParam, signal }) => listAudit(id, filter, pageParam, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const since = localTimeToUTC(String(data.get("since") ?? ""))
    const until = localTimeToUTC(String(data.get("until") ?? ""))
    if (since && until && Date.parse(since) > Date.parse(until)) {
      setFormError("終了日時は開始日時以降を指定してください。")
      return
    }
    setFormError("")
    const next = { types: draftTypes, since: since ?? "", until: until ?? "" }
    if (JSON.stringify(filter) === JSON.stringify(next)) {
      void query.refetch()
    } else {
      setFilter(next)
    }
  }

  const events = query.data?.pages.flatMap((page) => page.events) ?? []
  return (
    <section className="grid min-w-0 gap-4" aria-labelledby="audit-heading">
      <h2 className="text-lg font-semibold" id="audit-heading">監査ログ</h2>
      <form className="grid gap-4 rounded-lg border border-border bg-card p-5" onSubmit={submit}>
        <fieldset className="grid gap-2 sm:grid-cols-2">
          <legend className="mb-2 text-sm font-medium">種別</legend>
          {auditTypes.map((type) => (
            <label key={type} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={draftTypes.includes(type)}
                onChange={(event) => {
                  const checked = event.currentTarget.checked
                  setDraftTypes((selected) => checked ? [...selected, type] : selected.filter((item) => item !== type))
                }}
              />
              <span>{labels[type]} ({type})</span>
            </label>
          ))}
        </fieldset>
        <div className="grid gap-3 sm:grid-cols-2">
          {(["since", "until"] as const).map((key) => (
            <label className="grid gap-1 text-sm font-medium" key={key}>
              {key === "since" ? "開始日時" : "終了日時"}
              <input name={key} type="datetime-local" className="min-h-10 rounded-md border border-border px-2" />
            </label>
          ))}
        </div>
        {formError && <ErrorPanel message={formError} />}
        <div><Button type="submit">絞り込む</Button></div>
      </form>
      {query.isPending && <p role="status" className="text-muted">監査ログを読み込んでいます…</p>}
      {query.error && <ErrorPanel error={query.error} />}
      {query.isSuccess && events.length === 0 && <p className="text-sm text-muted">監査イベントはありません。</p>}
      {events.length > 0 && (
        <ol className="grid gap-3">
          {events.map((event) => (
            <li key={event.id} className="grid min-w-0 gap-3 rounded-lg border border-border bg-card p-4">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
                <span className="font-semibold">{labels[event.type]} ({event.type})</span>
                <span className="text-muted">{formatTime(event.occurred_at)}</span>
                <span className="break-words">{event.actor.id ?? event.actor.kind}</span>
              </div>
              <TextBlock>{typeof event.summary === "string" ? event.summary : JSON.stringify(event.summary, null, 2)}</TextBlock>
              {event.detail_error ? (
                <p className="text-sm text-red-800">詳細を復号できませんでした ({event.detail_error})。</p>
              ) : (
                <details className="grid gap-2 text-sm">
                  <summary className="cursor-pointer font-medium text-primary">詳細を表示</summary>
                  <TextBlock>{JSON.stringify(event.detail, null, 2)}</TextBlock>
                </details>
              )}
            </li>
          ))}
        </ol>
      )}
      {query.hasNextPage && (
        <div>
          <Button variant="outline" disabled={query.isFetchingNextPage}
            onClick={() => { void query.fetchNextPage({ cancelRefetch: false }) }}>
            {query.isFetchingNextPage ? "読み込み中…" : "続きを読み込む"}
          </Button>
        </div>
      )}
    </section>
  )
}
