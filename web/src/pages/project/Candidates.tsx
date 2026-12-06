import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"
import { useOutletContext } from "react-router"
import { ApiError } from "@/api/client"
import { getCandidates, postApprovals } from "@/api/endpoints/candidates"
import { approvalStatuses, warningSources } from "@/api/types"
import type {
  ApprovalStatus,
  ApproveResponse,
  CandidateItem,
  Project,
  WarningSource,
} from "@/api/types"
import { tokenStore } from "@/auth/tokenStore"
import { DryRunRequestList } from "@/components/DryRunRequestList"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { buildCandidateApproval, buildClassApproval } from "@/domain/approval"
import { getStateActions } from "@/domain/stateActions"
import { refreshOnInvalidState } from "@/lib/formErrors"
import { formatTime } from "@/lib/time"
import { DestructiveApprovalDialog } from "@/pages/project/DestructiveApprovalDialog"
import { StartVerifyDialog } from "@/pages/project/StartVerifyDialog"

const warningSourceLabels: Record<WarningSource, string> = {
  normalization: "正規化 (normalization)",
  static_analysis: "静的解析 (static_analysis)",
  investigation: "調査 (investigation)",
}

const approvalStatusLabels: Record<ApprovalStatus, string> = {
  none: "未承認 (none)",
  approved: "承認済み (approved)",
  invalidated: "承認無効化 (invalidated)",
}

type CandidateRejectionInfo = {
  entries: { candidateId: string; reason: string }[]
}

export function Candidates() {
  const project = useOutletContext<Project>()
  const { id, state } = project
  const queryClient = useQueryClient()

  const baseActions = getStateActions(state)

  const query = useQuery({
    queryKey: ["project-resources", id, "candidates"],
    queryFn: ({ signal }) => getCandidates(id, signal),
    enabled: baseActions.viewCandidates,
  })

  const [classFilter, setClassFilter] = useState("")
  const [statusFilter, setStatusFilter] = useState<ApprovalStatus | "">("")
  const [selectedClasses, setSelectedClasses] = useState<string[]>([])
  const [selectedCandidateIds, setSelectedCandidateIds] = useState<string[]>([])
  const [destructiveTarget, setDestructiveTarget] = useState<CandidateItem | null>(null)

  const [lastApprovalResult, setLastApprovalResult] = useState<ApproveResponse | null>(null)
  const [planDriftWarning, setPlanDriftWarning] = useState<string | null>(null)
  const [responseHashMismatchIds, setResponseHashMismatchIds] = useState<string[]>([])
  const [candidateRejection, setCandidateRejection] = useState<CandidateRejectionInfo | null>(null)

  const submittingClass = useRef(false)
  const submittingCandidates = useRef(false)

  const candidates = query.data?.candidates ?? []
  const warnings = query.data?.warnings ?? []
  const objectTypes = query.data?.object_types ?? []

  const approvedCount = candidates.filter((c) => c.approval.status === "approved").length
  const actions = getStateActions(state, approvedCount)

  const uniqueClasses = [...new Set(candidates.map((c) => c.class))]

  const classApprovalMutation = useMutation({
    mutationFn: async (classesToApprove: string[]) => {
      // Snapshot currently displayed plan hashes for approvable candidates in selected classes
      const shownHashes = new Map<string, string>()
      for (const c of candidates) {
        if (classesToApprove.includes(c.class) && c.approvable && c.plan) {
          shownHashes.set(c.id, c.plan.plan_hash)
        }
      }

      // Refetch right before sending (design D8)
      const latest = await getCandidates(id)
      queryClient.setQueryData(["project-resources", id, "candidates"], latest)

      const changedIds: string[] = []
      for (const c of latest.candidates) {
        if (classesToApprove.includes(c.class) && c.approvable && c.plan) {
          const prev = shownHashes.get(c.id)
          if (prev !== c.plan.plan_hash) {
            changedIds.push(c.id)
          }
        }
      }
      if (changedIds.length > 0) {
        return { drifted: true as const, changedIds }
      }

      const response = await postApprovals(id, buildClassApproval(classesToApprove))
      const mismatched = response.approved
        .filter((entry) => {
          const shown = shownHashes.get(entry.candidate_id)
          return shown !== undefined && shown !== entry.plan_hash
        })
        .map((entry) => entry.candidate_id)
      return { drifted: false as const, response, mismatched }
    },
    onMutate: () => tokenStore.getRevision(),
    onSuccess: async (outcome, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      if (outcome.drifted) {
        setPlanDriftWarning(
          `計画が更新されたため送信を中止しました。再確認が必要です（対象候補: ${outcome.changedIds.join(", ")}）。`,
        )
        return
      }
      setPlanDriftWarning(null)
      setCandidateRejection(null)
      setLastApprovalResult(outcome.response)
      setResponseHashMismatchIds(outcome.mismatched)
      setSelectedClasses([])
      await queryClient.invalidateQueries({ queryKey: ["project-resources", id, "candidates"] })
    },
    onError: (error, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      refreshOnInvalidState(queryClient, id, error)
    },
    onSettled: () => {
      submittingClass.current = false
    },
  })

  const candidateApprovalMutation = useMutation({
    mutationFn: (items: { candidate: CandidateItem; shownPlanHash: string }[]) =>
      postApprovals(id, buildCandidateApproval(items)),
    onMutate: (items) => ({
      revision: tokenStore.getRevision(),
      sentIds: items.map((item) => item.candidate.id),
    }),
    onSuccess: async (response, _, ctx) => {
      if (ctx?.revision !== tokenStore.getRevision()) return
      setPlanDriftWarning(null)
      setCandidateRejection(null)
      setResponseHashMismatchIds([])
      setLastApprovalResult(response)
      setSelectedCandidateIds([])
      await queryClient.invalidateQueries({ queryKey: ["project-resources", id, "candidates"] })
    },
    onError: (error, _, ctx) => {
      if (ctx?.revision !== tokenStore.getRevision()) return
      refreshOnInvalidState(queryClient, id, error)
      if (error instanceof ApiError && error.status === 422 && error.code === "approval_rejected") {
        const sentIds = ctx?.sentIds ?? []
        const entries = error.details.map((detail) => {
          const match = /^candidates\[(\d+)\]$/.exec(detail.field)
          const idx = match ? Number(match[1]) : -1
          const candidateId = idx >= 0 && idx < sentIds.length ? sentIds[idx] : detail.field
          return { candidateId, reason: detail.reason }
        })
        setCandidateRejection({ entries })
        void queryClient.invalidateQueries({ queryKey: ["project-resources", id, "candidates"] })
      }
    },
    onSettled: () => {
      submittingCandidates.current = false
    },
  })

  if (!baseActions.viewCandidates) {
    return (
      <section className="grid gap-4" aria-labelledby="candidates-heading">
        <h2 id="candidates-heading" className="text-lg font-semibold">候補と承認</h2>
        <p className="rounded-lg border border-border bg-card p-5 text-sm text-muted">
          調査の完了後に候補と検証計画が表示されます。
        </p>
      </section>
    )
  }

  function handleClassApprove() {
    if (!actions.approve || selectedClasses.length === 0 || submittingClass.current || classApprovalMutation.isPending) {
      return
    }
    setPlanDriftWarning(null)
    setResponseHashMismatchIds([])
    submittingClass.current = true
    classApprovalMutation.mutate(selectedClasses)
  }

  function handleCandidateApprove() {
    if (!actions.approve || submittingCandidates.current || candidateApprovalMutation.isPending) return
    const items = candidates
      .filter(
        (c) =>
          selectedCandidateIds.includes(c.id) &&
          c.approvable &&
          !c.destructive &&
          c.plan !== null &&
          (c.approval.status === "none" || c.approval.status === "invalidated"),
      )
      .map((candidate) => ({
        candidate,
        shownPlanHash: candidate.plan!.plan_hash,
      }))
    if (items.length === 0) return
    setCandidateRejection(null)
    setPlanDriftWarning(null)
    submittingCandidates.current = true
    candidateApprovalMutation.mutate(items)
  }

  const filteredCandidates = candidates.filter((c) => {
    if (classFilter && c.class !== classFilter) return false
    if (statusFilter && c.approval.status !== statusFilter) return false
    return true
  })

  const classPreview = selectedClasses.map((cls) => {
    const inClass = candidates.filter((c) => c.class === cls)
    const willApprove = inClass.filter((c) => c.approvable && !c.destructive).length
    const willSkip = inClass.length - willApprove
    return { cls, willApprove, willSkip }
  })

  return (
    <section className="grid min-w-0 gap-5" aria-labelledby="candidates-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="candidates-heading" className="text-lg font-semibold">候補と承認</h2>
        <p className="text-sm text-muted">
          承認済み候補: <span className="font-semibold text-foreground">{approvedCount}</span> 件
        </p>
      </div>

      {query.isSuccess && <StartVerifyDialog project={project} approvedCount={approvedCount} />}

      {query.isPending && <p role="status" className="text-muted">候補を読み込んでいます…</p>}
      {query.error && <ErrorPanel error={query.error} />}

      {planDriftWarning && (
        <div role="alert" className="rounded-md border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950">
          {planDriftWarning}
        </div>
      )}

      {responseHashMismatchIds.length > 0 && (
        <div role="alert" className="rounded-md border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950">
          警告: 送信直前に表示していた計画ハッシュと異なる計画が承認されました（対象候補: {responseHashMismatchIds.join(", ")}）。内容を確認してください。
        </div>
      )}

      {candidateRejection && (
        <div role="alert" className="grid gap-2 rounded-md border border-red-200 bg-red-50 p-4 text-sm text-red-950">
          <p className="font-semibold">承認は拒否されました。何も承認されていません。候補一覧を再取得しました。</p>
          <ul className="list-disc space-y-1 pl-5 font-mono text-xs">
            {candidateRejection.entries.map((entry, idx) => (
              <li key={idx}>{entry.candidateId}: {entry.reason}</li>
            ))}
          </ul>
        </div>
      )}

      {classApprovalMutation.error && <ErrorPanel error={classApprovalMutation.error} />}
      {candidateApprovalMutation.error && !candidateRejection && (
        <ErrorPanel error={candidateApprovalMutation.error} />
      )}

      {lastApprovalResult && (
        <div role="status" className="grid gap-2 rounded-md border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-950">
          <p className="font-semibold">
            承認結果を反映しました（承認済み合計: {lastApprovalResult.approved_total} 件）
          </p>
          {lastApprovalResult.approved.length > 0 && (
            <div>
              <p className="text-xs font-medium">新規承認 (approved):</p>
              <ul className="list-disc pl-5 font-mono text-xs">
                {lastApprovalResult.approved.map((a) => (
                  <li key={a.candidate_id}>
                    {a.candidate_id} — via: {a.via} / plan_hash: {a.plan_hash}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {lastApprovalResult.unchanged.length > 0 && (
            <p className="text-xs">変更なし (unchanged): {lastApprovalResult.unchanged.join(", ")}</p>
          )}
          {lastApprovalResult.skipped.length > 0 && (
            <div>
              <p className="text-xs font-medium">スキップ (skipped):</p>
              <ul className="list-disc pl-5 font-mono text-xs">
                {lastApprovalResult.skipped.map((s) => (
                  <li key={s.candidate_id}>{s.candidate_id}: {s.reason}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {query.isSuccess && (
        <>
          {/* Class-level approval controls */}
          {uniqueClasses.length > 0 && (
            <section className="grid gap-3 rounded-lg border border-border bg-card p-5" aria-labelledby="class-approval-heading">
              <h3 id="class-approval-heading" className="text-base font-semibold">クラス単位の承認</h3>
              <p className="text-xs text-muted">
                破壊的候補はクラス単位では承認されず、個別確認でしか承認できません。
              </p>
              <div className="flex flex-wrap gap-3">
                {uniqueClasses.map((cls) => (
                  <label key={cls} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      disabled={!actions.approve || classApprovalMutation.isPending}
                      checked={selectedClasses.includes(cls)}
                      onChange={(event) => {
                        const checked = event.currentTarget.checked
                        setSelectedClasses((prev) =>
                          checked ? [...prev, cls] : prev.filter((item) => item !== cls),
                        )
                      }}
                    />
                    <span className="font-mono">{cls}</span>
                  </label>
                ))}
              </div>

              {classPreview.length > 0 && (
                <div className="grid gap-1 rounded bg-background p-3 text-xs">
                  {classPreview.map(({ cls, willApprove, willSkip }) => (
                    <p key={cls}>
                      <code>{cls}</code>: 承認見込み {willApprove} 件 / 承認されない候補（破壊的・承認不可） {willSkip} 件
                    </p>
                  ))}
                </div>
              )}

              <div>
                <Button
                  type="button"
                  disabled={!actions.approve || selectedClasses.length === 0 || classApprovalMutation.isPending}
                  onClick={handleClassApprove}
                >
                  {classApprovalMutation.isPending ? "クラス承認を送信中…" : "選択したクラスを承認"}
                </Button>
              </div>
            </section>
          )}

          {/* Filters & candidate multi-select approval action */}
          <div className="flex flex-wrap items-end justify-between gap-4 rounded-lg border border-border bg-card p-4">
            <div className="flex flex-wrap gap-4">
              <label className="grid gap-1 text-xs font-medium">
                クラスで絞り込む
                <select
                  className="min-h-9 rounded-md border border-border bg-card px-2 text-sm font-normal"
                  value={classFilter}
                  onChange={(event) => setClassFilter(event.currentTarget.value)}
                >
                  <option value="">すべてのクラス</option>
                  {uniqueClasses.map((cls) => (
                    <option key={cls} value={cls}>{cls}</option>
                  ))}
                </select>
              </label>
              <label className="grid gap-1 text-xs font-medium">
                承認状態で絞り込む
                <select
                  className="min-h-9 rounded-md border border-border bg-card px-2 text-sm font-normal"
                  value={statusFilter}
                  onChange={(event) => {
                    const val = event.currentTarget.value
                    setStatusFilter(approvalStatuses.some((s) => s === val) ? (val as ApprovalStatus) : "")
                  }}
                >
                  <option value="">すべての承認状態</option>
                  {approvalStatuses.map((status) => (
                    <option key={status} value={status}>{approvalStatusLabels[status]}</option>
                  ))}
                </select>
              </label>
            </div>
            <Button
              type="button"
              disabled={!actions.approve || selectedCandidateIds.length === 0 || candidateApprovalMutation.isPending}
              onClick={handleCandidateApprove}
            >
              {candidateApprovalMutation.isPending
                ? "候補承認を送信中…"
                : `選択した候補を承認 (${selectedCandidateIds.length} 件)`}
            </Button>
          </div>

          {/* Candidate list */}
          {filteredCandidates.length === 0 ? (
            <p className="rounded-lg border border-border bg-card p-5 text-sm text-muted">
              候補はありません。
            </p>
          ) : (
            <ol className="grid gap-4">
              {filteredCandidates.map((candidate) => {
                const selectable =
                  actions.approve &&
                  candidate.approvable &&
                  !candidate.destructive &&
                  (candidate.approval.status === "none" || candidate.approval.status === "invalidated")
                const isInvalidated = candidate.approval.status === "invalidated"

                return (
                  <li
                    key={candidate.id}
                    className={
                      isInvalidated
                        ? "grid min-w-0 gap-3 rounded-lg border-2 border-amber-400 bg-card p-5 text-sm"
                        : "grid min-w-0 gap-3 rounded-lg border border-border bg-card p-5 text-sm"
                    }
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        {selectable && (
                          <label className="flex items-center gap-2 font-medium">
                            <input
                              type="checkbox"
                              aria-label={`候補 ${candidate.id} を選択`}
                              checked={selectedCandidateIds.includes(candidate.id)}
                              disabled={candidateApprovalMutation.isPending}
                              onChange={(event) => {
                                const checked = event.currentTarget.checked
                                setSelectedCandidateIds((prev) =>
                                  checked
                                    ? [...prev, candidate.id]
                                    : prev.filter((item) => item !== candidate.id),
                                )
                              }}
                            />
                            <code className="font-semibold">{candidate.id}</code>
                          </label>
                        )}
                        {!selectable && <code className="font-semibold">{candidate.id}</code>}
                        <span className="rounded bg-background px-2 py-0.5 font-mono text-xs">{candidate.class}</span>
                        <span className="rounded bg-background px-2 py-0.5 text-xs">
                          暫定重大度: {candidate.tentative_severity}
                        </span>
                        {candidate.destructive && (
                          <span className="rounded bg-red-100 px-2 py-0.5 text-xs font-semibold text-red-900">
                            破壊的 (destructive)
                          </span>
                        )}
                        <span
                          className={
                            isInvalidated
                              ? "rounded bg-amber-200 px-2 py-0.5 text-xs font-semibold text-amber-950"
                              : candidate.approval.status === "approved"
                                ? "rounded bg-emerald-100 px-2 py-0.5 text-xs font-semibold text-emerald-900"
                                : "rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-800"
                          }
                        >
                          {approvalStatusLabels[candidate.approval.status]}
                        </span>
                      </div>

                      {candidate.approvable && candidate.destructive && (
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs text-red-800">複数選択対象外・個別確認が必要</span>
                          {actions.approve && candidate.approval.status !== "approved" && (
                            <Button
                              type="button"
                              variant="outline"
                              onClick={() => setDestructiveTarget(candidate)}
                            >
                              {candidate.id} を個別確認して承認
                            </Button>
                          )}
                        </div>
                      )}
                    </div>

                    <dl className="grid gap-2 text-xs sm:grid-cols-2">
                      <div>
                        <dt className="text-muted">エンドポイント</dt>
                        <dd className="font-mono break-all">
                          {candidate.endpoint.id} ({candidate.endpoint.method} {candidate.endpoint.path_template})
                        </dd>
                      </div>
                      <div>
                        <dt className="text-muted">ソース位置 (source_ref)</dt>
                        <dd className="font-mono break-all">
                          {candidate.source_ref.file}:{candidate.source_ref.line}
                        </dd>
                      </div>
                      <div className="sm:col-span-2">
                        <dt className="text-muted">根拠 (rationale)</dt>
                        <dd className="whitespace-pre-wrap break-words">{candidate.rationale}</dd>
                      </div>
                    </dl>

                    {candidate.approval.status === "approved" && (
                      <div className="grid gap-1 rounded bg-emerald-50 p-3 text-xs text-emerald-950">
                        <p>
                          承認者: {candidate.approval.approved_by} / 承認時刻:{" "}
                          {candidate.approval.approved_at ? formatTime(candidate.approval.approved_at) : "—"} / 経路:{" "}
                          {candidate.approval.via} / 個別確認:{" "}
                          {candidate.approval.destructive_confirmed ? "あり" : "なし"}
                        </p>
                        {candidate.approval.plan_hash && (
                          <p className="font-mono break-all">承認済み plan_hash: {candidate.approval.plan_hash}</p>
                        )}
                      </div>
                    )}

                    {!candidate.approvable && candidate.unapprovable_reason && (
                      <div className="grid gap-1 rounded border border-slate-300 bg-slate-50 p-3 text-xs">
                        <p className="font-semibold">
                          承認不可 (<code>{candidate.unapprovable_reason.code}</code>)
                        </p>
                        <p className="whitespace-pre-wrap break-words">{candidate.unapprovable_reason.message}</p>
                      </div>
                    )}

                    {candidate.approvable && candidate.plan && (
                      <div className="grid gap-2 rounded-md border border-border p-3">
                        <div className="grid gap-1 text-xs">
                          <p>
                            <span className="text-muted">base_url: </span>
                            <code className="break-all">{candidate.plan.base_url}</code>
                          </p>
                          <p>
                            <span className="text-muted">plan_hash: </span>
                            <code className="break-all">{candidate.plan.plan_hash}</code>
                          </p>
                        </div>
                        <h4 className="text-xs font-semibold text-muted">
                          送信予定リクエスト ({candidate.plan.requests.length} 件)
                        </h4>
                        <DryRunRequestList requests={candidate.plan.requests} />
                      </div>
                    )}
                  </li>
                )
              })}
            </ol>
          )}

          {/* Investigation warnings */}
          <section className="grid gap-3 rounded-lg border border-border bg-card p-5" aria-labelledby="warnings-heading">
            <h3 id="warnings-heading" className="text-base font-semibold">
              調査警告 ({warnings.length} 件)
            </h3>
            {warnings.length === 0 ? (
              <p className="text-sm text-muted">調査警告はありません。</p>
            ) : (
              <div className="grid gap-4">
                {warningSources.map((source) => {
                  const group = warnings.filter((w) => w.source === source)
                  return (
                    <div key={source} className="grid gap-2 rounded-md border border-border bg-background p-4">
                      <h4 className="text-sm font-semibold">
                        {warningSourceLabels[source]} ({group.length} 件)
                      </h4>
                      {group.length === 0 ? (
                        <p className="text-xs text-muted">警告なし</p>
                      ) : (
                        <ul className="grid gap-2 text-xs">
                          {group.map((w, idx) => (
                            <li key={idx} className="grid gap-1 rounded border border-border bg-card p-3">
                              <code className="font-semibold">{w.code}</code>
                              <p className="whitespace-pre-wrap break-words">{w.message}</p>
                              <div className="flex flex-wrap gap-3 font-mono text-muted">
                                {w.source_ref && (
                                  <span>{w.source_ref.file}:{w.source_ref.line}</span>
                                )}
                                {w.endpoint_id && <span>{w.endpoint_id}</span>}
                              </div>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </section>

          {/* Object types */}
          <section className="grid gap-3 rounded-lg border border-border bg-card p-5" aria-labelledby="object-types-heading">
            <h3 id="object-types-heading" className="text-base font-semibold">
              オブジェクト種別 ({objectTypes.length} 件)
            </h3>
            {objectTypes.length === 0 ? (
              <p className="text-sm text-muted">検出されたオブジェクト種別はありません。</p>
            ) : (
              <div className="overflow-x-auto">
                <table aria-label="オブジェクト種別" className="w-full text-left text-xs">
                  <thead className="bg-background text-muted">
                    <tr>
                      {["種別 (kind)", "ID 項目", "ID パラメータ", "所有者項目", "テナント項目", "確度", "hinted_by"].map((h) => (
                        <th key={h} className="px-3 py-2" scope="col">{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {objectTypes.map((obj) => (
                      <tr key={obj.kind}>
                        <td className="px-3 py-2 font-mono font-semibold">{obj.kind}</td>
                        <td className="px-3 py-2 font-mono">{obj.id_field || "—"}</td>
                        <td className="px-3 py-2 font-mono">
                          {obj.id_params.length > 0
                            ? obj.id_params.map((p) => `${p.endpoint_id} (${p.param})`).join(", ")
                            : "—"}
                        </td>
                        <td className="px-3 py-2 font-mono">{obj.owner_fields.join(", ") || "—"}</td>
                        <td className="px-3 py-2 font-mono">{obj.tenant_fields.join(", ") || "—"}</td>
                        <td className="px-3 py-2">{obj.confidence || "—"}</td>
                        <td className="px-3 py-2 font-mono">{obj.hinted_by.join(", ") || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}

      <DestructiveApprovalDialog
        projectId={id}
        candidate={destructiveTarget}
        open={destructiveTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDestructiveTarget(null)
        }}
        onApproved={(result) => {
          setLastApprovalResult(result)
          setCandidateRejection(null)
          setPlanDriftWarning(null)
          setResponseHashMismatchIds([])
        }}
      />
    </section>
  )
}
