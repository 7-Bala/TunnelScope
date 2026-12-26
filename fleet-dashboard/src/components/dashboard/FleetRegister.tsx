import { useMemo, useRef, useState } from "react"
import { ChevronDown, FileDown, FileText, Layers, Terminal } from "lucide-react"
import { Popover as PopoverPrimitive } from "radix-ui"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { cn } from "@/lib/utils"
import { type Gateway, type Finding, postureKind } from "@/lib/fleet"
import { type AnalyzedSA, type FindingStatus, type PdfLevel, type VerdictResult, downloadPdfReport, formatValue } from "@/lib/api"
import { AttackerPane, ChangesPane, ExplainedPane } from "@/components/dashboard/TunnelAI"
import { RiskBadge, ThreatPane } from "@/components/dashboard/ThreatMatrix"
import { IntelPane } from "@/components/dashboard/IntelPane"
import { RemediationControl } from "@/components/dashboard/RemediationPane"

const FILTERS = [
  { key: "all", label: "All" },
  { key: "attn", label: "Needs attention" },
  { key: "downgraded", label: "PQ not selected" },
  { key: "pq", label: "Post-quantum" },
  { key: "classical", label: "Classical" },
] as const

const RULE_DESC: Record<string, string> = {
  "V-207193": "DH group below 16 for IKE SA",
  "V-207223": "IKE integrity below SHA2-384",
  "V-207205": "IKEv2 required",
  "RFC8247-DH-MUST": "MODP-2048 minimum",
  "RFC8247-ENCR": "approved ESP cipher",
  "DST-PQ-KE": "no post-quantum key exchange",
  "DST-PQ-DOWNGRADE": "PQ offered, classical selected",
  "CVE-2026-78135": "CREATE_CHILD_SA attempted before IKE_AUTH",
}

const STATUS: Record<FindingStatus, { t: string; cls: string }> = {
  OBSERVED: { t: "observed", cls: "bg-violet-bg text-violet" },
  MEASURED: { t: "measured", cls: "bg-violet-bg text-violet" },
  INFERRED: { t: "inferred", cls: "bg-secondary text-silver" },
  UNKNOWN: { t: "unknown", cls: "border border-border text-faint" },
  NOT_OBSERVABLE: { t: "not observable", cls: "border border-border text-faint" },
  CONTRADICTORY: { t: "contradictory", cls: "bg-neg-bg text-neg" },
}

const RESULT: Record<VerdictResult, { t: string; cls: string; order: number }> = {
  FAIL: { t: "Fail", cls: "text-neg", order: 0 },
  CONTRADICTORY: { t: "Conflict", cls: "text-neg", order: 1 },
  UNKNOWN: { t: "Unknown", cls: "text-faint", order: 2 },
  NOT_OBSERVABLE: { t: "Not obs.", cls: "text-faint", order: 3 },
  PASS: { t: "Pass", cls: "text-pos", order: 4 },
}

const PDF_OPTIONS: {
  level: PdfLevel
  label: string
  description: string
  tag?: string
  Icon: typeof FileText
}[] = [
  {
    level: "exec",
    label: "Non-technical",
    description: "Plain-English posture, risk score, key issues, and regulatory brief.",
    Icon: FileText,
  },
  {
    level: "tech",
    label: "Technical",
    description: "Wire details, SPIs, threat matrix, verdicts, evidence trail, and CVEs.",
    Icon: Terminal,
  },
  {
    level: "both",
    label: "Both",
    description: "Combined dossier with the summary brief and full technical detail.",
    tag: "Full",
    Icon: Layers,
  },
]

function PdfExportMenu({
  onSelect,
  exporting,
  labelText,
  ariaLabel,
  scopeText,
  variant = "primary",
}: {
  onSelect: (level: PdfLevel) => void
  exporting: boolean
  labelText: string
  ariaLabel: string
  scopeText: string
  variant?: "primary" | "subtle"
}) {
  const [open, setOpen] = useState(false)
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([])

  const onMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const items = itemRefs.current.filter((el): el is HTMLButtonElement => Boolean(el))
    if (!items.length) return
    const idx = items.indexOf(document.activeElement as HTMLButtonElement)
    if (e.key === "ArrowDown") {
      e.preventDefault()
      items[(idx + 1) % items.length].focus()
    } else if (e.key === "ArrowUp") {
      e.preventDefault()
      items[(idx - 1 + items.length) % items.length].focus()
    } else if (e.key === "Home") {
      e.preventDefault()
      items[0].focus()
    } else if (e.key === "End") {
      e.preventDefault()
      items[items.length - 1].focus()
    }
  }

  return (
    <PopoverPrimitive.Root open={open} onOpenChange={setOpen}>
      <PopoverPrimitive.Trigger asChild>
        <button
          type="button"
          disabled={exporting}
          aria-label={ariaLabel}
          className={cn(
            "tactile inline-flex items-center gap-1.5 font-medium transition-colors disabled:opacity-50",
            variant === "primary"
              ? "rounded-lg border border-violet/45 bg-violet-bg px-3 py-1.5 text-[12px] text-foreground hover:border-violet hover:bg-violet hover:text-primary-foreground"
              : "ml-auto rounded-md border border-border bg-secondary/70 px-2.5 py-1 font-sans text-[11.5px] text-foreground/90 hover:border-violet/60 hover:text-foreground",
          )}
        >
          <FileDown className={cn("h-3.5 w-3.5", variant === "subtle" && "text-violet")} strokeWidth={1.75} />
          <span>{labelText}</span>
          <ChevronDown
            className={cn(
              "h-3 w-3 opacity-70 transition-transform duration-150",
              open && "rotate-180 opacity-100",
            )}
            strokeWidth={1.75}
          />
        </button>
      </PopoverPrimitive.Trigger>
      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content
          align="end"
          sideOffset={8}
          collisionPadding={12}
          onKeyDown={onMenuKeyDown}
          onOpenAutoFocus={(e) => {
            e.preventDefault()
            itemRefs.current[2]?.focus()
          }}
          className={cn(
            "z-50 w-[296px] max-w-[calc(100vw-24px)] rounded-xl border border-white/[0.09] bg-[#131318] p-1.5 text-popover-foreground outline-none",
            "shadow-[inset_0_1px_0_rgba(255,255,255,0.10),inset_0_-1px_0_rgba(255,255,255,0.02),0_18px_42px_-14px_rgba(0,0,0,0.92)]",
            "data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95",
            "data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95",
            "data-[side=bottom]:slide-in-from-top-1.5 data-[side=top]:slide-in-from-bottom-1.5",
          )}
        >
          <div className="flex items-center justify-between border-b border-border/70 px-2.5 pb-1.5 pt-1.5">
            <span className="eyebrow text-faint">Report version</span>
            <span className="font-mono text-[10.5px] text-faint tnum">{scopeText}</span>
          </div>
          <div className="mt-1 flex flex-col gap-0.5">
            {PDF_OPTIONS.map((opt, idx) => {
              const Icon = opt.Icon
              return (
                <button
                  key={opt.level}
                  ref={(el) => {
                    itemRefs.current[idx] = el
                  }}
                  type="button"
                  onClick={() => {
                    setOpen(false)
                    onSelect(opt.level)
                  }}
                  className={cn(
                    "group tactile flex w-full items-start gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors",
                    "hover:bg-secondary/90 focus-visible:bg-secondary/90 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-violet/70",
                  )}
                >
                  <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-secondary/70 text-muted-foreground transition-colors group-hover:border-violet/45 group-hover:bg-violet-bg group-hover:text-violet group-focus-visible:border-violet/45 group-focus-visible:bg-violet-bg group-focus-visible:text-violet">
                    <Icon className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-2">
                      <span className="text-[12.5px] font-medium text-foreground">{opt.label}</span>
                      {opt.tag && (
                        <span className="rounded-full bg-violet-bg px-1.5 py-px text-[10px] font-medium text-violet">
                          {opt.tag}
                        </span>
                      )}
                    </span>
                    <span className="mt-0.5 block text-[11.5px] leading-snug text-muted-foreground">
                      {opt.description}
                    </span>
                  </span>
                </button>
              )
            })}
          </div>
          <p className="mt-1 border-t border-border/60 px-2.5 pb-1 pt-1.5 text-[10.5px] text-faint">
            Swiss-editorial PDF · generated by the engine
          </p>
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  )
}

type Pane = "explained" | "threats" | "vulns" | "attacker" | "changes" | "verdicts" | "evidence" | "blind"

function Detail({ sa }: { sa: AnalyzedSA }) {
  const [pane, setPane] = useState<Pane>("explained")
  const [exporting, setExporting] = useState(false)
  const [pdfErr, setPdfErr] = useState<string | null>(null)
  const verdicts = [...sa.verdicts].sort((a, b) => RESULT[a.verdict].order - RESULT[b.verdict].order)
  const blind = sa.findings.filter((f) => f.status === "NOT_OBSERVABLE" || f.status === "UNKNOWN")
  const nAnom = sa.anomaly?.anomalies.filter((a) => a.severity !== "informational").length ?? 0
  const panes: { key: Pane; label: string; n?: number }[] = [
    { key: "explained", label: "Explained" },
    { key: "threats", label: "Threats", n: sa.risk?.risk.present },
    { key: "vulns", label: "Known vulnerabilities" },
    { key: "attacker", label: "Traffic & exposure" },
    { key: "changes", label: "Changes", n: sa.anomaly ? nAnom : undefined },
    { key: "verdicts", label: "Verdicts", n: verdicts.length },
    { key: "evidence", label: "Evidence", n: sa.findings.length },
    { key: "blind", label: "Not visible from here", n: blind.length },
  ]

  const exportSingle = async (level: PdfLevel) => {
    setExporting(true)
    setPdfErr(null)
    try {
      const res = await downloadPdfReport([sa], {
        filename: sa.source,
        title:
          level === "exec"
            ? `Executive SA Brief (${sa.src} to ${sa.dst})`
            : level === "tech"
              ? `Technical SA Assessment (${sa.src} to ${sa.dst})`
              : `SA Posture Dossier (${sa.src} to ${sa.dst})`,
        level,
        theme: "editorial",
      })
      if (!res.ok) setPdfErr(res.error)
    } catch {
      setPdfErr("PDF export failed.")
    } finally {
      setExporting(false)
    }
  }

  return (
    <div className="px-5 pb-5 sm:pl-[76px]">
      <div className="mb-3 flex flex-wrap items-center gap-x-5 gap-y-2 font-mono text-[11.5px] text-muted-foreground">
        <span>IKE SPI <span className="text-foreground/85">{sa.ike_spi}</span></span>
        {Object.entries(sa.scores).map(([b, sc]) => (
          <span key={b} className="tnum">
            {b} <span className="text-foreground/85">{sc.score ?? "n/a"}</span>
          </span>
        ))}
        {sa.score_stability === "fragile" && (
          <span className="font-sans text-faint">scores rest on few rules; read the verdicts, not the number</span>
        )}
        <PdfExportMenu
          onSelect={exportSingle}
          exporting={exporting}
          labelText={exporting ? "Generating..." : "PDF dossier"}
          ariaLabel={exporting ? "Generating... PDF dossier" : `PDF dossier for ${sa.source}`}
          scopeText="1 SA"
          variant="subtle"
        />
      </div>
      {pdfErr && <p role="status" className="mb-2 text-[12px] text-neg">{pdfErr}</p>}

      <div role="tablist" aria-label="Capture detail" className="mb-3 flex flex-wrap gap-1 border-b border-border">
        {panes.map((p) => (
          <button
            key={p.key}
            role="tab"
            type="button"
            aria-selected={pane === p.key}
            onClick={() => setPane(p.key)}
            className={cn(
              "-mb-px border-b-2 px-2.5 pb-2 pt-1 text-[12.5px] font-medium transition-colors",
              pane === p.key ? "border-violet text-foreground" : "border-transparent text-muted-foreground hover:text-foreground",
            )}
          >
            {p.label} {p.n !== undefined && <span className="font-mono text-[11px] text-faint tnum">{p.n}</span>}
          </button>
        ))}
      </div>

      {pane === "explained" && <ExplainedPane sa={sa} />}
      {pane === "threats" && sa.risk && <ThreatPane risk={sa.risk} />}
      {pane === "vulns" && <IntelPane sa={sa} />}
      {pane === "attacker" && <AttackerPane sa={sa} />}
      {pane === "changes" && <ChangesPane sa={sa} />}

      {pane === "verdicts" && (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-[12.5px]">
            <thead>
              <tr className="text-[11.5px] text-faint">
                <th className="py-1.5 pr-3 font-medium">Result</th>
                <th className="py-1.5 pr-3 font-medium">Rule</th>
                <th className="py-1.5 pr-3 font-medium">Baseline</th>
                <th className="py-1.5 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {verdicts.map((v, k) => (
                <tr key={k} className="align-top">
                  <td className={cn("py-2 pr-3 font-medium", RESULT[v.verdict].cls)}>{RESULT[v.verdict].t}</td>
                  <td className="py-2 pr-3 font-mono text-[12px] text-foreground/90">{v.rule_id}</td>
                  <td className="py-2 pr-3 text-muted-foreground">{v.baseline}</td>
                  <td className="py-2 leading-snug text-muted-foreground">
                    <div>{v.verdict === "FAIL" ? v.message || v.title : v.observed != null ? `observed ${formatValue(v.observed)}` : v.title}</div>
                    {v.verdict === "FAIL" && <RemediationControl ruleId={v.rule_id} observed={v.observed} />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {pane === "evidence" && (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-[12.5px]">
            <thead>
              <tr className="text-[11.5px] text-faint">
                <th className="py-1.5 pr-3 font-medium">Attribute</th>
                <th className="py-1.5 pr-3 font-medium">Status</th>
                <th className="py-1.5 pr-3 font-medium">Value</th>
                <th className="py-1.5 pr-3 font-medium">Confidence</th>
                <th className="py-1.5 font-medium">Vantage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {sa.findings.map((f) => (
                <tr key={f.attribute} className="align-top">
                  <td className="py-2 pr-3 text-[12.5px] text-foreground/90" title={f.attribute}>{f.label ?? f.attribute}</td>
                  <td className="py-2 pr-3">
                    <span className={cn("whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-medium", STATUS[f.status].cls)}>
                      {STATUS[f.status].t}
                    </span>
                  </td>
                  <td className="max-w-[420px] break-words py-2 pr-3 font-mono text-[12px] text-muted-foreground">{formatValue(f.value)}</td>
                  <td className="py-2 pr-3 font-mono text-[12px] text-faint tnum">
                    {f.status === "UNKNOWN" || f.status === "NOT_OBSERVABLE" || f.confidence == null ? "—" : `${Math.round(f.confidence * 100)}%`}
                  </td>
                  <td className="py-2 font-mono text-[12px] text-faint" title={f.method}>{f.vantage}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {pane === "blind" && (
        <ul className="divide-y divide-border/60">
          {blind.length === 0 && <li className="py-2 text-[12.5px] text-muted-foreground">Every attribute was visible from this capture.</li>}
          {blind.map((f) => (
            <li key={f.attribute} className="py-2.5">
              <div className="flex items-center gap-2">
                <span className="text-[12.5px] text-foreground/90" title={f.attribute}>{f.label ?? f.attribute}</span>
                <span className={cn("rounded-full px-2 py-0.5 text-[11px] font-medium", STATUS[f.status].cls)}>{STATUS[f.status].t}</span>
              </div>
              {f.note && <p className="mt-1 max-w-[80ch] text-[12.5px] leading-relaxed text-muted-foreground">{f.note}</p>}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

const SEV: Record<Finding["severity"], { t: string; c: string }> = {
  high: { t: "High", c: "text-neg" },
  medium: { t: "Med", c: "text-warn" },
  informational: { t: "Info", c: "text-faint" },
}

function stateChip(g: Gateway): { t: string; cls: string } {
  const cve = g.fails.some((f) => f.baseline === "CVE-WATCH")
  if (cve) return { t: "CVE", cls: "bg-neg-bg text-neg" }
  const k = postureKind(g.posture)
  if (k === "downgraded") return { t: "PQ not selected", cls: "bg-neg-bg text-neg" }
  if (k === "pq") return { t: "PQ hybrid", cls: "bg-pos-bg text-pos" }
  if (k === "unknown") return { t: "Not seen", cls: "bg-secondary text-muted-foreground" }
  return { t: "Classical", cls: "bg-warn-bg text-warn" }
}

function Row({ g }: { g: Gateway }) {
  const [open, setOpen] = useState(false)
  const chip = stateChip(g)
  const high = g.fails.filter((f) => f.severity === "high").length
  const counts = g.fails.length ? (
    <>
      {high > 0 && <span className="text-neg">{high} high</span>}
      <span className={cn("text-faint", high > 0 && "ml-2")}>{g.fails.length} failed</span>
    </>
  ) : (
    <span className="text-pos">no failed checks</span>
  )

  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <div className={cn("border-b border-border/60 transition-colors last:border-0", open ? "bg-secondary/40" : "hover:bg-secondary/25")}>
        <CollapsibleTrigger className="flex w-full items-start gap-3 px-4 py-3.5 text-left sm:items-center sm:gap-4 sm:px-5">
          <span className={cn("mt-0.5 w-[112px] shrink-0 rounded-full px-2.5 py-1 text-center text-[11px] font-medium sm:mt-0", chip.cls)}>
            {chip.t}
          </span>

          <span className="min-w-0 flex-1">
            <span className="flex min-w-0 items-baseline gap-2">
              <span className="truncate text-[14px] font-medium text-foreground">{g.city}</span>
              {g.detail?.anomaly?.status === "anomalous" && (
                <span className="shrink-0 rounded-full bg-neg-bg px-2 py-px text-[10.5px] font-medium text-neg">changed</span>
              )}
            </span>
            <span className="mt-0.5 block truncate font-mono text-[11.5px] text-muted-foreground">
              {g.src} → {g.dst}
            </span>
            <span className="mt-1 block text-[12px] sm:hidden">{counts}</span>
          </span>

          {g.detail?.risk && (
            <span className="hidden shrink-0 flex-col items-end sm:flex" title={g.detail.risk.risk.note}>
              <RiskBadge risk={g.detail.risk.risk} />
              <span className="text-[10.5px] text-faint">risk</span>
            </span>
          )}
          <span className="hidden shrink-0 text-[12px] sm:block">{counts}</span>
          <ChevronDown className={cn("mt-1 h-4 w-4 shrink-0 text-faint transition-transform duration-200 sm:mt-0", open && "rotate-180 text-violet")} />
        </CollapsibleTrigger>

        <CollapsibleContent>
          {g.detail ? (
            <Detail sa={g.detail} />
          ) : (
            <div className="px-5 pb-4 sm:pl-[76px]">
              <div className="mb-2 text-[12px] text-faint">Failed checks, each cited to its standard ({g.fails.length})</div>
              {g.fails.length ? (
                <div className="font-mono text-[12px]">
                  {g.fails.map((f, k) => {
                    const last = k === g.fails.length - 1
                    return (
                      <div key={k} className="flex items-baseline gap-2.5 py-[3px]">
                        <span className="text-faint">{last ? "└" : "├"}</span>
                        <span className={cn("w-10 shrink-0 font-medium", SEV[f.severity].c)}>{SEV[f.severity].t}</span>
                        <span className="w-[136px] shrink-0 text-foreground/90">{f.rule_id}</span>
                        <span className="hidden w-[150px] shrink-0 text-muted-foreground/70 sm:inline">{f.baseline}</span>
                        <span className="text-muted-foreground">{RULE_DESC[f.rule_id] ?? f.title ?? ""}</span>
                      </div>
                    )
                  })}
                </div>
              ) : (
                <div className="font-mono text-[12px] text-muted-foreground">└ no failed checks against the loaded baselines</div>
              )}
            </div>
          )}
        </CollapsibleContent>
      </div>
    </Collapsible>
  )
}

export function FleetRegister({ gateways, title = "Fleet register" }: { gateways: Gateway[]; title?: string }) {
  const [filter, setFilter] = useState<(typeof FILTERS)[number]["key"]>("all")
  const [exporting, setExporting] = useState(false)
  const [pdfError, setPdfError] = useState<string | null>(null)

  const filtered = useMemo(
    () =>
      gateways.filter((g) => {
        if (filter === "all") return true
        if (filter === "attn") return g.fails.some((f) => f.severity === "high")
        return postureKind(g.posture) === filter
      }),
    [gateways, filter],
  )

  const exportableSas = useMemo(
    () => filtered.map((g) => g.detail).filter((d): d is AnalyzedSA => Boolean(d)),
    [filtered],
  )

  const exportAllPdf = async (level: PdfLevel) => {
    if (!exportableSas.length) return
    setExporting(true)
    setPdfError(null)
    try {
      const sourceLabel = exportableSas.length === 1 ? exportableSas[0].source : "tunnelscope-fleet-dossier"
      const title =
        exportableSas.length === 1
          ? level === "exec"
            ? "Executive Cryptographic Posture Brief"
            : level === "tech"
              ? "Technical Wire & Evidence Assessment"
              : "Security Assessment & Posture Dossier"
          : level === "exec"
            ? `Executive Fleet Brief (${exportableSas.length} SAs)`
            : level === "tech"
              ? `Technical Fleet Assessment (${exportableSas.length} SAs)`
              : `Fleet Assessment Dossier (${exportableSas.length} SAs)`
      const res = await downloadPdfReport(exportableSas, {
        filename: sourceLabel,
        title,
        level,
        theme: "editorial",
      })
      if (!res.ok) setPdfError(res.error)
    } catch {
      setPdfError("PDF export failed.")
    } finally {
      setExporting(false)
    }
  }

  return (
    <section className="glass overflow-hidden rounded-2xl">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
        <div>
          <h2 className="text-[15px] font-semibold tracking-tight">{title}</h2>
          <p className="mt-0.5 text-[12px] text-muted-foreground">
            {filtered.length} of {gateways.length} security associations
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap gap-1.5">
            {FILTERS.map((f) => (
              <button
                key={f.key}
                type="button"
                onClick={() => {
                  setFilter(f.key)
                  setPdfError(null)
                }}
                className={cn(
                  "rounded-full px-3 py-1.5 text-[12px] font-medium transition-colors",
                  filter === f.key ? "bg-violet text-primary-foreground" : "text-muted-foreground hover:bg-secondary hover:text-foreground",
                )}
              >
                {f.label}
              </button>
            ))}
          </div>
          {exportableSas.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <PdfExportMenu
                onSelect={exportAllPdf}
                exporting={exporting}
                labelText={exporting ? "Exporting..." : "Export PDF"}
                ariaLabel={exporting ? "Exporting... PDF" : "Export PDF for analysed captures"}
                scopeText={exportableSas.length === 1 ? "1 SA" : `${exportableSas.length} SAs`}
                variant="primary"
              />
            </div>
          )}
        </div>
      </div>
      {pdfError && (
        <div role="status" className="border-b border-neg/30 bg-neg-bg px-5 py-2 text-[12px] text-neg">
          {pdfError}
        </div>
      )}
      <div>
        {filtered.map((g) => (
          <Row key={g.id} g={g} />
        ))}
        {filtered.length === 0 && (
          <p className="px-5 py-8 text-center text-[13px] text-muted-foreground">No security associations match this filter.</p>
        )}
      </div>
    </section>
  )
}
