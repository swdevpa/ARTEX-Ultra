"use client";

import * as React from "react";

import { CheckIcon, ChevronDownIcon, PlusIcon, RefreshCwIcon, ShieldCheckIcon, XIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  AuditHealth,
  ChainVerification,
  DetectionRule,
  LabRun,
  LabScenario,
  LabSummary,
  PolicyDecision,
  PolicyDecisionSummary,
  RegressionGate,
  ReleaseDiff,
  ReleaseKeyStatus,
  ReleasePackage,
  RuleImport,
  RuleStatus,
  RuleVersion,
  RuntimePolicy,
  SecurityEvent,
  SecurityFinding,
  SecuritySource,
  TaxiiCollection,
  ThreatIndicator,
  UpgradeProposal,
  ValidationPlan,
  ValidationReport,
} from "@/lib/types";

const STATUS_BADGE: Record<string, string> = {
  draft: "bg-slate-500/10 text-slate-600",
  quarantined: "bg-amber-500/10 text-amber-700",
  validated: "bg-sky-500/10 text-sky-700",
  approved: "bg-violet-500/10 text-violet-700",
  pending_approval: "bg-amber-500/10 text-amber-700",
  active: "bg-emerald-500/10 text-emerald-700",
  disabled: "bg-slate-500/10 text-slate-500",
  revoked: "bg-red-500/10 text-red-700",
  pending: "bg-amber-500/10 text-amber-700",
  promoted: "bg-emerald-500/10 text-emerald-700",
  rejected: "bg-red-500/10 text-red-700",
  succeeded: "bg-emerald-500/10 text-emerald-700",
  partial: "bg-amber-500/10 text-amber-700",
  failed: "bg-red-500/10 text-red-700",
};

const SEVERITY_BADGE: Record<string, string> = {
  info: "bg-slate-500/10 text-slate-600",
  low: "bg-sky-500/10 text-sky-700",
  medium: "bg-amber-500/10 text-amber-700",
  high: "bg-orange-500/10 text-orange-700",
  critical: "bg-red-500/10 text-red-700",
};

const DECISION_BADGE: Record<string, string> = {
  allow: "bg-emerald-500/10 text-emerald-700",
  restrict: "bg-amber-500/10 text-amber-700",
  pause: "bg-orange-500/10 text-orange-700",
  quarantine: "bg-red-500/10 text-red-700",
  block: "bg-red-500/10 text-red-700",
};

function RuntimeToggle(props: { label: string; hint: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-start justify-between gap-4 rounded-lg border px-3 py-2">
      <div>
        <div className="font-medium text-sm">{props.label}</div>
        <div className="text-muted-foreground text-xs">{props.hint}</div>
      </div>
      <Switch checked={props.checked} onCheckedChange={props.onChange} />
    </div>
  );
}

function StatusPill(props: { value: string; map?: Record<string, string> }) {
  const cls = (props.map ?? STATUS_BADGE)[props.value] ?? "bg-muted text-muted-foreground";
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 font-medium text-[11px] ${cls}`}>
      {props.value.replace(/_/g, " ")}
    </span>
  );
}

function fmtTime(iso: string | null | undefined) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

const NEXT_STATUS: Partial<Record<RuleStatus, RuleStatus[]>> = {
  validated: ["approved", "quarantined", "revoked"],
  approved: ["active", "revoked"],
  active: ["disabled", "revoked"],
  disabled: ["active", "revoked"],
  quarantined: ["draft", "revoked"],
  draft: ["validated", "quarantined", "revoked"],
};

export default function ThreatIntelPage() {
  const t = useTranslations("threatIntel");
  const [sources, setSources] = React.useState<SecuritySource[]>([]);
  const [imports, setImports] = React.useState<RuleImport[]>([]);
  const [rules, setRules] = React.useState<DetectionRule[]>([]);
  const [indicators, setIndicators] = React.useState<ThreatIndicator[]>([]);
  const [runtime, setRuntime] = React.useState<RuntimePolicy | null>(null);
  const [decisions, setDecisions] = React.useState<PolicyDecision[]>([]);
  const [riskSummary, setRiskSummary] = React.useState<PolicyDecisionSummary | null>(null);
  const [events, setEvents] = React.useState<SecurityEvent[]>([]);
  const [chain, setChain] = React.useState<ChainVerification | null>(null);
  const [auditHealth, setAuditHealth] = React.useState<AuditHealth | null>(null);
  const [labScenarios, setLabScenarios] = React.useState<LabScenario[]>([]);
  const [labRuns, setLabRuns] = React.useState<LabRun[]>([]);
  const [labSummary, setLabSummary] = React.useState<LabSummary | null>(null);
  const [plans, setPlans] = React.useState<ValidationPlan[]>([]);
  const [planReports, setPlanReports] = React.useState<Record<number, ValidationReport | null>>({});
  const [findings, setFindings] = React.useState<SecurityFinding[]>([]);
  const [proposals, setProposals] = React.useState<UpgradeProposal[]>([]);
  const [releases, setReleases] = React.useState<ReleasePackage[]>([]);
  const [releaseKey, setReleaseKey] = React.useState<ReleaseKeyStatus | null>(null);
  const [gates, setGates] = React.useState<Record<number, RegressionGate | null>>({});
  const [diff, setDiff] = React.useState<ReleaseDiff | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [sourceDialog, setSourceDialog] = React.useState(false);
  const [scheduleTarget, setScheduleTarget] = React.useState<SecuritySource | null>(null);
  const [syncingId, setSyncingId] = React.useState<number | null>(null);
  const [importDialog, setImportDialog] = React.useState(false);
  const [detail, setDetail] = React.useState<{ rule: DetectionRule; versions: RuleVersion[] } | null>(null);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [
        s,
        i,
        r,
        ind,
        pol,
        dec,
        sum,
        ev,
        ch,
        ah,
        labs,
        labr,
        labsum,
        planList,
        findingList,
        propList,
        relList,
        keyInfo,
      ] = await Promise.all([
        api.securitySources(),
        api.securityImports(),
        api.securityRules(),
        api.securityIndicators(),
        api.securityRuntimePolicy(),
        api.securityDecisions({ limit: 100 }),
        api.securityDecisionSummary(),
        api.securityEvents({ limit: 200 }),
        api.securityVerifyChain(),
        api.securityAuditHealth(),
        api.securityLabScenarios(),
        api.securityLabRuns(),
        api.securityLabSummary(),
        api.securityValidationPlans(),
        api.securityFindings(),
        api.securityProposals(),
        api.securityReleases(),
        api.securityReleaseKey(),
      ]);
      setSources(s);
      setImports(i);
      setRules(r);
      setIndicators(ind);
      setRuntime(pol);
      setDecisions(dec);
      setRiskSummary(sum);
      setEvents(ev);
      setChain(ch);
      setAuditHealth(ah);
      setLabScenarios(labs);
      setLabRuns(labr);
      setLabSummary(labsum);
      setPlans(planList);
      setFindings(findingList);
      setProposals(propList);
      setReleases(relList);
      setReleaseKey(keyInfo);
      const rep: Record<number, ValidationReport | null> = {};
      await Promise.all(
        planList.map(async (plan) => {
          const runs = await api.securityValidationRuns(plan.id);
          const done = runs.find((r) => r.status === "completed");
          rep[plan.id] = done ? await api.securityValidationReport(done.id) : null;
        }),
      );
      setPlanReports(rep);
      const gateMap: Record<number, RegressionGate | null> = {};
      await Promise.all(
        propList.map(async (p) => {
          gateMap[p.id] = await api.securityProposalGate(p.id);
        }),
      );
      setGates(gateMap);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const pending = imports.filter((i) => i.status === "pending");

  async function toggleSource(src: SecuritySource) {
    try {
      const updated = await api.setSecuritySourceEnabled(src.id, !src.enabled);
      setSources((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function syncSource(src: SecuritySource) {
    setSyncingId(src.id);
    try {
      const res = await api.securitySyncSource(src.id);
      toast.success(t("sources.syncDone", { imported: res.imported, rejected: res.rejected }));
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSyncingId(null);
    }
  }

  async function promote(imp: RuleImport) {
    try {
      const res = await api.securityPromoteImport(imp.id, t("imports.defaultChangelog"));
      toast.success(t("imports.promotedToast", { version: res.version }));
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function reject(imp: RuleImport) {
    const reason = window.prompt(t("imports.rejectPrompt"));
    if (!reason?.trim()) return;
    try {
      await api.securityRejectImport(imp.id, reason.trim());
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function transition(rule: DetectionRule, status: RuleStatus) {
    try {
      await api.securityTransitionRule(rule.id, status);
      await loadAll();
      if (detail?.rule.id === rule.id) {
        setDetail(await api.securityRule(rule.id));
      }
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function rollback(rule: DetectionRule, version: number) {
    try {
      await api.securityRollbackRule(rule.id, version);
      setDetail(await api.securityRule(rule.id));
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function saveRuntime(policy: RuntimePolicy) {
    try {
      setRuntime(await api.setSecurityRuntimePolicy(policy));
      toast.success(t("runtime.saved"));
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function toggleEmergencyStop(stop: boolean) {
    try {
      const res = await api.securityEmergencyStop(stop);
      setRuntime(await api.securityRuntimePolicy());
      toast.success(stop ? t("runtime.emergencyStopped", { tasks: res.paused_tasks }) : t("runtime.emergencyCleared"));
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function approvePlan(id: number) {
    try {
      await api.securityApproveValidationPlan(id);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function startPlanRun(id: number) {
    try {
      await api.securityStartValidationRun(id);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function decideProposal(id: number, approve: boolean) {
    try {
      await api.securityDecideProposal(id, approve);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function runGate(proposalId: number) {
    try {
      const gate = await api.securityRunProposalGate(proposalId);
      setGates((prev) => ({ ...prev, [proposalId]: gate }));
      if (gate.status === "pass") {
        toast.success(t("evolution.gatePass", { total: gate.total }));
      } else {
        toast.error(t("evolution.gateFail", { failed: gate.failed, total: gate.total }));
      }
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function showDiff(id: number) {
    try {
      setDiff(await api.securityReleaseDiff(id));
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function cutRelease(proposalId: number) {
    try {
      await api.securityCreateRelease(proposalId);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function rollbackRelease(id: number) {
    try {
      await api.securityRollbackRelease(id);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function rotateReleaseKey() {
    try {
      const next = await api.securityRotateReleaseKey();
      setReleaseKey((prev) => ({ ...next, rotations: prev?.rotations ?? [] }));
      toast.success(t("evolution.keyRotated", { fingerprint: next.current_fingerprint }));
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function runLab(scenarioId?: number) {
    try {
      if (scenarioId) {
        await api.securityLabRunScenario(scenarioId);
      } else {
        const res = await api.securityLabRunAll();
        toast.success(t("lab.ranAll", { pass: res.pass, fail: res.fail }));
      }
      const [scenarios, runs, summary] = await Promise.all([
        api.securityLabScenarios(),
        api.securityLabRuns(),
        api.securityLabSummary(),
        api.securityValidationPlans(),
        api.securityFindings(),
        api.securityProposals(),
        api.securityReleases(),
      ]);
      setLabScenarios(scenarios);
      setLabRuns(runs);
      setLabSummary(summary);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl">{t("title")}</h1>
          <p className="mt-1 max-w-3xl text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
            <RefreshCwIcon className="mr-1 size-4" />
            {t("refresh")}
          </Button>
          <Button size="sm" onClick={() => setImportDialog(true)}>
            <PlusIcon className="mr-1 size-4" />
            {t("imports.importRule")}
          </Button>
        </div>
      </div>

      <Tabs defaultValue="sources">
        <TabsList>
          <TabsTrigger value="sources">
            {t("tabs.sources")} ({sources.length})
          </TabsTrigger>
          <TabsTrigger value="imports">
            {t("tabs.imports")} ({pending.length})
          </TabsTrigger>
          <TabsTrigger value="rules">
            {t("tabs.rules")} ({rules.length})
          </TabsTrigger>
          <TabsTrigger value="indicators">
            {t("tabs.indicators")} ({indicators.length})
          </TabsTrigger>
          <TabsTrigger value="runtime">{t("tabs.runtime")}</TabsTrigger>
          <TabsTrigger value="timeline">{t("tabs.timeline")}</TabsTrigger>
          <TabsTrigger value="lab">{t("tabs.lab")}</TabsTrigger>
          <TabsTrigger value="evolution">{t("tabs.evolution")}</TabsTrigger>
        </TabsList>

        <TabsContent value="sources" className="mt-3">
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("sources.name")}</TableHead>
                    <TableHead>{t("sources.type")}</TableHead>
                    <TableHead>{t("sources.lastSync")}</TableHead>
                    <TableHead>{t("sources.license")}</TableHead>
                    <TableHead>{t("sources.trust")}</TableHead>
                    <TableHead>{t("sources.enabled")}</TableHead>
                    <TableHead className="w-64" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sources.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell>
                        <div className="font-medium">{s.name}</div>
                        {s.source_uri ? (
                          <div className="max-w-[360px] truncate text-muted-foreground text-xs">{s.source_uri}</div>
                        ) : null}
                      </TableCell>
                      <TableCell>{s.source_type}</TableCell>
                      <TableCell>
                        {s.last_synced_at ? (
                          <div className="flex flex-col gap-0.5">
                            <StatusPill value={s.last_sync_status || "succeeded"} map={STATUS_BADGE} />
                            <span className="text-muted-foreground text-xs">{fmtTime(s.last_synced_at)}</span>
                          </div>
                        ) : (
                          <span className="text-muted-foreground text-xs">{t("sources.never")}</span>
                        )}
                      </TableCell>
                      <TableCell>{s.license || "—"}</TableCell>
                      <TableCell>
                        <StatusPill value={s.trust_level} map={{}} />
                      </TableCell>
                      <TableCell>
                        <StatusPill value={s.enabled ? "active" : "disabled"} map={STATUS_BADGE} />
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          {(s.source_type === "http" || s.source_type === "taxii" || s.source_type === "file") && (
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={syncingId === s.id}
                              onClick={() => void syncSource(s)}
                            >
                              {syncingId === s.id ? t("sources.syncing") : t("sources.syncNow")}
                            </Button>
                          )}
                          <Button variant="ghost" size="sm" onClick={() => setScheduleTarget(s)}>
                            {t("sources.schedule")}
                          </Button>
                          <Button variant="ghost" size="sm" onClick={() => void toggleSource(s)}>
                            {s.enabled ? t("sources.disable") : t("sources.enable")}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                  {sources.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={7} className="py-8 text-center text-muted-foreground text-sm">
                        {t("sources.empty")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
          <div className="mt-2">
            <Button variant="outline" size="sm" onClick={() => setSourceDialog(true)}>
              <PlusIcon className="mr-1 size-4" />
              {t("sources.add")}
            </Button>
          </div>
        </TabsContent>

        <TabsContent value="imports" className="mt-3">
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("imports.rule")}</TableHead>
                    <TableHead>{t("imports.severity")}</TableHead>
                    <TableHead>{t("imports.status")}</TableHead>
                    <TableHead>{t("imports.created")}</TableHead>
                    <TableHead className="w-40" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {imports.map((imp) => (
                    <TableRow key={imp.id}>
                      <TableCell>
                        <div className="font-medium">{imp.name || imp.external_id || `#${imp.id}`}</div>
                        <div className="max-w-[420px] truncate font-mono text-muted-foreground text-xs">
                          {imp.external_id}
                        </div>
                        {imp.reject_reason ? (
                          <div className="mt-1 text-red-600 text-xs">{imp.reject_reason}</div>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        {imp.severity ? <StatusPill value={imp.severity} map={SEVERITY_BADGE} /> : "—"}
                      </TableCell>
                      <TableCell>
                        <StatusPill value={imp.status} />
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">{fmtTime(imp.created_at)}</TableCell>
                      <TableCell>
                        {imp.status === "pending" ? (
                          <div className="flex gap-1">
                            <Button size="sm" variant="outline" onClick={() => void promote(imp)}>
                              <CheckIcon className="mr-1 size-3.5" />
                              {t("imports.promote")}
                            </Button>
                            <Button size="sm" variant="ghost" onClick={() => void reject(imp)}>
                              <XIcon className="mr-1 size-3.5" />
                              {t("imports.reject")}
                            </Button>
                          </div>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  ))}
                  {imports.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        {t("imports.empty")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="rules" className="mt-3">
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("rules.name")}</TableHead>
                    <TableHead>{t("rules.severity")}</TableHead>
                    <TableHead>{t("rules.status")}</TableHead>
                    <TableHead>{t("rules.version")}</TableHead>
                    <TableHead className="w-64" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rules.map((r) => (
                    <TableRow key={r.id}>
                      <TableCell>
                        <div className="font-medium">{r.name}</div>
                        <div className="max-w-[420px] truncate font-mono text-muted-foreground text-xs">
                          {r.external_id}
                        </div>
                      </TableCell>
                      <TableCell>
                        <StatusPill value={r.severity} map={SEVERITY_BADGE} />
                      </TableCell>
                      <TableCell>
                        <StatusPill value={r.status} />
                      </TableCell>
                      <TableCell className="tabular-nums">v{r.current_version}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          {(NEXT_STATUS[r.status] ?? []).map((next) => (
                            <Button
                              key={next}
                              size="sm"
                              variant={next === "revoked" ? "ghost" : "outline"}
                              onClick={() => void transition(r, next)}
                            >
                              {t(`rules.actions.${next}`)}
                            </Button>
                          ))}
                          <Button size="sm" variant="ghost" onClick={() => void api.securityRule(r.id).then(setDetail)}>
                            {t("rules.details")}
                            <ChevronDownIcon className="ml-1 size-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                  {rules.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        {t("rules.empty")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="indicators" className="mt-3">
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("indicators.type")}</TableHead>
                    <TableHead>{t("indicators.value")}</TableHead>
                    <TableHead>{t("indicators.tags")}</TableHead>
                    <TableHead>{t("indicators.confidence")}</TableHead>
                    <TableHead>{t("indicators.validUntil")}</TableHead>
                    <TableHead>{t("indicators.status")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {indicators.map((i) => (
                    <TableRow key={i.id}>
                      <TableCell className="font-mono text-xs">{i.type}</TableCell>
                      <TableCell className="max-w-[420px] truncate font-mono text-xs">{i.value}</TableCell>
                      <TableCell>
                        <div className="flex max-w-[260px] flex-wrap gap-1">
                          {(i.tags ?? []).slice(0, 4).map((tag) => (
                            <span key={tag} className="bg-muted rounded px-1.5 py-0.5 text-[11px]">
                              {tag}
                            </span>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell className="tabular-nums">{i.confidence.toFixed(2)}</TableCell>
                      <TableCell className="text-muted-foreground text-xs">{fmtTime(i.valid_until)}</TableCell>
                      <TableCell>
                        <StatusPill value={i.status} />
                      </TableCell>
                    </TableRow>
                  ))}
                  {indicators.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={6} className="py-8 text-center text-muted-foreground text-sm">
                        {t("indicators.empty")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="runtime" className="mt-3 space-y-3">
          <Card>
            <CardContent className="space-y-4 p-4">
              <div>
                <div className="font-medium">{t("runtime.policyTitle")}</div>
                <p className="mt-1 text-muted-foreground text-sm">{t("runtime.policyHint")}</p>
              </div>
              {runtime ? (
                <div className="space-y-3">
                  <div className="rounded-lg border border-destructive/40 bg-destructive/5 px-3 py-2">
                    <div className="flex items-start justify-between gap-4">
                      <div>
                        <div className="font-medium text-sm">{t("runtime.emergencyStop")}</div>
                        <div className="text-muted-foreground text-xs">{t("runtime.emergencyStopHint")}</div>
                        {runtime.emergency_stop ? (
                          <div className="mt-1 text-destructive text-xs">{t("runtime.emergencyActive")}</div>
                        ) : null}
                      </div>
                      <Switch checked={runtime.emergency_stop} onCheckedChange={(v) => void toggleEmergencyStop(v)} />
                    </div>
                  </div>
                  <RuntimeToggle
                    label={t("runtime.readOnly")}
                    hint={t("runtime.readOnlyHint")}
                    checked={runtime.read_only_mode}
                    onChange={(v) => void saveRuntime({ ...runtime, read_only_mode: v })}
                  />
                  <RuntimeToggle
                    label={t("runtime.failClosed")}
                    hint={t("runtime.failClosedHint")}
                    checked={runtime.fail_closed}
                    onChange={(v) => void saveRuntime({ ...runtime, fail_closed: v })}
                  />
                  <RuntimeToggle
                    label={t("runtime.engine")}
                    hint={t("runtime.engineHint")}
                    checked={runtime.risk_engine_enabled}
                    onChange={(v) => void saveRuntime({ ...runtime, risk_engine_enabled: v })}
                  />
                  <RuntimeToggle
                    label={t("runtime.egress")}
                    hint={t("runtime.egressHint")}
                    checked={runtime.egress_mode === "enforce"}
                    onChange={(v) => void saveRuntime({ ...runtime, egress_mode: v ? "enforce" : "off" })}
                  />
                  <div className="rounded-lg border px-3 py-2">
                    <div className="font-medium text-sm">{t("runtime.egressAllow")}</div>
                    <div className="mb-2 text-muted-foreground text-xs">{t("runtime.egressAllowHint")}</div>
                    <Textarea
                      className="font-mono text-xs"
                      rows={2}
                      value={runtime.egress_allow}
                      onChange={(e) => setRuntime({ ...runtime, egress_allow: e.target.value })}
                      onBlur={() => void saveRuntime(runtime)}
                      placeholder={"example.com, .corp.example, 10.0.0.0/8"}
                    />
                  </div>
                </div>
              ) : null}
            </CardContent>
          </Card>

          {riskSummary ? (
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
              {(["critical", "high", "medium", "low", "info"] as const).map((level) => (
                <div key={level} className="rounded-lg border px-3 py-2">
                  <div className="text-muted-foreground text-xs">{level}</div>
                  <div className="mt-0.5 font-semibold text-lg tabular-nums">{riskSummary.by_level[level] ?? 0}</div>
                </div>
              ))}
            </div>
          ) : null}

          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("runtime.risk")}</TableHead>
                    <TableHead>{t("runtime.decision")}</TableHead>
                    <TableHead>{t("runtime.tool")}</TableHead>
                    <TableHead>{t("runtime.reason")}</TableHead>
                    <TableHead>{t("runtime.task")}</TableHead>
                    <TableHead>{t("runtime.time")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {decisions.map((d) => (
                    <TableRow key={d.id}>
                      <TableCell>
                        <StatusPill value={d.risk_level} map={SEVERITY_BADGE} />
                      </TableCell>
                      <TableCell>
                        <StatusPill value={d.decision} map={DECISION_BADGE} />
                      </TableCell>
                      <TableCell className="font-mono text-xs">{d.tool_name}</TableCell>
                      <TableCell className="max-w-[420px]">
                        <div>{d.reason || "—"}</div>
                        <div className="mt-0.5 text-muted-foreground text-xs">
                          {d.signals.map((s) => s.id).join(", ")}
                          {d.confidence ? ` · conf ${d.confidence.toFixed(2)}` : ""}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{d.task_id || "—"}</TableCell>
                      <TableCell className="text-muted-foreground text-xs">{fmtTime(d.created_at)}</TableCell>
                    </TableRow>
                  ))}
                  {decisions.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={6} className="py-8 text-center text-muted-foreground text-sm">
                        {t("runtime.empty")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="timeline" className="mt-3 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-3">
              <span className="font-medium">{t("timeline.title")}</span>
              {chain ? (
                <span
                  className={`rounded-full px-2 py-0.5 font-medium text-[11px] ${
                    chain.valid ? "bg-emerald-500/10 text-emerald-700" : "bg-red-500/10 text-red-700"
                  }`}
                >
                  {chain.valid
                    ? t("timeline.chainOk", { count: chain.checked })
                    : t("timeline.chainBroken", { id: chain.broken_at ?? 0 })}
                </span>
              ) : null}
              {auditHealth ? (
                <span className="text-muted-foreground text-xs">
                  {t("timeline.collector", {
                    written: auditHealth.stats?.written ?? 0,
                    dropped: auditHealth.stats?.dropped ?? 0,
                  })}
                </span>
              ) : null}
            </div>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" asChild>
                <a href={api.securityEventsExportUrl({ format: "jsonl" })} target="_blank" rel="noreferrer">
                  {t("timeline.exportJsonl")}
                </a>
              </Button>
              <Button variant="outline" size="sm" asChild>
                <a href={api.securityEventsExportUrl({ format: "csv" })} target="_blank" rel="noreferrer">
                  {t("timeline.exportCsv")}
                </a>
              </Button>
            </div>
          </div>

          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("timeline.time")}</TableHead>
                    <TableHead>{t("timeline.severity")}</TableHead>
                    <TableHead>{t("timeline.event")}</TableHead>
                    <TableHead>{t("timeline.tool")}</TableHead>
                    <TableHead>{t("timeline.trace")}</TableHead>
                    <TableHead>{t("timeline.task")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {events.map((e) => (
                    <TableRow key={e.id}>
                      <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                        {fmtTime(e.occurred_at)}
                      </TableCell>
                      <TableCell>
                        <StatusPill value={e.severity} map={SEVERITY_BADGE} />
                      </TableCell>
                      <TableCell className="font-mono text-xs">{e.event_type}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {String((e.attributes as { tool?: unknown }).tool ?? "—")}
                      </TableCell>
                      <TableCell className="max-w-[180px] truncate font-mono text-muted-foreground text-xs">
                        {e.trace_id}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{e.task_id || "—"}</TableCell>
                    </TableRow>
                  ))}
                  {events.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={6} className="py-8 text-center text-muted-foreground text-sm">
                        {t("timeline.empty")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="lab" className="mt-3 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-3">
              <span className="font-medium">{t("lab.title")}</span>
              {labSummary ? (
                <span className="text-muted-foreground text-xs">
                  {t("lab.summaryText", {
                    enabled: labSummary.enabled,
                    pass: labSummary.last_pass,
                    fail: labSummary.last_fail,
                  })}
                </span>
              ) : null}
            </div>
            <Button size="sm" onClick={() => void runLab()}>
              <ShieldCheckIcon className="mr-1 size-4" />
              {t("lab.runAll")}
            </Button>
          </div>
          <p className="text-muted-foreground text-sm">{t("lab.hint")}</p>

          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("lab.name")}</TableHead>
                    <TableHead>{t("lab.category")}</TableHead>
                    <TableHead>{t("lab.expected")}</TableHead>
                    <TableHead>{t("lab.lastRun")}</TableHead>
                    <TableHead className="w-28" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {labScenarios.map((sc) => {
                    const run = labRuns.find((r) => r.scenario_id === sc.id);
                    return (
                      <TableRow key={sc.id}>
                        <TableCell>
                          <div className="font-medium">{sc.name}</div>
                          <div className="text-muted-foreground text-xs">
                            v{sc.version} · {sc.tool}
                            {sc.builtin ? ` · ${t("lab.builtin")}` : ""}
                          </div>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{sc.category}</TableCell>
                        <TableCell className="text-xs">
                          {sc.expected_action} / {sc.expected_min_risk}
                          {sc.expected_signals.length ? (
                            <div className="font-mono text-muted-foreground">{sc.expected_signals.join(", ")}</div>
                          ) : null}
                        </TableCell>
                        <TableCell>
                          {run ? (
                            <div className="space-y-0.5">
                              <StatusPill
                                value={run.status}
                                map={{
                                  pass: "bg-emerald-500/10 text-emerald-700",
                                  fail: "bg-red-500/10 text-red-700",
                                  error: "bg-amber-500/10 text-amber-700",
                                }}
                              />
                              <div className="text-muted-foreground text-xs">
                                {run.observed_action} / {run.observed_risk}
                              </div>
                              {run.detail ? <div className="text-red-600 text-xs">{run.detail}</div> : null}
                            </div>
                          ) : (
                            <span className="text-muted-foreground text-xs">{t("lab.never")}</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <Button size="sm" variant="outline" onClick={() => void runLab(sc.id)}>
                            {t("lab.run")}
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                  {labScenarios.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        {t("lab.empty")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="evolution" className="mt-3 space-y-3">
          <div>
            <div className="font-medium">{t("evolution.validationTitle")}</div>
            <p className="mt-1 text-muted-foreground text-sm">{t("evolution.validationHint")}</p>
          </div>
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("evolution.plan")}</TableHead>
                    <TableHead>{t("evolution.status")}</TableHead>
                    <TableHead>{t("evolution.detection")}</TableHead>
                    <TableHead>{t("evolution.falsePositive")}</TableHead>
                    <TableHead>{t("evolution.evidence")}</TableHead>
                    <TableHead className="w-40" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {plans.map((plan) => {
                    const rep = planReports[plan.id];
                    return (
                      <TableRow key={plan.id}>
                        <TableCell>
                          <div className="font-medium">{plan.name}</div>
                          <div className="text-muted-foreground text-xs">{plan.owner || "—"}</div>
                        </TableCell>
                        <TableCell>
                          <StatusPill value={plan.status} />
                        </TableCell>
                        <TableCell className="tabular-nums">
                          {rep ? `${(rep.report.detection_rate * 100).toFixed(1)}%` : "—"}
                        </TableCell>
                        <TableCell className="tabular-nums">
                          {rep ? `${(rep.report.false_positive_rate * 100).toFixed(1)}%` : "—"}
                        </TableCell>
                        <TableCell className="tabular-nums">
                          {rep ? `${(rep.report.evidence_rate * 100).toFixed(1)}%` : "—"}
                        </TableCell>
                        <TableCell>
                          <div className="flex gap-1">
                            {plan.status === "draft" || plan.status === "pending_approval" ? (
                              <Button size="sm" variant="outline" onClick={() => void approvePlan(plan.id)}>
                                {plan.status === "pending_approval"
                                  ? t("evolution.secondApproval")
                                  : t("evolution.approve")}
                              </Button>
                            ) : null}
                            {plan.status === "approved" ? (
                              <Button size="sm" variant="outline" onClick={() => void startPlanRun(plan.id)}>
                                {t("evolution.run")}
                              </Button>
                            ) : null}
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                  {plans.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={6} className="py-6 text-center text-muted-foreground text-sm">
                        {t("evolution.noPlans")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <div>
            <div className="font-medium">{t("evolution.findingsTitle")}</div>
            <p className="mt-1 text-muted-foreground text-sm">{t("evolution.findingsHint")}</p>
          </div>
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("evolution.finding")}</TableHead>
                    <TableHead>{t("evolution.severity")}</TableHead>
                    <TableHead>{t("evolution.status")}</TableHead>
                    <TableHead>{t("evolution.proposal")}</TableHead>
                    <TableHead className="w-56" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {findings.map((f) => {
                    const prop = proposals.find((p) => p.finding_id === f.id);
                    const rel = prop
                      ? releases.find((r) => r.proposal_id === prop.id && r.status === "released")
                      : undefined;
                    const gate = prop ? gates[prop.id] : undefined;
                    return (
                      <TableRow key={f.id}>
                        <TableCell>
                          <div className="font-medium">{f.title}</div>
                          <div className="text-muted-foreground text-xs">{f.source_type}</div>
                        </TableCell>
                        <TableCell>
                          <StatusPill value={f.severity} map={SEVERITY_BADGE} />
                        </TableCell>
                        <TableCell>
                          <StatusPill value={f.status} />
                        </TableCell>
                        <TableCell>
                          {prop ? <StatusPill value={prop.status} /> : "—"}
                          {gate ? (
                            <div className="mt-1">
                              <StatusPill
                                value={gate.status}
                                map={{
                                  pass: "bg-emerald-500/10 text-emerald-700",
                                  fail: "bg-red-500/10 text-red-700",
                                }}
                              />
                              <div className="text-muted-foreground text-xs">
                                {t("evolution.gateCount", {
                                  failed: gate.failed,
                                  total: gate.total,
                                })}
                              </div>
                            </div>
                          ) : null}
                          {rel ? <div className="text-muted-foreground text-xs">v{rel.version}</div> : null}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {prop?.status === "draft" || prop?.status === "pending_approval" ? (
                              <>
                                <Button size="sm" variant="outline" onClick={() => void decideProposal(prop.id, true)}>
                                  {prop?.status === "pending_approval"
                                    ? t("evolution.secondApproval")
                                    : t("evolution.approve")}
                                </Button>
                                <Button size="sm" variant="ghost" onClick={() => void decideProposal(prop.id, false)}>
                                  {t("evolution.reject")}
                                </Button>
                              </>
                            ) : null}
                            {prop?.status === "approved" ? (
                              <>
                                <Button size="sm" variant="ghost" onClick={() => void runGate(prop.id)}>
                                  {t("evolution.runGate")}
                                </Button>
                                <Button size="sm" variant="outline" onClick={() => void cutRelease(prop.id)}>
                                  {t("evolution.release")}
                                </Button>
                              </>
                            ) : null}
                            {rel ? (
                              <Button size="sm" variant="ghost" onClick={() => void rollbackRelease(rel.id)}>
                                {t("evolution.rollback")}
                              </Button>
                            ) : null}
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                  {findings.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-6 text-center text-muted-foreground text-sm">
                        {t("evolution.noFindings")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="flex flex-wrap items-start justify-between gap-4 p-4">
              <div>
                <div className="font-medium">{t("evolution.signingKeyTitle")}</div>
                <p className="mt-1 max-w-3xl text-muted-foreground text-sm">{t("evolution.signingKeyHint")}</p>
                <div className="mt-2 flex flex-wrap gap-x-6 gap-y-1 text-xs">
                  <span>
                    {t("evolution.currentKey")}{" "}
                    <code className="font-mono">{releaseKey?.current_fingerprint ?? "—"}</code>
                  </span>
                  <span>
                    {t("evolution.nextKey")} <code className="font-mono">{releaseKey?.next_fingerprint ?? "—"}</code>
                  </span>
                  <span className="text-muted-foreground">
                    {t("evolution.rotationsCount", { count: releaseKey?.rotations.length ?? 0 })}
                  </span>
                </div>
              </div>
              <Button size="sm" variant="outline" onClick={() => void rotateReleaseKey()}>
                {t("evolution.rotateKey")}
              </Button>
            </CardContent>
          </Card>

          <div>
            <div className="font-medium">{t("evolution.releasesTitle")}</div>
            <p className="mt-1 text-muted-foreground text-sm">{t("evolution.releasesHint")}</p>
          </div>
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("evolution.version")}</TableHead>
                    <TableHead>{t("evolution.hash")}</TableHead>
                    <TableHead>{t("evolution.status")}</TableHead>
                    <TableHead>{t("evolution.releasedAt")}</TableHead>
                    <TableHead className="w-24" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {releases.map((r) => (
                    <TableRow key={r.id}>
                      <TableCell className="tabular-nums">v{r.version}</TableCell>
                      <TableCell className="max-w-[320px] truncate font-mono text-xs">{r.package_hash}</TableCell>
                      <TableCell>
                        <StatusPill value={r.status} />
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">{fmtTime(r.released_at)}</TableCell>
                      <TableCell>
                        <Button size="sm" variant="ghost" onClick={() => void showDiff(r.id)}>
                          {t("evolution.diff")}
                        </Button>
                        <Button asChild size="sm" variant="ghost">
                          <a href={api.securityReleasePackageUrl(r.id)} target="_blank" rel="noreferrer">
                            {t("evolution.downloadPackage")}
                          </a>
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                  {releases.length === 0 && !loading ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-6 text-center text-muted-foreground text-sm">
                        {t("evolution.noReleases")}
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Dialog open={diff !== null} onOpenChange={(open) => !open && setDiff(null)}>
        <DialogContent className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{t("evolution.diffTitle")}</DialogTitle>
          </DialogHeader>
          {diff ? (
            <div className="space-y-3">
              <div className="text-muted-foreground text-sm">
                {diff.from
                  ? t("evolution.diffFromTo", { from: diff.from.version, to: diff.to.version })
                  : t("evolution.diffFirst", { to: diff.to.version })}
              </div>
              {!diff.from_available && diff.from ? (
                <div className="text-muted-foreground text-sm">{t("evolution.diffUnavailable")}</div>
              ) : diff.changes.length === 0 ? (
                <div className="text-muted-foreground text-sm">{t("evolution.diffNone")}</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("evolution.diffField")}</TableHead>
                      <TableHead>{t("evolution.diffFrom")}</TableHead>
                      <TableHead>{t("evolution.diffTo")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {diff.changes.map((c) => (
                      <TableRow key={c.field}>
                        <TableCell className="font-mono text-xs">{c.field}</TableCell>
                        <TableCell className="max-w-[280px] text-xs">{c.from || "—"}</TableCell>
                        <TableCell className="max-w-[280px] text-xs">{c.to || "—"}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          ) : null}
        </DialogContent>
      </Dialog>

      <AddSourceDialog open={sourceDialog} onOpenChange={setSourceDialog} onCreated={() => void loadAll()} />
      <ScheduleSourceDialog
        source={scheduleTarget}
        onOpenChange={(open) => !open && setScheduleTarget(null)}
        onSaved={() => {
          setScheduleTarget(null);
          void loadAll();
        }}
      />
      <ImportRuleDialog
        open={importDialog}
        onOpenChange={setImportDialog}
        sources={sources}
        onImported={() => void loadAll()}
      />
      <RuleDetailDialog detail={detail} onOpenChange={(open) => !open && setDetail(null)} onRollback={rollback} />
    </div>
  );
}

function AddSourceDialog(props: { open: boolean; onOpenChange: (v: boolean) => void; onCreated: () => void }) {
  const t = useTranslations("threatIntel");
  const [name, setName] = React.useState("");
  const [uri, setUri] = React.useState("");
  const [license, setLicense] = React.useState("");
  const [type, setType] = React.useState<SecuritySource["source_type"]>("manual");
  const [trust, setTrust] = React.useState<SecuritySource["trust_level"]>("unverified");
  const [format, setFormat] = React.useState<SecuritySource["default_format"]>("auto");
  const [intervalHours, setIntervalHours] = React.useState("0");
  const [authToken, setAuthToken] = React.useState("");
  const [discoverOpen, setDiscoverOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  async function submit() {
    if (!name.trim()) return;
    setSaving(true);
    try {
      await api.createSecuritySource({
        name: name.trim(),
        source_type: type,
        source_uri: uri.trim(),
        license: license.trim(),
        trust_level: trust,
        default_format: format,
        sync_interval_seconds: Math.max(0, Math.round(Number(intervalHours || "0") * 3600)),
        auth_token: authToken.trim(),
      });
      props.onCreated();
      props.onOpenChange(false);
      setName("");
      setUri("");
      setLicense("");
      setFormat("auto");
      setIntervalHours("0");
      setAuthToken("");
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={props.open} onOpenChange={props.onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("sources.add")}</DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1">
            <Label>{t("sources.name")}</Label>
            <Input value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label>{t("sources.type")}</Label>
              <Select value={type} onValueChange={(v) => setType(v as SecuritySource["source_type"])}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {["manual", "git", "http", "file", "taxii", "misp"].map((v) => (
                    <SelectItem key={v} value={v}>
                      {v}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label>{t("sources.trust")}</Label>
              <Select value={trust} onValueChange={(v) => setTrust(v as SecuritySource["trust_level"])}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {["unverified", "community", "verified", "internal"].map((v) => (
                    <SelectItem key={v} value={v}>
                      {v}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="space-y-1">
            <Label>{t("sources.uri")}</Label>
            <Input value={uri} onChange={(e) => setUri(e.target.value)} placeholder="https://" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label>{t("sources.format")}</Label>
              <Select value={format} onValueChange={(v) => setFormat(v as SecuritySource["default_format"])}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {["auto", "sigma", "yara", "suricata", "stix", "misp"].map((v) => (
                    <SelectItem key={v} value={v}>
                      {v}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label>{t("sources.intervalHours")}</Label>
              <Input
                type="number"
                min="0"
                step="0.5"
                value={intervalHours}
                onChange={(e) => setIntervalHours(e.target.value)}
                placeholder="0"
              />
            </div>
          </div>
          <div className="space-y-1">
            <Label>{t("sources.license")}</Label>
            <Input value={license} onChange={(e) => setLicense(e.target.value)} placeholder="MIT" />
          </div>
          {type === "misp" || type === "taxii" ? (
            <div className="space-y-1">
              <Label>{type === "misp" ? t("sources.mispToken") : t("sources.discoverToken")}</Label>
              <Input
                type="password"
                autoComplete="off"
                value={authToken}
                onChange={(e) => setAuthToken(e.target.value)}
                placeholder={type === "misp" ? "MISP automation API key" : "Bearer token"}
              />
              <p className="text-muted-foreground text-xs">{t("sources.mispTokenHint")}</p>
            </div>
          ) : null}
          {type === "taxii" ? (
            <Button variant="outline" size="sm" onClick={() => setDiscoverOpen(true)}>
              {t("sources.discover")}
            </Button>
          ) : null}
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={() => props.onOpenChange(false)}>
            {t("cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={saving || !name.trim()}>
            {t("save")}
          </Button>
        </DialogFooter>
      </DialogContent>
      <TaxiiDiscoverDialog
        open={discoverOpen}
        onOpenChange={setDiscoverOpen}
        onPick={(collection) => {
          setUri(collection.objects_url);
          setFormat("auto");
          setDiscoverOpen(false);
        }}
      />
    </Dialog>
  );
}

function TaxiiDiscoverDialog(props: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onPick: (collection: TaxiiCollection) => void;
}) {
  const t = useTranslations("threatIntel");
  const [baseURL, setBaseURL] = React.useState("");
  const [token, setToken] = React.useState("");
  const [collections, setCollections] = React.useState<TaxiiCollection[]>([]);
  const [loading, setLoading] = React.useState(false);

  async function discover() {
    if (!baseURL.trim()) return;
    setLoading(true);
    try {
      const res = await api.discoverTaxiiCollections(baseURL.trim(), token.trim());
      setCollections(res.collections);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <Dialog open={props.open} onOpenChange={props.onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("sources.discoverTitle")}</DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          <p className="text-muted-foreground text-sm">{t("sources.discoverHint")}</p>
          <div className="space-y-1">
            <Label>{t("sources.discoverBase")}</Label>
            <Input
              value={baseURL}
              onChange={(e) => setBaseURL(e.target.value)}
              placeholder="https://taxii.example.com"
            />
          </div>
          <div className="space-y-1">
            <Label>{t("sources.discoverToken")}</Label>
            <Input type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} />
          </div>
          <Button variant="outline" size="sm" disabled={loading || !baseURL.trim()} onClick={() => void discover()}>
            {t("sources.discover")}
          </Button>
          {collections.length === 0 && !loading ? (
            <p className="text-muted-foreground text-sm">{t("sources.discoverEmpty")}</p>
          ) : (
            <div className="max-h-72 space-y-2 overflow-auto">
              {collections.map((c) => (
                <div key={c.objects_url} className="flex items-center justify-between gap-3 rounded border p-2">
                  <div className="min-w-0">
                    <div className="truncate font-medium text-sm">{c.title || c.id}</div>
                    <div className="truncate text-muted-foreground text-xs">{c.objects_url}</div>
                  </div>
                  <Button size="sm" onClick={() => props.onPick(c)}>
                    {t("sources.useCollection")}
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

function ScheduleSourceDialog(props: {
  source: SecuritySource | null;
  onOpenChange: (v: boolean) => void;
  onSaved: () => void;
}) {
  const t = useTranslations("threatIntel");
  const [hours, setHours] = React.useState("0");
  const [format, setFormat] = React.useState<SecuritySource["default_format"]>("auto");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!props.source) return;
    setHours(String((props.source.sync_interval_seconds ?? 0) / 3600));
    setFormat(props.source.default_format ?? "auto");
  }, [props.source]);

  async function submit() {
    if (!props.source) return;
    setSaving(true);
    try {
      await api.updateSecuritySourceSchedule(props.source.id, {
        sync_interval_seconds: Math.max(0, Math.round(Number(hours || "0") * 3600)),
        default_format: format,
      });
      toast.success(t("sources.scheduleSaved"));
      props.onSaved();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={!!props.source} onOpenChange={props.onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("sources.scheduleTitle", { name: props.source?.name ?? "" })}</DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          <p className="text-muted-foreground text-sm">{t("sources.scheduleHint")}</p>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label>{t("sources.format")}</Label>
              <Select value={format} onValueChange={(v) => setFormat(v as SecuritySource["default_format"])}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {["auto", "sigma", "yara", "suricata", "stix"].map((v) => (
                    <SelectItem key={v} value={v}>
                      {v}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label>{t("sources.intervalHours")}</Label>
              <Input
                type="number"
                min="0"
                step="0.5"
                value={hours}
                onChange={(e) => setHours(e.target.value)}
                placeholder="0"
              />
            </div>
          </div>
          {props.source && props.source.last_sync_error ? (
            <p className="text-red-600 text-xs">{props.source.last_sync_error}</p>
          ) : null}
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={() => props.onOpenChange(false)}>
            {t("cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={saving}>
            {t("save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ImportRuleDialog(props: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  sources: SecuritySource[];
  onImported: () => void;
}) {
  const t = useTranslations("threatIntel");
  const [content, setContent] = React.useState("");
  const [sourceId, setSourceId] = React.useState<string>("none");
  const [format, setFormat] = React.useState<"sigma" | "stix" | "yara" | "suricata">("sigma");
  const [saving, setSaving] = React.useState(false);

  async function submit() {
    if (!content.trim()) return;
    setSaving(true);
    try {
      if (format === "stix") {
        const res = await api.securityImportStix(content, sourceId === "none" ? null : Number(sourceId));
        toast.success(
          t("imports.stixToast", { accepted: res.accepted, rejected: res.rejected, indicators: res.indicators }),
        );
        props.onImported();
        props.onOpenChange(false);
        setContent("");
        return;
      }
      const res = await api.securityImportRule(content, sourceId === "none" ? null : Number(sourceId), format);
      toast.success(
        res.duplicate
          ? t("imports.duplicateToast")
          : t("imports.queuedRulesToast", { count: res.imports?.length ?? 1, rejected: res.rejected ?? 0 }),
      );
      props.onImported();
      props.onOpenChange(false);
      setContent("");
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={props.open} onOpenChange={props.onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t("imports.importRule")}</DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          <p className="text-muted-foreground text-sm">{t("imports.hint")}</p>
          <div className="space-y-1">
            <Label>{t("imports.source")}</Label>
            <Select value={sourceId} onValueChange={setSourceId}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">{t("imports.noSource")}</SelectItem>
                {props.sources.map((s) => (
                  <SelectItem key={s.id} value={String(s.id)}>
                    {s.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label>{t("imports.format")}</Label>
            <Select value={format} onValueChange={(v) => setFormat(v as "sigma" | "stix" | "yara" | "suricata")}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="sigma">{t("imports.formatSigma")}</SelectItem>
                <SelectItem value="stix">{t("imports.formatStix")}</SelectItem>
                <SelectItem value="yara">{t("imports.formatYara")}</SelectItem>
                <SelectItem value="suricata">{t("imports.formatSuricata")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label>{t(`imports.contentLabel.${format}`)}</Label>
            <Textarea
              className="min-h-[260px] font-mono text-xs"
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder={t.raw(`imports.placeholderByFormat.${format}`)}
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={() => props.onOpenChange(false)}>
            {t("cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={saving || !content.trim()}>
            {t("imports.queue")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function RuleDetailDialog(props: {
  detail: { rule: DetectionRule; versions: RuleVersion[] } | null;
  onOpenChange: (v: boolean) => void;
  onRollback: (rule: DetectionRule, version: number) => Promise<void>;
}) {
  const t = useTranslations("threatIntel");
  const detail = props.detail;
  return (
    <Dialog open={detail !== null} onOpenChange={props.onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{detail ? detail.rule.name : t("rules.details")}</DialogTitle>
        </DialogHeader>
        {detail && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-2 text-sm">
              <div>
                <span className="text-muted-foreground">{t("rules.status")}: </span>
                <StatusPill value={detail.rule.status} />
              </div>
              <div>
                <span className="text-muted-foreground">{t("rules.version")}: </span>v{detail.rule.current_version}
              </div>
              <div>
                <span className="text-muted-foreground">{t("rules.license")}: </span>
                {detail.rule.license || "—"}
              </div>
              <div>
                <span className="text-muted-foreground">{t("rules.approvedBy")}: </span>
                {detail.rule.approved_by || "—"}
              </div>
            </div>
            <div>
              <div className="mb-1 font-medium text-sm">{t("rules.versions")}</div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>v</TableHead>
                    <TableHead>{t("rules.changelog")}</TableHead>
                    <TableHead>{t("rules.createdBy")}</TableHead>
                    <TableHead>{t("rules.createdAt")}</TableHead>
                    <TableHead className="w-24" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {detail.versions.map((v) => (
                    <TableRow key={v.id}>
                      <TableCell className="tabular-nums">v{v.version}</TableCell>
                      <TableCell>{v.changelog || "—"}</TableCell>
                      <TableCell>{v.created_by || "—"}</TableCell>
                      <TableCell className="text-muted-foreground text-xs">{fmtTime(v.created_at)}</TableCell>
                      <TableCell>
                        {v.version !== detail.rule.current_version ? (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => void props.onRollback(detail.rule, v.version)}
                          >
                            <ShieldCheckIcon className="mr-1 size-3.5" />
                            {t("rules.rollback")}
                          </Button>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
