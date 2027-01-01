"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  FileCode2Icon,
  FileSearch2Icon,
  GitPullRequestIcon,
  PlayIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  UploadIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  BinArtifact,
  IntelChunk,
  IntelDocument,
  IntelTimeline,
  PatchCandidate,
  PatchRun,
  SASTAnalyzerInfo,
  SASTIssue,
  SASTScan,
  SecuritySource,
} from "@/lib/types";

const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-500/15 text-red-600 dark:text-red-400",
  high: "bg-orange-500/15 text-orange-600 dark:text-orange-400",
  medium: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  low: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
  info: "bg-slate-500/15 text-slate-600 dark:text-slate-400",
};

const GRADE_STYLE: Record<string, string> = {
  A: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  B: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
  C: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  D: "bg-orange-500/15 text-orange-600 dark:text-orange-400",
  F: "bg-red-500/15 text-red-600 dark:text-red-400",
};

function Pill({ text, cls }: { text: string; cls?: string }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 font-medium text-[11px] ${cls ?? "bg-muted text-muted-foreground"}`}>
      {text}
    </span>
  );
}

export default function AppSecAnalysisPage() {
  const [tab, setTab] = React.useState("sast");
  const [loading, setLoading] = React.useState(false);

  // SAST state
  const [analyzers, setAnalyzers] = React.useState<SASTAnalyzerInfo[]>([]);
  const [scans, setScans] = React.useState<SASTScan[]>([]);
  const [issues, setIssues] = React.useState<SASTIssue[]>([]);
  const [scanTarget, setScanTarget] = React.useState("");
  const [sarifText, setSarifText] = React.useState("");
  const [sarifTool, setSarifTool] = React.useState("semgrep");
  const [sevFilter, setSevFilter] = React.useState("all");

  // Binary Forensics state
  const [artifacts, setArtifacts] = React.useState<BinArtifact[]>([]);
  const [selectedArtifact, setSelectedArtifact] = React.useState<BinArtifact | null>(null);
  const [binPath, setBinPath] = React.useState("");

  // Patch & Regression state
  const [patches, setPatches] = React.useState<PatchCandidate[]>([]);
  const [selectedPatch, setSelectedPatch] = React.useState<PatchCandidate | null>(null);
  const [patchRuns, setPatchRuns] = React.useState<PatchRun[]>([]);
  const [patchTitle, setPatchTitle] = React.useState("");
  const [patchRepo, setPatchRepo] = React.useState("");
  const [patchRationale, setPatchRationale] = React.useState("");
  const [patchDiff, setPatchDiff] = React.useState("");
  const [patchCmd, setPatchCmd] = React.useState("go test ./...");

  // Threat-Intel QA state
  const [docs, setDocs] = React.useState<IntelDocument[]>([]);
  const [timelines, setTimelines] = React.useState<IntelTimeline[]>([]);
  const [sources, setSources] = React.useState<SecuritySource[]>([]);
  const [docTitle, setDocTitle] = React.useState("");
  const [docFormat, setDocFormat] = React.useState("markdown");
  const [docSourceURI, setDocSourceURI] = React.useState("");
  const [docContent, setDocContent] = React.useState("");
  const [searchQuery, setSearchQuery] = React.useState("");
  const [searchResults, setSearchResults] = React.useState<IntelChunk[]>([]);
  const [iocSourceId, setIocSourceId] = React.useState("");

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [an, sc, is, bin, pt, dc, tl, src] = await Promise.all([
        api.analysisAnalyzers().catch(() => []),
        api.analysisSASTScans().catch(() => []),
        api.analysisSASTIssues({ limit: 100 }).catch(() => []),
        api.analysisBinArtifacts().catch(() => []),
        api.analysisPatches().catch(() => []),
        api.analysisIntelDocuments().catch(() => []),
        api.analysisIntelTimelines().catch(() => []),
        api.securitySources().catch(() => []),
      ]);
      setAnalyzers(an);
      setScans(sc);
      setIssues(is);
      setArtifacts(bin);
      if (bin.length > 0 && !selectedArtifact) setSelectedArtifact(bin[0]);
      setPatches(pt);
      setDocs(dc);
      setTimelines(tl);
      setSources(src);
      if (src.length > 0 && !iocSourceId) setIocSourceId(String(src[0].id));
    } finally {
      setLoading(false);
    }
  }, [iocSourceId, selectedArtifact]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // ---- SAST handlers ----
  async function handleRunScan() {
    if (!scanTarget.trim()) {
      toast.error("Enter a target directory to scan");
      return;
    }
    try {
      const res = await api.analysisRunSASTScan({ target_dir: scanTarget.trim() });
      toast.success(`Scan #${res.scan.id} finished (${res.issues.length} issues)`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleImportSARIF() {
    if (!sarifText.trim()) {
      toast.error("Paste SARIF 2.1.0 JSON first");
      return;
    }
    try {
      const res = await api.analysisImportSARIF({ sarif: sarifText, tool_name: sarifTool });
      toast.success(`Imported SARIF scan #${res.scan.id} (${res.issues.length} issues)`);
      setSarifText("");
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleTriage(id: number, status: SASTIssue["triage_status"]) {
    try {
      await api.analysisTriageSASTIssue(id, { triage_status: status, triage_note: `Updated via workbench to ${status}` });
      toast.success(`Issue #${id} marked ${status}`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handlePromote(id: number) {
    try {
      const r = await api.analysisPromoteSASTIssue(id);
      toast.success(`Promoted SAST issue #${id} to Finding #${r.finding_id}`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  // ---- Binary Forensics handlers ----
  async function handleInspectPath() {
    if (!binPath.trim()) {
      toast.error("Enter a binary path inside the workspace");
      return;
    }
    try {
      const art = await api.analysisInspectBinary({ file_path: binPath.trim() });
      toast.success(`Inspected ${art.file_name} (Grade ${art.hardening_grade})`);
      setSelectedArtifact(art);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleUploadBinary(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 16 * 1024 * 1024) {
      toast.error("Browser upload capped at 16 MiB (use server file path for larger binaries)");
      return;
    }
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let binStr = "";
    for (let i = 0; i < bytes.length; i++) binStr += String.fromCharCode(bytes[i]);
    const b64 = btoa(binStr);
    try {
      const art = await api.analysisInspectBinary({ file_name: file.name, content_base64: b64 });
      toast.success(`Inspected ${art.file_name} (Grade ${art.hardening_grade})`);
      setSelectedArtifact(art);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      e.target.value = "";
    }
  }

  // ---- Patch handlers ----
  async function handleCreatePatch() {
    if (!patchTitle.trim() || !patchRepo.trim() || !patchDiff.trim()) {
      toast.error("Title, repo directory, and unified diff are required");
      return;
    }
    const cmd = patchCmd.trim() ? patchCmd.trim().split(/\s+/) : [];
    try {
      const cand = await api.analysisCreatePatch({
        title: patchTitle.trim(),
        rationale: patchRationale.trim(),
        repo_dir: patchRepo.trim(),
        unified_diff: patchDiff,
        test_command: cmd,
      });
      toast.success(`Patch candidate #${cand.id} created`);
      setSelectedPatch(cand);
      setPatchTitle("");
      setPatchDiff("");
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleVerifyPatch(id: number) {
    try {
      const res = await api.analysisVerifyPatch(id);
      toast.success(
        res.run.tests_passed
          ? `Patch #${id} verified (regression-free in ${res.run.duration_ms}ms)`
          : `Patch #${id} verification failed: ${res.run.error || "test failure"}`,
      );
      setSelectedPatch(res.candidate);
      const runs = await api.analysisPatchRuns(id);
      setPatchRuns(runs);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleDecidePatch(id: number, approve: boolean) {
    try {
      const updated = await api.analysisDecidePatch(id, approve);
      toast.success(`Patch #${id} ${approve ? "approved" : "rejected"}`);
      setSelectedPatch(updated);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  // ---- Threat-Intel QA handlers ----
  async function handleIngestDoc() {
    if (!docTitle.trim() || !docContent.trim()) {
      toast.error("Document title and content are required");
      return;
    }
    try {
      const doc = await api.analysisIngestIntelDocument({
        title: docTitle.trim(),
        format: docFormat,
        source_uri: docSourceURI.trim(),
        content: docContent,
      });
      toast.success(`Indexed "${doc.title}" (${doc.chunk_count} chunks, ${doc.indicators.length} indicators)`);
      setDocTitle("");
      setDocContent("");
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleSearchIntel() {
    if (!searchQuery.trim()) return;
    try {
      const chunks = await api.analysisSearchIntelChunks(searchQuery.trim());
      setSearchResults(chunks);
      if (chunks.length === 0) toast.info("No matching advisory chunks found");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleExtractIOCs(docId: number) {
    const sid = Number(iocSourceId);
    if (!sid) {
      toast.error("Select a registered Threat Intel source first");
      return;
    }
    try {
      const res = await api.analysisExtractIntelIOCs(docId, sid);
      toast.success(`Imported ${res.imported} IOCs into Threat Intel Hub (${res.skipped} skipped)`);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const filteredIssues = sevFilter === "all" ? issues : issues.filter((i) => i.severity === sevFilter);

  return (
    <div className="flex flex-col gap-5 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-2xl tracking-tight">
            <ShieldCheckIcon className="size-6 text-primary" />
            Enterprise AppSec Analysis Workbench
          </h1>
          <p className="text-muted-foreground text-sm">
            SAST &amp; CWE triage, defensive binary hardening &amp; forensics, isolated patch regression verification, and citation-grounded threat-intel QA.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCwIcon className={`size-4 ${loading ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </div>

      <Tabs value={tab} onValueChange={setTab} className="w-full">
        <TabsList className="grid w-full grid-cols-4">
          <TabsTrigger value="sast" className="gap-1.5">
            <FileCode2Icon className="size-4" /> SAST &amp; CWE ({issues.length})
          </TabsTrigger>
          <TabsTrigger value="binary" className="gap-1.5">
            <FileSearch2Icon className="size-4" /> Binary Forensics ({artifacts.length})
          </TabsTrigger>
          <TabsTrigger value="patches" className="gap-1.5">
            <GitPullRequestIcon className="size-4" /> Patch &amp; Regression ({patches.length})
          </TabsTrigger>
          <TabsTrigger value="intel" className="gap-1.5">
            <SearchIcon className="size-4" /> Threat-Intel QA ({docs.length})
          </TabsTrigger>
        </TabsList>

        {/* 1. SAST & CWE */}
        <TabsContent value="sast" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Installed Analyzers</CardTitle>
              <CardDescription>Auto-probed on PATH. Install the full enterprise suite via Dockerfile.analysis.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {analyzers.map((a) => (
                <Badge key={a.id} variant={a.installed ? "default" : "outline"} title={a.description}>
                  {a.name} {a.installed ? `(${a.version || "ready"})` : "(not installed)"}
                </Badge>
              ))}
            </CardContent>
          </Card>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Run Local Static Scan</CardTitle>
                <CardDescription>Executes applicable analyzers in sandboxed read-only mode and stores CWE-normalized issues.</CardDescription>
              </CardHeader>
              <CardContent className="flex gap-2">
                <Input
                  placeholder="/app/targets/my-repo or relative workspace path"
                  value={scanTarget}
                  onChange={(e) => setScanTarget(e.target.value)}
                />
                <Button onClick={() => void handleRunScan()}>
                  <PlayIcon className="size-4" /> Scan
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Import SARIF 2.1.0</CardTitle>
                <CardDescription>Ingest Semgrep, CodeQL, gosec, Bandit, or Trivy SARIF with data-flow traces &amp; prompt-injection screening.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                <div className="flex gap-2">
                  <Input className="w-40" value={sarifTool} onChange={(e) => setSarifTool(e.target.value)} placeholder="tool name" />
                  <Button variant="secondary" onClick={() => void handleImportSARIF()}>
                    <UploadIcon className="size-4" /> Import SARIF
                  </Button>
                </div>
                <Textarea
                  rows={3}
                  className="font-mono text-xs"
                  placeholder='{"version":"2.1.0","runs":[...]}'
                  value={sarifText}
                  onChange={(e) => setSarifText(e.target.value)}
                />
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-3">
              <div>
                <CardTitle className="text-base">Normalized SAST Issues ({filteredIssues.length})</CardTitle>
                <CardDescription>{scans.length} scans recorded</CardDescription>
              </div>
              <Select value={sevFilter} onValueChange={setSevFilter}>
                <SelectTrigger className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All severities</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Severity</TableHead>
                    <TableHead>CWE / Rule</TableHead>
                    <TableHead>Location</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredIssues.map((iss) => (
                    <TableRow key={iss.id}>
                      <TableCell>
                        <Pill text={iss.severity} cls={SEV_STYLE[iss.severity]} />
                        {iss.tainted && (
                          <span className="ml-1 inline-flex items-center text-red-500" title={iss.taint_reason}>
                            <ShieldAlertIcon className="size-3.5" />
                          </span>
                        )}
                      </TableCell>
                      <TableCell className="max-w-xs">
                        <div className="font-mono text-xs">{iss.cwe || iss.rule_id}</div>
                        <div className="truncate text-muted-foreground text-xs">{iss.message}</div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {iss.file_path}:{iss.start_line}
                      </TableCell>
                      <TableCell>
                        <Pill text={iss.triage_status} />
                      </TableCell>
                      <TableCell className="space-x-1 text-right">
                        <Button size="sm" variant="outline" onClick={() => void handleTriage(iss.id, "false_positive")}>
                          FP
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleTriage(iss.id, "confirmed")}>
                          Confirm
                        </Button>
                        {!iss.finding_id && (
                          <Button size="sm" onClick={() => void handlePromote(iss.id)}>
                            Promote
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                  {filteredIssues.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        No SAST issues yet. Run a scan or import a SARIF 2.1.0 report above.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 2. Binary Forensics */}
        <TabsContent value="binary" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Static Binary Hardening &amp; Forensics Audit</CardTitle>
              <CardDescription>
                Read-only ELF, PE, and Mach-O inspection (never executes the binary). Checks PIE/ASLR, NX/DEP, RELRO, Canary, CFG, code-signing, section entropy, and IOC strings.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              <Input
                className="min-w-64 flex-1"
                placeholder="Path to binary inside workspace"
                value={binPath}
                onChange={(e) => setBinPath(e.target.value)}
              />
              <Button onClick={() => void handleInspectPath()}>Inspect Path</Button>
              <Label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-3 py-2 text-sm hover:bg-accent">
                <UploadIcon className="size-4" /> Upload Binary
                <input type="file" className="hidden" onChange={(e) => void handleUploadBinary(e)} />
              </Label>
            </CardContent>
          </Card>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-1">
              <CardHeader className="pb-2">
                <CardTitle className="text-base">Inspected Artifacts</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {artifacts.map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => setSelectedArtifact(a)}
                    className={`flex w-full items-center justify-between rounded-md border p-2.5 text-left text-sm transition ${
                      selectedArtifact?.id === a.id ? "border-primary bg-accent/50" : "hover:bg-accent/30"
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium">{a.file_name}</div>
                      <div className="font-mono text-muted-foreground text-xs">
                        {a.format} · {a.architecture} · {a.sha256.slice(0, 12)}…
                      </div>
                    </div>
                    <Pill text={`${a.hardening_grade} (${a.hardening_score})`} cls={GRADE_STYLE[a.hardening_grade]} />
                  </button>
                ))}
                {artifacts.length === 0 && (
                  <p className="py-6 text-center text-muted-foreground text-sm">No binary artifacts inspected yet.</p>
                )}
              </CardContent>
            </Card>

            <Card className="lg:col-span-2">
              <CardHeader className="pb-2">
                <CardTitle className="text-base">
                  {selectedArtifact ? `${selectedArtifact.file_name} — Hardening & Entropy Report` : "Select an artifact"}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {selectedArtifact ? (
                  <>
                    <div className="grid grid-cols-2 gap-2 rounded-md border p-3 font-mono text-xs sm:grid-cols-4">
                      <div>Format: {selectedArtifact.format}</div>
                      <div>Arch: {selectedArtifact.architecture} ({selectedArtifact.bits}-bit)</div>
                      <div>Entropy: {selectedArtifact.overall_entropy}</div>
                      <div>Packed: {selectedArtifact.packed_suspected ? "Suspected" : "No"}</div>
                    </div>
                    <div className="space-y-2">
                      <div className="font-medium text-sm">Compiler Hardening Controls</div>
                      {(selectedArtifact.report?.hardening?.controls ?? []).map((c) => (
                        <div key={c.control} className="flex items-start justify-between gap-3 rounded-md border p-2.5 text-xs">
                          <div>
                            <div className="font-medium">{c.control}</div>
                            <div className="text-muted-foreground">{c.detail}</div>
                            {c.remediation && <div className="mt-1 font-mono text-amber-600 dark:text-amber-400">Fix: {c.remediation}</div>}
                          </div>
                          <Pill
                            text={c.status}
                            cls={
                              c.status === "pass"
                                ? GRADE_STYLE.A
                                : c.status === "partial"
                                  ? GRADE_STYLE.C
                                  : GRADE_STYLE.F
                            }
                          />
                        </div>
                      ))}
                    </div>
                  </>
                ) : (
                  <p className="py-10 text-center text-muted-foreground text-sm">Upload or inspect a binary to view hardening posture and section entropy.</p>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 3. Patch & Regression */}
        <TabsContent value="patches" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Propose Security Patch Candidate</CardTitle>
              <CardDescription>
                Unified diffs are validated for path safety, tested inside an isolated git worktree (live repo untouched), and require RBAC approver sign-off.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="grid gap-2 sm:grid-cols-3">
                <Input placeholder="Patch title" value={patchTitle} onChange={(e) => setPatchTitle(e.target.value)} />
                <Input placeholder="Target repo directory" value={patchRepo} onChange={(e) => setPatchRepo(e.target.value)} />
                <Input placeholder="Test command (e.g. go test ./...)" value={patchCmd} onChange={(e) => setPatchCmd(e.target.value)} />
              </div>
              <Input placeholder="Root-cause rationale" value={patchRationale} onChange={(e) => setPatchRationale(e.target.value)} />
              <Textarea
                rows={5}
                className="font-mono text-xs"
                placeholder={"--- a/file.go\n+++ b/file.go\n@@ -1,3 +1,3 @@\n..."}
                value={patchDiff}
                onChange={(e) => setPatchDiff(e.target.value)}
              />
              <Button onClick={() => void handleCreatePatch()}>Create Patch Candidate</Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-base">Patch Candidates &amp; Regression Status</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Title</TableHead>
                    <TableHead>Files</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Metrics</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {patches.map((p) => (
                    <TableRow key={p.id}>
                      <TableCell>
                        <div className="font-medium text-sm">{p.title}</div>
                        <div className="font-mono text-muted-foreground text-xs">{p.diff_hash.slice(0, 12)}</div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{p.files.join(", ")}</TableCell>
                      <TableCell>
                        <Pill text={p.status} />
                      </TableCell>
                      <TableCell className="space-x-1">
                        {p.first_attempt_pass && <Pill text="pass@1" cls={GRADE_STYLE.A} />}
                        {p.regression_free && <Pill text="regression-free" cls={GRADE_STYLE.B} />}
                      </TableCell>
                      <TableCell className="space-x-1 text-right">
                        <Button size="sm" variant="outline" onClick={() => void handleVerifyPatch(p.id)}>
                          <PlayIcon className="size-3.5" /> Verify
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleDecidePatch(p.id, true)}>
                          <CheckCircle2Icon className="size-3.5 text-emerald-500" /> Approve
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleDecidePatch(p.id, false)}>
                          <XCircleIcon className="size-3.5 text-red-500" /> Reject
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                  {patches.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        No patch candidates yet.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
              {selectedPatch && patchRuns.length > 0 && (
                <div className="rounded-md border p-3">
                  <div className="mb-2 font-medium text-xs">Latest Verification Output (Patch #{selectedPatch.id})</div>
                  <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-xs">
                    {patchRuns[0].test_output || patchRuns[0].apply_output || patchRuns[0].error || "(no output)"}
                  </pre>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 4. Threat-Intel Multi-Hop QA */}
        <TabsContent value="intel" className="mt-4 space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Ingest Long-Form Threat Advisory</CardTitle>
                <CardDescription>Chunks documents with overlap, builds PostgreSQL full-text indexes, screens prompt-injection taint, and extracts IOCs/CVEs/ATT&amp;CK IDs.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                <div className="grid gap-2 sm:grid-cols-3">
                  <Input className="sm:col-span-2" placeholder="Advisory title" value={docTitle} onChange={(e) => setDocTitle(e.target.value)} />
                  <Select value={docFormat} onValueChange={setDocFormat}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="markdown">Markdown</SelectItem>
                      <SelectItem value="text">Plain Text</SelectItem>
                      <SelectItem value="html">HTML</SelectItem>
                      <SelectItem value="json">JSON / STIX</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Input placeholder="Optional source URI" value={docSourceURI} onChange={(e) => setDocSourceURI(e.target.value)} />
                <Textarea
                  rows={5}
                  placeholder="Paste long-form threat advisory or incident report..."
                  value={docContent}
                  onChange={(e) => setDocContent(e.target.value)}
                />
                <Button onClick={() => void handleIngestDoc()}>Ingest &amp; Index</Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Citation-Grounded Multi-Hop Search</CardTitle>
                <CardDescription>Full-text search across all indexed advisories returning exact [doc:X#chunk:Y] citations.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex gap-2">
                  <Input
                    placeholder="Search CVE, actor, technique, IOC, or phrase..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && void handleSearchIntel()}
                  />
                  <Button onClick={() => void handleSearchIntel()}>
                    <SearchIcon className="size-4" /> Search
                  </Button>
                </div>
                <div className="max-h-64 space-y-2 overflow-y-auto">
                  {searchResults.map((ch) => (
                    <div key={`${ch.document_id}-${ch.seq}`} className="rounded-md border p-2.5 text-xs">
                      <div className="mb-1 flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-primary">{ch.citation}</span>
                        <span className="truncate text-muted-foreground">{ch.document_title || `Doc #${ch.document_id}`} · {ch.section_title}</span>
                      </div>
                      <p className="line-clamp-4 whitespace-pre-wrap text-muted-foreground">{ch.content}</p>
                    </div>
                  ))}
                  {searchResults.length === 0 && (
                    <p className="py-8 text-center text-muted-foreground text-xs">Run a query to inspect source-linked chunks.</p>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-3">
              <div>
                <CardTitle className="text-base">Indexed Advisories ({docs.length}) &amp; Timelines ({timelines.length})</CardTitle>
                <CardDescription>Route extracted IOCs directly into Threat Intel Hub under a registered source.</CardDescription>
              </div>
              {sources.length > 0 && (
                <Select value={iocSourceId} onValueChange={setIocSourceId}>
                  <SelectTrigger className="w-52">
                    <SelectValue placeholder="Target Threat Intel source" />
                  </SelectTrigger>
                  <SelectContent>
                    {sources.map((s) => (
                      <SelectItem key={s.id} value={String(s.id)}>
                        {s.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Title</TableHead>
                    <TableHead>Size / Chunks</TableHead>
                    <TableHead>Indicators</TableHead>
                    <TableHead>Taint</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {docs.map((d) => (
                    <TableRow key={d.id}>
                      <TableCell>
                        <div className="font-medium text-sm">{d.title}</div>
                        <div className="font-mono text-muted-foreground text-xs">{d.format} · {d.content_sha256.slice(0, 12)}</div>
                      </TableCell>
                      <TableCell className="text-xs">
                        ~{d.token_estimate.toLocaleString()} tok · {d.chunk_count} chunks
                      </TableCell>
                      <TableCell className="text-xs">{d.indicators.length} extracted</TableCell>
                      <TableCell>
                        {d.tainted_chunks > 0 ? <Pill text={`${d.tainted_chunks} tainted`} cls={GRADE_STYLE.F} /> : <Pill text="clean" cls={GRADE_STYLE.A} />}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button size="sm" variant="outline" onClick={() => void handleExtractIOCs(d.id)}>
                          Send IOCs to Hub
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                  {docs.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        No threat advisories indexed yet.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
