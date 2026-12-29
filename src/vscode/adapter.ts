import { execFile } from "node:child_process";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import {
  applyQuickFixToLine,
  CbomValidationError,
  diffCboms,
  generateCbomDiffReceipt,
  MAX_CBOM_BYTES,
  MAX_SCAN_BYTES,
  parseCbomJson,
  renderCbomDiffDashboardHtml,
  SAMPLE_BASELINE_CBOM,
  SAMPLE_CURRENT_CBOM,
  scanSourceText,
  TOOL_VERSION,
  toSarif210
} from "../core";
import type { CbomDiffReceipt, CbomDiffReport, PqcFinding, Severity } from "../core";
import { readRegularFileBounded, writeRegularFileNoFollow } from "../safe_fs";

export const DIAGNOSTIC_SOURCE = "pba-cbom-diff";
export const DASHBOARD_VIEW_TYPE = "pba.cbomDiffDashboard";
export const CRYPTOSCAN_TIMEOUT_MS = 60_000;
export const CRYPTOSCAN_MAX_BUFFER = 5 * 1024 * 1024;

const DEBOUNCE_MS = 180;
const SAFE_POSIX_EXEC_RE = /^[A-Za-z0-9_./-]+$/;
const SAFE_WIN32_EXEC_RE = /^[A-Za-z0-9_./\\:-]+$/;
const SHELL_META_RE = /[;&|`$<>()!*?[\]{}'"\r\n\t\s]/;

const SCANNABLE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".go",
  ".py",
  ".java",
  ".kt",
  ".rs",
  ".c",
  ".cpp",
  ".h",
  ".hpp",
  ".cs",
  ".rb",
  ".php",
  ".yaml",
  ".yml",
  ".json",
  ".toml",
  ".ini",
  ".conf",
  ".cfg",
  ".tf",
  ".hcl",
  ".env",
  ".pem",
  ".key",
  ".sh"
]);

export interface DisposableLike {
  dispose(): unknown;
}

export interface UriLike {
  readonly fsPath: string;
  readonly scheme: string;
  toString(skipEncoding?: boolean): string;
}

export interface PositionLike {
  readonly line: number;
  readonly character: number;
}

export interface RangeLike {
  readonly start: PositionLike;
  readonly end: PositionLike;
}

export interface TextLineLike {
  readonly text: string;
  readonly range: RangeLike;
}

export interface TextDocumentLike {
  readonly uri: UriLike;
  readonly languageId: string;
  readonly isClosed?: boolean;
  getText(): string;
  lineAt(line: number): TextLineLike;
}

export interface DiagnosticLike {
  readonly range: RangeLike;
  readonly message: string;
  readonly severity: number;
  source?: string;
  code?: string | number | { value: string | number; target: UriLike };
}

export interface DiagnosticCollectionLike extends DisposableLike {
  set(uri: UriLike, diagnostics: readonly DiagnosticLike[] | undefined): void;
  delete(uri: UriLike): void;
  clear(): void;
}

export interface WorkspaceEditLike {
  replace(uri: UriLike, range: RangeLike, newText: string): void;
  insert(uri: UriLike, position: PositionLike, newText: string): void;
}

export interface CodeActionLike {
  readonly title: string;
  edit?: WorkspaceEditLike;
  diagnostics?: DiagnosticLike[];
  isPreferred?: boolean;
}

export interface StatusBarItemLike extends DisposableLike {
  text: string;
  tooltip?: string | unknown;
  command?: string | unknown;
  show(): void;
  hide(): void;
}

export interface WebviewPanelLike extends DisposableLike {
  readonly webview: {
    html: string;
  };
  title: string;
  reveal(viewColumn?: number): void;
  onDidDispose(listener: () => void): DisposableLike;
}

export interface ExtensionContextLike {
  readonly subscriptions: DisposableLike[];
}

export interface VscodeHost {
  readonly DiagnosticSeverity: {
    readonly Error: number;
    readonly Warning: number;
    readonly Information: number;
    readonly Hint: number;
  };
  readonly CodeActionKind: {
    readonly QuickFix: unknown;
  };
  readonly StatusBarAlignment: {
    readonly Left: number;
    readonly Right: number;
  };
  readonly ViewColumn: {
    readonly One: number;
    readonly Beside: number;
  };
  createRange(startLine: number, startCol: number, endLine: number, endCol: number): RangeLike;
  createPosition(line: number, col: number): PositionLike;
  createDiagnostic(range: RangeLike, message: string, severity: number): DiagnosticLike;
  createCodeAction(title: string, kind: unknown): CodeActionLike;
  createWorkspaceEdit(): WorkspaceEditLike;
  createDiagnosticCollection(name: string): DiagnosticCollectionLike;
  registerCodeActionsProvider(
    selector: unknown,
    provider: {
      provideCodeActions(
        document: TextDocumentLike,
        range: RangeLike,
        context: { readonly diagnostics: readonly DiagnosticLike[] }
      ): CodeActionLike[];
    },
    metadata: { readonly providedCodeActionKinds: readonly unknown[] }
  ): DisposableLike;
  registerCommand(command: string, callback: (...args: unknown[]) => unknown): DisposableLike;
  createStatusBarItem(alignment: number, priority: number): StatusBarItemLike;
  createWebviewPanel(
    viewType: string,
    title: string,
    column: number,
    options: {
      readonly enableScripts: boolean;
      readonly enableCommandUris: boolean;
      readonly enableForms: boolean;
      readonly localResourceRoots: readonly UriLike[];
    }
  ): WebviewPanelLike;
  onDidOpenTextDocument(listener: (doc: TextDocumentLike) => void): DisposableLike;
  onDidChangeTextDocument(listener: (event: { readonly document: TextDocumentLike }) => void): DisposableLike;
  onDidSaveTextDocument(listener: (doc: TextDocumentLike) => void): DisposableLike;
  onDidCloseTextDocument(listener: (doc: TextDocumentLike) => void): DisposableLike;
  getTextDocuments(): readonly TextDocumentLike[];
  getWorkspaceFolders(): readonly { readonly uri: UriLike; readonly name: string }[];
  findFiles(include: string, exclude: string, maxResults: number): Promise<readonly UriLike[]>;
  openTextDocument(uri: UriLike): Promise<TextDocumentLike>;
  getConfiguration(section: string): { get<T>(key: string, defaultValue: T): T };
  showOpenDialog(options: {
    readonly canSelectMany: boolean;
    readonly openLabel: string;
    readonly filters?: Readonly<Record<string, readonly string[]>>;
  }): Promise<readonly UriLike[] | undefined>;
  showSaveDialog(options: {
    readonly saveLabel: string;
    readonly defaultUri?: UriLike;
    readonly filters?: Readonly<Record<string, readonly string[]>>;
  }): Promise<UriLike | undefined>;
  showInformationMessage(message: string): Promise<unknown>;
  showWarningMessage(message: string): Promise<unknown>;
  showErrorMessage(message: string): Promise<unknown>;
  uriFile(fsPath: string): UriLike;
}

export interface ExecFileResult {
  readonly stdout: string;
  readonly stderr: string;
}

export type ExecFileRunner = (
  file: string,
  args: readonly string[],
  options: { readonly cwd?: string; readonly timeout: number; readonly maxBuffer: number }
) => Promise<ExecFileResult>;

function defaultExecFileRunner(
  file: string,
  args: readonly string[],
  options: { readonly cwd?: string; readonly timeout: number; readonly maxBuffer: number }
): Promise<ExecFileResult> {
  return new Promise((resolve, reject) => {
    execFile(
      file,
      [...args],
      {
        ...(options.cwd ? { cwd: options.cwd } : {}),
        timeout: options.timeout,
        maxBuffer: options.maxBuffer,
        shell: false,
        windowsHide: true
      },
      (err, stdout, stderr) => {
        if (err) {
          reject(err);
          return;
        }
        resolve({ stdout: String(stdout), stderr: String(stderr) });
      }
    );
  });
}

function isAllowedCryptoscanBasename(base: string, platform: NodeJS.Platform): boolean {
  if (base === "pba-cryptoscan") {
    return true;
  }
  return platform === "win32" && base === "pba-cryptoscan.exe";
}

function isPathInsideDirectory(candidatePath: string, dirPath: string): boolean {
  const rel = path.relative(dirPath, candidatePath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Validate configured pba-cryptoscan executable name/path syntactically.
 * Allows ONLY the bare executable name ("pba-cryptoscan", or "pba-cryptoscan.exe" on win32)
 * OR a normalized absolute path with zero ".." segments.
 */
export function validateCryptoscanExecutable(
  rawPath: string,
  platform: NodeJS.Platform = process.platform
): string {
  const trimmed = rawPath.trim();
  if (trimmed.length === 0 || trimmed.length > 260) {
    throw new Error("Configured pba-cryptoscan executable path is empty or too long.");
  }
  const safeRe = platform === "win32" ? SAFE_WIN32_EXEC_RE : SAFE_POSIX_EXEC_RE;
  if (SHELL_META_RE.test(trimmed) || !safeRe.test(trimmed)) {
    throw new Error(
      "Configured pba-cryptoscan executable path contains disallowed characters."
    );
  }
  if (platform !== "win32" && (trimmed.includes("\\") || trimmed.includes(":"))) {
    throw new Error(
      "Configured pba-cryptoscan executable path contains disallowed POSIX characters."
    );
  }

  // Case 1: bare executable name only
  if (isAllowedCryptoscanBasename(trimmed, platform)) {
    return trimmed;
  }

  // Case 2: absolute path only (reject relative paths like ./pba-cryptoscan or tools/pba-cryptoscan)
  const isAbs = platform === "win32" ? path.win32.isAbsolute(trimmed) : path.posix.isAbsolute(trimmed);
  if (!isAbs) {
    throw new Error(
      "Configured pba-cryptoscan path must be either the bare executable name or an absolute path."
    );
  }

  const segments = trimmed.split(/[/\\]+/);
  if (segments.includes("..") || segments.includes(".")) {
    throw new Error(
      "Configured pba-cryptoscan absolute path must be normalized and contain no '.' or '..' segments."
    );
  }

  const normalized = platform === "win32" ? path.win32.normalize(trimmed) : path.posix.normalize(trimmed);
  const base = platform === "win32" ? path.win32.basename(normalized) : path.posix.basename(normalized);
  if (!isAllowedCryptoscanBasename(base, platform)) {
    throw new Error(
      `Refusing to execute unexpected binary "${base}"; expected "pba-cryptoscan".`
    );
  }

  return normalized;
}

/**
 * Full executable validation including on-disk realpath/regular-file/outside-workspace verification
 * for absolute executable paths.
 */
export async function resolveVerifiedCryptoscanExecutable(
  rawPath: string,
  workspaceDir: string,
  platform: NodeJS.Platform = process.platform
): Promise<string> {
  const validated = validateCryptoscanExecutable(rawPath, platform);
  if (isAllowedCryptoscanBasename(validated, platform)) {
    return validated;
  }

  const realExec = await fs.realpath(validated);
  const stat = await fs.stat(realExec);
  if (!stat.isFile()) {
    throw new Error(`Configured pba-cryptoscan path is not a regular file: ${validated}`);
  }
  const resolvedBase = path.basename(realExec);
  if (!isAllowedCryptoscanBasename(resolvedBase, platform)) {
    throw new Error(
      `Resolved pba-cryptoscan symlink points to unexpected binary "${resolvedBase}".`
    );
  }

  const realWorkspace = await fs.realpath(workspaceDir).catch(() => path.resolve(workspaceDir));
  if (isPathInsideDirectory(realExec, realWorkspace)) {
    throw new Error(
      "Refusing to execute pba-cryptoscan binary located inside the workspace folder."
    );
  }

  return realExec;
}

function commentPrefixForLanguage(languageId: string): string {
  if (
    languageId === "python" ||
    languageId === "yaml" ||
    languageId === "shellscript" ||
    languageId === "toml" ||
    languageId === "ruby" ||
    languageId === "dockerfile" ||
    languageId === "ini" ||
    languageId === "nginx"
  ) {
    return "#";
  }
  return "//";
}

function mapSeverity(host: VscodeHost, severity: Severity): number {
  switch (severity) {
    case "critical":
    case "high":
      return host.DiagnosticSeverity.Error;
    case "medium":
      return host.DiagnosticSeverity.Warning;
    case "low":
      return host.DiagnosticSeverity.Information;
    case "info":
      return host.DiagnosticSeverity.Hint;
  }
}

export function isScannableFilePath(fsPath: string): boolean {
  const ext = path.extname(fsPath).toLowerCase();
  if (SCANNABLE_EXTENSIONS.has(ext)) {
    return true;
  }
  const base = path.basename(fsPath).toLowerCase();
  return base === "dockerfile" || base === "nginx.conf" || base === "openssl.cnf";
}

export interface LastDiffState {
  readonly baselineRaw: string;
  readonly currentRaw: string;
  readonly report: CbomDiffReport;
  readonly receipt: CbomDiffReceipt;
}

export class PbaCbomExtensionController implements DisposableLike {
  private readonly host: VscodeHost;
  private readonly execRunner: ExecFileRunner;
  private readonly diagnostics: DiagnosticCollectionLike;
  private readonly statusBar: StatusBarItemLike;
  private readonly findingsByUri = new Map<string, readonly PqcFinding[]>();
  private readonly debounceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly disposables: DisposableLike[] = [];
  private dashboardPanel: WebviewPanelLike | undefined;
  private dashboardDisposeSub: DisposableLike | undefined;
  private lastDiffState: LastDiffState | undefined;

  constructor(host: VscodeHost, execRunner: ExecFileRunner = defaultExecFileRunner) {
    this.host = host;
    this.execRunner = execRunner;
    this.diagnostics = host.createDiagnosticCollection(DIAGNOSTIC_SOURCE);
    this.statusBar = host.createStatusBarItem(host.StatusBarAlignment.Left, 100);
    this.statusBar.command = "pbaCbomDiff.scanWorkspace";
    this.statusBar.tooltip = "PBA CBOM-Diff & PQC Risk Scorer - click to scan workspace";
    this.updateStatusBar();
    this.statusBar.show();
  }

  public activate(context: ExtensionContextLike): void {
    const codeActionProvider = {
      provideCodeActions: (
        document: TextDocumentLike,
        range: RangeLike,
        actionContext: { readonly diagnostics: readonly DiagnosticLike[] }
      ): CodeActionLike[] => this.provideCodeActions(document, range, actionContext.diagnostics)
    };

    this.disposables.push(
      this.diagnostics,
      this.statusBar,
      this.host.registerCodeActionsProvider(
        { scheme: "file" },
        codeActionProvider,
        { providedCodeActionKinds: [this.host.CodeActionKind.QuickFix] }
      ),
      this.host.onDidOpenTextDocument((doc) => {
        if (this.shouldAutoScan()) {
          this.scanDocument(doc);
        }
      }),
      this.host.onDidChangeTextDocument((event) => {
        if (this.shouldAutoScan()) {
          this.scheduleDocumentScan(event.document);
        }
      }),
      this.host.onDidSaveTextDocument((doc) => {
        if (this.shouldAutoScan()) {
          this.scanDocument(doc);
        }
      }),
      this.host.onDidCloseTextDocument((doc) => {
        const key = doc.uri.toString();
        const existingTimer = this.debounceTimers.get(key);
        if (existingTimer) {
          clearTimeout(existingTimer);
          this.debounceTimers.delete(key);
        }
        this.findingsByUri.delete(key);
        this.diagnostics.delete(doc.uri);
        this.updateStatusBar();
      }),
      this.host.registerCommand("pbaCbomDiff.scanWorkspace", () => this.scanWorkspaceCommand()),
      this.host.registerCommand("pbaCbomDiff.diffCbomFiles", () => this.diffCbomFilesCommand()),
      this.host.registerCommand("pbaCbomDiff.exportDiffSarif", () => this.exportDiffSarifCommand()),
      this.host.registerCommand("pbaCbomDiff.runCryptoscanCli", () => this.runCryptoscanCliCommand()),
      this.host.registerCommand("pbaCbomDiff.showSampleDashboard", () => this.showSampleDashboardCommand())
    );

    context.subscriptions.push(this);

    if (this.shouldAutoScan()) {
      for (const doc of this.host.getTextDocuments()) {
        this.scanDocument(doc);
      }
    }
  }

  public dispose(): void {
    for (const timer of this.debounceTimers.values()) {
      clearTimeout(timer);
    }
    this.debounceTimers.clear();
    if (this.dashboardDisposeSub) {
      this.dashboardDisposeSub.dispose();
      this.dashboardDisposeSub = undefined;
    }
    if (this.dashboardPanel) {
      this.dashboardPanel.dispose();
      this.dashboardPanel = undefined;
    }
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables.length = 0;
  }

  public getLastDiffState(): LastDiffState | undefined {
    return this.lastDiffState;
  }

  private shouldAutoScan(): boolean {
    return this.host.getConfiguration("pbaCbomDiff").get<boolean>("scanOnSave", true);
  }

  private scheduleDocumentScan(doc: TextDocumentLike): void {
    const key = doc.uri.toString();
    const prev = this.debounceTimers.get(key);
    if (prev) {
      clearTimeout(prev);
    }
    const timer = setTimeout(() => {
      this.debounceTimers.delete(key);
      if (!doc.isClosed) {
        this.scanDocument(doc);
      }
    }, DEBOUNCE_MS);
    this.debounceTimers.set(key, timer);
  }

  public scanDocument(doc: TextDocumentLike): readonly PqcFinding[] {
    if (doc.uri.scheme !== "file" || !isScannableFilePath(doc.uri.fsPath)) {
      return [];
    }
    const result = scanSourceText(doc.uri.fsPath, doc.getText());
    const key = doc.uri.toString();
    if (result.skipped) {
      this.findingsByUri.delete(key);
      this.diagnostics.delete(doc.uri);
      this.updateStatusBar();
      return [];
    }

    this.findingsByUri.set(key, result.findings);
    const diags = result.findings.map((finding) => {
      const zeroLine = Math.max(0, finding.line - 1);
      const range = this.host.createRange(zeroLine, finding.startCol, zeroLine, finding.endCol);
      const msg = `[${finding.algorithm} | ${finding.cnsa20Status}] ${finding.title}. ${finding.remediation}`;
      const diag = this.host.createDiagnostic(range, msg, mapSeverity(this.host, finding.severity));
      diag.source = DIAGNOSTIC_SOURCE;
      diag.code = finding.ruleId;
      return diag;
    });
    this.diagnostics.set(doc.uri, diags);
    this.updateStatusBar();
    return result.findings;
  }

  public provideCodeActions(
    document: TextDocumentLike,
    range: RangeLike,
    diagnostics: readonly DiagnosticLike[]
  ): CodeActionLike[] {
    const key = document.uri.toString();
    const findings = this.findingsByUri.get(key) ?? scanSourceText(document.uri.fsPath, document.getText()).findings;
    if (findings.length === 0) {
      return [];
    }

    const actions: CodeActionLike[] = [];
    const commentPrefix = commentPrefixForLanguage(document.languageId);

    for (const finding of findings) {
      if (!finding.quickFix) {
        continue;
      }
      const zeroLine = finding.line - 1;
      const overlapsRange = zeroLine >= range.start.line && zeroLine <= range.end.line;
      if (!overlapsRange) {
        continue;
      }

      const textLine = document.lineAt(zeroLine);
      const newLineText = applyQuickFixToLine(textLine.text, finding, commentPrefix);
      if (newLineText === null || newLineText === textLine.text) {
        continue;
      }

      const action = this.host.createCodeAction(
        `PBA PQC: ${finding.quickFix.title}`,
        this.host.CodeActionKind.QuickFix
      );
      const edit = this.host.createWorkspaceEdit();
      edit.replace(document.uri, textLine.range, newLineText);
      action.edit = edit;
      action.isPreferred = finding.quickFix.deterministic;

      const matchingDiags = diagnostics.filter(
        (d) => d.source === DIAGNOSTIC_SOURCE && d.code === finding.ruleId && d.range.start.line === zeroLine
      );
      if (matchingDiags.length > 0) {
        action.diagnostics = matchingDiags;
      }
      actions.push(action);
    }

    return actions;
  }

  public async scanWorkspaceCommand(): Promise<number> {
    const maxFiles = this.host
      .getConfiguration("pbaCbomDiff")
      .get<number>("maxFilesPerWorkspaceScan", 500);
    const uris = await this.host.findFiles(
      "**/*.{ts,tsx,js,jsx,mjs,cjs,go,py,java,yaml,yml,conf,cfg,toml,tf,pem}",
      "**/{node_modules,dist,dist-test,.git,vendor,target,build}/**",
      Math.max(1, Math.min(maxFiles, 5000))
    );

    let totalFindings = 0;
    let scannedFiles = 0;
    for (const uri of uris) {
      if (uri.scheme !== "file") {
        continue;
      }
      try {
        const st = await fs.lstat(uri.fsPath);
        if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_SCAN_BYTES) {
          continue;
        }
        const doc = await this.host.openTextDocument(uri);
        const found = this.scanDocument(doc);
        scannedFiles += 1;
        totalFindings += found.length;
      } catch {
        // Skip unreadable or vanished files cleanly.
      }
    }

    await this.host.showInformationMessage(
      `PBA CBOM-Diff scanned ${scannedFiles} file(s): ${totalFindings} PQC/weak-crypto finding(s).`
    );
    return totalFindings;
  }

  public async diffCbomFilesCommand(): Promise<CbomDiffReport | undefined> {
    const baselinePick = await this.host.showOpenDialog({
      canSelectMany: false,
      openLabel: "Select Baseline CycloneDX 1.6 CBOM",
      filters: { "CycloneDX CBOM JSON": ["json"] }
    });
    if (!baselinePick || baselinePick.length === 0 || !baselinePick[0]) {
      return undefined;
    }

    const currentPick = await this.host.showOpenDialog({
      canSelectMany: false,
      openLabel: "Select Current CycloneDX 1.6 CBOM",
      filters: { "CycloneDX CBOM JSON": ["json"] }
    });
    if (!currentPick || currentPick.length === 0 || !currentPick[0]) {
      return undefined;
    }

    try {
      const baselineRaw = await readRegularFileBounded(baselinePick[0].fsPath, MAX_CBOM_BYTES);
      const currentRaw = await readRegularFileBounded(currentPick[0].fsPath, MAX_CBOM_BYTES);
      return this.openDiffDashboardFromRaw(baselineRaw, currentRaw);
    } catch (err) {
      const message =
        err instanceof CbomValidationError
          ? `CBOM validation failed: ${err.message}`
          : `Failed to diff CBOM files: ${err instanceof Error ? err.message : String(err)}`;
      await this.host.showErrorMessage(message);
      return undefined;
    }
  }

  public async showSampleDashboardCommand(): Promise<CbomDiffReport> {
    const baselineRaw = JSON.stringify(SAMPLE_BASELINE_CBOM, null, 2);
    const currentRaw = JSON.stringify(SAMPLE_CURRENT_CBOM, null, 2);
    return this.openDiffDashboardFromRaw(
      baselineRaw,
      currentRaw,
      "PBA CBOM-Diff Sample Dashboard (acme-payments-gateway)"
    );
  }

  public openDiffDashboardFromRaw(
    baselineRaw: string,
    currentRaw: string,
    panelTitle = "PBA CBOM-Diff & PQC Risk Scorer"
  ): CbomDiffReport {
    const baselineDoc = parseCbomJson(baselineRaw);
    const currentDoc = parseCbomJson(currentRaw);
    const report = diffCboms(baselineDoc, currentDoc);
    const receipt = generateCbomDiffReceipt(baselineRaw, currentRaw, report, TOOL_VERSION);
    this.lastDiffState = { baselineRaw, currentRaw, report, receipt };

    const html = renderCbomDiffDashboardHtml(report, {
      title: panelTitle,
      receipt
    });

    if (!this.dashboardPanel) {
      const panel = this.host.createWebviewPanel(
        DASHBOARD_VIEW_TYPE,
        panelTitle,
        this.host.ViewColumn.One,
        {
          enableScripts: true,
          enableCommandUris: false,
          enableForms: false,
          localResourceRoots: []
        }
      );
      this.dashboardPanel = panel;
      this.dashboardDisposeSub = panel.onDidDispose(() => {
        this.dashboardPanel = undefined;
        this.dashboardDisposeSub = undefined;
      });
    } else {
      this.dashboardPanel.title = panelTitle;
      this.dashboardPanel.reveal(this.host.ViewColumn.One);
    }
    this.dashboardPanel.webview.html = html;
    this.updateStatusBar();
    return report;
  }

  public async exportDiffSarifCommand(): Promise<boolean> {
    const state = this.lastDiffState;
    const allFindings = Array.from(this.findingsByUri.values()).flat();
    if (!state && allFindings.length === 0) {
      await this.host.showWarningMessage(
        "No CBOM diff or workspace scan results yet. Run a CBOM diff or workspace scan first."
      );
      return false;
    }

    const folder = this.host.getWorkspaceFolders()[0];
    const defaultSarifPath = folder
      ? path.join(folder.uri.fsPath, "pba-cbom-diff.sarif.json")
      : "pba-cbom-diff.sarif.json";

    const targetUri = await this.host.showSaveDialog({
      saveLabel: "Export SARIF 2.1.0 + Receipt",
      defaultUri: this.host.uriFile(defaultSarifPath),
      filters: { "SARIF 2.1.0 JSON": ["json", "sarif"] }
    });
    if (!targetUri) {
      return false;
    }

    const sarif = toSarif210(state ? state.report : null, allFindings, TOOL_VERSION);
    await writeRegularFileNoFollow(targetUri.fsPath, `${JSON.stringify(sarif, null, 2)}\n`);

    if (state) {
      const receiptPath = targetUri.fsPath.replace(/(\.sarif)?\.json$/i, ".receipt.json");
      const finalReceiptPath =
        receiptPath === targetUri.fsPath ? `${targetUri.fsPath}.receipt.json` : receiptPath;
      await writeRegularFileNoFollow(
        finalReceiptPath,
        `${JSON.stringify(state.receipt, null, 2)}\n`
      );
      await this.host.showInformationMessage(
        `Exported SARIF 2.1.0 to ${path.basename(targetUri.fsPath)} and receipt to ${path.basename(finalReceiptPath)}.`
      );
    } else {
      await this.host.showInformationMessage(
        `Exported SARIF 2.1.0 to ${path.basename(targetUri.fsPath)}.`
      );
    }
    return true;
  }

  public async runCryptoscanCliCommand(): Promise<string | undefined> {
    const folder = this.host.getWorkspaceFolders()[0];
    if (!folder) {
      await this.host.showWarningMessage("Open a workspace folder before running pba-cryptoscan.");
      return undefined;
    }
    if (folder.uri.scheme !== "file") {
      await this.host.showErrorMessage("pba-cryptoscan requires a local file:// workspace folder.");
      return undefined;
    }

    const targetDir = path.resolve(folder.uri.fsPath);
    if (targetDir.startsWith("-")) {
      await this.host.showErrorMessage("Refusing to scan workspace path starting with '-'.");
      return undefined;
    }

    const configured = this.host
      .getConfiguration("pbaCbomDiff")
      .get<string>("cryptoscanPath", "pba-cryptoscan");

    let safeExec: string;
    try {
      safeExec = await resolveVerifiedCryptoscanExecutable(configured, targetDir);
    } catch (err) {
      await this.host.showErrorMessage(err instanceof Error ? err.message : String(err));
      return undefined;
    }

    try {
      const result = await this.execRunner(
        safeExec,
        ["scan", "--format", "cbom", "--", targetDir],
        {
          cwd: targetDir,
          timeout: CRYPTOSCAN_TIMEOUT_MS,
          maxBuffer: CRYPTOSCAN_MAX_BUFFER
        }
      );
      const parsed = parseCbomJson(result.stdout);
      const outPath = path.join(targetDir, "cbom.current.json");
      await writeRegularFileNoFollow(outPath, `${JSON.stringify(parsed, null, 2)}\n`);
      await this.host.showInformationMessage(
        `pba-cryptoscan completed: ${parsed.components.length} asset(s) written to cbom.current.json.`
      );
      return outPath;
    } catch (err) {
      await this.host.showErrorMessage(
        `pba-cryptoscan failed: ${err instanceof Error ? err.message : String(err)}`
      );
      return undefined;
    }
  }

  private updateStatusBar(): void {
    let findingCount = 0;
    for (const list of this.findingsByUri.values()) {
      findingCount += list.length;
    }
    if (this.lastDiffState) {
      const s = this.lastDiffState.report.summary;
      this.statusBar.text = `$(shield) PBA PQC: ${findingCount} issues | Posture ${s.postureScore}/100 (${s.grade.toUpperCase()})`;
    } else {
      this.statusBar.text = `$(shield) PBA PQC: ${findingCount} finding${findingCount === 1 ? "" : "s"}`;
    }
  }
}
