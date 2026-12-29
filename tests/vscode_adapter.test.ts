import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { SAMPLE_CURRENT_CBOM } from "../src/core";
import {
  DIAGNOSTIC_SOURCE,
  PbaCbomExtensionController,
  resolveVerifiedCryptoscanExecutable,
  validateCryptoscanExecutable
} from "../src/vscode/adapter";
import type {
  CodeActionLike,
  DiagnosticLike,
  DisposableLike,
  ExecFileRunner,
  TextDocumentLike,
  UriLike,
  VscodeHost,
  WebviewPanelLike,
  WorkspaceEditLike
} from "../src/vscode/adapter";

function createMockUri(fsPath: string, scheme = "file"): UriLike {
  return {
    fsPath,
    scheme,
    toString: () => `${scheme}://${fsPath}`
  };
}

function createMockDocument(fsPath: string, languageId: string, text: string): TextDocumentLike {
  const uri = createMockUri(fsPath);
  const lines = text.split("\n");
  return {
    uri,
    languageId,
    getText: () => text,
    lineAt: (line: number) => {
      const lineText = lines[line] ?? "";
      return {
        text: lineText,
        range: {
          start: { line, character: 0 },
          end: { line, character: lineText.length }
        }
      };
    }
  };
}

function createMockVscodeHost(opts?: {
  workspaceFolders?: readonly { readonly uri: UriLike; readonly name: string }[];
  cryptoscanPath?: string;
  findFilesResult?: readonly UriLike[];
}) {
  const registeredCommands = new Map<string, (...args: unknown[]) => unknown>();
  const diagnosticsByUri = new Map<string, readonly DiagnosticLike[]>();
  const panels: Array<
    WebviewPanelLike & {
      triggerDispose(): void;
      options: {
        enableScripts: boolean;
        enableCommandUris: boolean;
        enableForms: boolean;
        localResourceRoots: readonly UriLike[];
      };
    }
  > = [];
  const infoMessages: string[] = [];
  const errorMessages: string[] = [];
  const openedPaths: string[] = [];
  let statusBarText = "";
  let registeredProvider:
    | {
        provideCodeActions(
          document: TextDocumentLike,
          range: { start: { line: number; character: number }; end: { line: number; character: number } },
          context: { readonly diagnostics: readonly DiagnosticLike[] }
        ): CodeActionLike[];
      }
    | undefined;

  const noopDisposable: DisposableLike = { dispose: () => undefined };

  const host: VscodeHost = {
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    CodeActionKind: { QuickFix: "quickfix" },
    StatusBarAlignment: { Left: 1, Right: 2 },
    ViewColumn: { One: 1, Beside: 2 },
    createRange: (startLine, startCol, endLine, endCol) => ({
      start: { line: startLine, character: startCol },
      end: { line: endLine, character: endCol }
    }),
    createPosition: (line, character) => ({ line, character }),
    createDiagnostic: (range, message, severity) => ({ range, message, severity }),
    createCodeAction: (title) => ({ title }),
    createWorkspaceEdit: () => {
      const edits: Array<{ uri: UriLike; newText: string }> = [];
      const edit: WorkspaceEditLike & { edits?: typeof edits } = {
        replace: (uri, _range, newText) => {
          edits.push({ uri, newText });
        },
        insert: (uri, _pos, newText) => {
          edits.push({ uri, newText });
        },
        edits
      };
      return edit;
    },
    createDiagnosticCollection: () => ({
      set: (uri, diags) => {
        if (diags) {
          diagnosticsByUri.set(uri.toString(), diags);
        } else {
          diagnosticsByUri.delete(uri.toString());
        }
      },
      delete: (uri) => {
        diagnosticsByUri.delete(uri.toString());
      },
      clear: () => {
        diagnosticsByUri.clear();
      },
      dispose: () => {
        diagnosticsByUri.clear();
      }
    }),
    registerCodeActionsProvider: (_selector, provider) => {
      registeredProvider = provider;
      return noopDisposable;
    },
    registerCommand: (command, callback) => {
      registeredCommands.set(command, callback);
      return noopDisposable;
    },
    createStatusBarItem: () => ({
      get text() {
        return statusBarText;
      },
      set text(val: string) {
        statusBarText = val;
      },
      show: () => undefined,
      hide: () => undefined,
      dispose: () => undefined
    }),
    createWebviewPanel: (_viewType, title, _column, options) => {
      const listeners: Array<() => void> = [];
      const panel = {
        title,
        options,
        webview: { html: "" },
        reveal: () => undefined,
        onDidDispose: (listener: () => void) => {
          listeners.push(listener);
          return noopDisposable;
        },
        triggerDispose: () => {
          for (const fn of listeners) {
            fn();
          }
        },
        dispose: () => {
          for (const fn of listeners) {
            fn();
          }
        }
      };
      panels.push(panel);
      return panel;
    },
    onDidOpenTextDocument: () => noopDisposable,
    onDidChangeTextDocument: () => noopDisposable,
    onDidSaveTextDocument: () => noopDisposable,
    onDidCloseTextDocument: () => noopDisposable,
    getTextDocuments: () => [],
    getWorkspaceFolders: () => opts?.workspaceFolders ?? [],
    findFiles: async () => opts?.findFilesResult ?? [],
    openTextDocument: async (uri) => {
      openedPaths.push(uri.fsPath);
      const text = await fs.readFile(uri.fsPath, "utf8");
      return createMockDocument(uri.fsPath, "typescript", text);
    },
    getConfiguration: () => ({
      get: <T>(key: string, defaultValue: T) => {
        if (key === "cryptoscanPath" && opts?.cryptoscanPath !== undefined) {
          return opts.cryptoscanPath as unknown as T;
        }
        return defaultValue;
      }
    }),
    showOpenDialog: async () => undefined,
    showSaveDialog: async () => undefined,
    showInformationMessage: async (msg) => {
      infoMessages.push(msg);
    },
    showWarningMessage: async () => undefined,
    showErrorMessage: async (msg) => {
      errorMessages.push(msg);
    },
    uriFile: createMockUri
  };

  return {
    host,
    registeredCommands,
    diagnosticsByUri,
    panels,
    infoMessages,
    errorMessages,
    openedPaths,
    getStatusBarText: () => statusBarText,
    getProvider: () => registeredProvider
  };
}

describe("VS Code Extension Host Adapter", () => {
  it("registers all 5 commands, populates DiagnosticCollection, provides QuickFix, and recreates Webview after dispose", async () => {
    const mock = createMockVscodeHost();
    const controller = new PbaCbomExtensionController(mock.host);
    const subscriptions: DisposableLike[] = [];
    controller.activate({ subscriptions });

    assert.ok(mock.registeredCommands.has("pbaCbomDiff.scanWorkspace"));
    assert.ok(mock.registeredCommands.has("pbaCbomDiff.diffCbomFiles"));
    assert.ok(mock.registeredCommands.has("pbaCbomDiff.exportDiffSarif"));
    assert.ok(mock.registeredCommands.has("pbaCbomDiff.runCryptoscanCli"));
    assert.ok(mock.registeredCommands.has("pbaCbomDiff.showSampleDashboard"));

    const doc = createMockDocument(
      "/workspace/auth.ts",
      "typescript",
      [
        'const h = createHash("sha1").update(x).digest("hex");',
        'const tls = { minVersion: "TLSv1.0" };',
        "const k = { modulusLength: 2048 };"
      ].join("\n")
    );

    const findings = controller.scanDocument(doc);
    assert.equal(findings.length, 3);

    const diags = mock.diagnosticsByUri.get(doc.uri.toString()) ?? [];
    assert.equal(diags.length, 3);
    assert.equal(diags[0]?.source, DIAGNOSTIC_SOURCE);
    assert.equal(diags[0]?.code, "PBA-PQC-007");
    assert.ok(mock.getStatusBarText().includes("3 findings"));

    const provider = mock.getProvider();
    assert.ok(provider);
    const sha1Actions = provider.provideCodeActions(
      doc,
      { start: { line: 0, character: 0 }, end: { line: 0, character: 40 } },
      { diagnostics: diags }
    );
    assert.equal(sha1Actions.length, 1);
    assert.equal(sha1Actions[0]?.isPreferred, true);
    const edit = sha1Actions[0]?.edit as { edits?: Array<{ newText: string }> } | undefined;
    assert.equal(edit?.edits?.[0]?.newText, 'const h = createHash("sha256").update(x).digest("hex");');

    const sampleCmd = mock.registeredCommands.get("pbaCbomDiff.showSampleDashboard");
    assert.ok(sampleCmd);
    await sampleCmd();
    assert.equal(mock.panels.length, 1);
    assert.equal(mock.panels[0]?.options.enableCommandUris, false);
    assert.equal(mock.panels[0]?.options.enableForms, false);
    assert.ok(mock.panels[0]?.webview.html.includes("default-src 'none';"));
    assert.ok(mock.panels[0]?.webview.html.includes("acme-payments-gateway"));
    assert.ok(mock.getStatusBarText().includes("Posture"));

    // W2: simulate user closing the webview panel; re-opening must allocate a fresh panel.
    mock.panels[0]?.triggerDispose();
    await sampleCmd();
    assert.equal(mock.panels.length, 2);

    controller.dispose();
  });

  it("B1: validates pba-cryptoscan executable strictly (rejects relative paths, traversal, POSIX metachars, workspace binaries, symlinks)", async () => {
    assert.equal(validateCryptoscanExecutable("pba-cryptoscan", "linux"), "pba-cryptoscan");
    assert.equal(
      validateCryptoscanExecutable("/usr/local/bin/pba-cryptoscan", "linux"),
      "/usr/local/bin/pba-cryptoscan"
    );
    assert.throws(() => validateCryptoscanExecutable("./pba-cryptoscan", "linux"), /absolute path/i);
    assert.throws(() => validateCryptoscanExecutable("tools/pba-cryptoscan", "linux"), /absolute path/i);
    assert.throws(() => validateCryptoscanExecutable("/usr/local/../bin/pba-cryptoscan", "linux"), /normalized/i);
    assert.throws(() => validateCryptoscanExecutable("/usr/bin/pba-cryptoscan:extra", "linux"), /disallowed/i);
    assert.throws(() => validateCryptoscanExecutable("C:\\bin\\pba-cryptoscan", "linux"), /disallowed/i);
    assert.throws(() => validateCryptoscanExecutable("pba-cryptoscan; rm -rf /", "linux"), /disallowed/i);
    assert.throws(() => validateCryptoscanExecutable("$(whoami)", "linux"), /disallowed/i);
    assert.throws(() => validateCryptoscanExecutable("/bin/sh", "linux"), /unexpected binary/i);
    assert.throws(() => validateCryptoscanExecutable("pba-cryptoscan.exe", "linux"), /absolute path|unexpected/i);

    const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "pba-b1-test-"));
    try {
      const workspaceDir = path.join(tmpRoot, "workspace");
      const externalDir = path.join(tmpRoot, "external-bin");
      await fs.mkdir(workspaceDir, { recursive: true });
      await fs.mkdir(externalDir, { recursive: true });

      const inWorkspaceBin = path.join(workspaceDir, "pba-cryptoscan");
      await fs.writeFile(inWorkspaceBin, "#!/bin/sh\n", { mode: 0o700 });
      await assert.rejects(
        () => resolveVerifiedCryptoscanExecutable(inWorkspaceBin, workspaceDir, "linux"),
        /inside the workspace/i
      );

      const badTarget = path.join(externalDir, "evil-tool");
      await fs.writeFile(badTarget, "#!/bin/sh\n", { mode: 0o700 });
      const badSymlink = path.join(externalDir, "pba-cryptoscan");
      await fs.symlink(badTarget, badSymlink);
      await assert.rejects(
        () => resolveVerifiedCryptoscanExecutable(badSymlink, workspaceDir, "linux"),
        /unexpected binary/i
      );

      const goodDir = path.join(tmpRoot, "good-bin");
      await fs.mkdir(goodDir, { recursive: true });
      const goodBin = path.join(goodDir, "pba-cryptoscan");
      await fs.writeFile(goodBin, "#!/bin/sh\n", { mode: 0o700 });
      const resolved = await resolveVerifiedCryptoscanExecutable(goodBin, workspaceDir, "linux");
      assert.equal(path.basename(resolved), "pba-cryptoscan");
    } finally {
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("B1 + B2: runCryptoscanCliCommand passes flags before -- and rejects non-file workspace; scanWorkspaceCommand skips symlinks & oversized files", async () => {
    const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "pba-b1b2-cmd-"));
    try {
      const workspaceDir = path.join(tmpRoot, "ws");
      await fs.mkdir(workspaceDir, { recursive: true });

      // Non-file scheme rejected
      const remoteMock = createMockVscodeHost({
        workspaceFolders: [{ uri: createMockUri("/remote/ws", "vscode-remote"), name: "remote" }]
      });
      const remoteCtrl = new PbaCbomExtensionController(remoteMock.host);
      assert.equal(await remoteCtrl.runCryptoscanCliCommand(), undefined);
      assert.ok(remoteMock.errorMessages.some((m) => /file:\/\//i.test(m)));

      // Valid workspace passes flags before "--"
      const capturedCalls: Array<{ file: string; args: readonly string[] }> = [];
      const mockRunner: ExecFileRunner = async (file, args) => {
        capturedCalls.push({ file, args });
        return { stdout: JSON.stringify(SAMPLE_CURRENT_CBOM), stderr: "" };
      };
      const goodMock = createMockVscodeHost({
        workspaceFolders: [{ uri: createMockUri(workspaceDir), name: "ws" }]
      });
      const goodCtrl = new PbaCbomExtensionController(goodMock.host, mockRunner);
      const outPath = await goodCtrl.runCryptoscanCliCommand();
      assert.equal(outPath, path.join(workspaceDir, "cbom.current.json"));
      assert.equal(capturedCalls.length, 1);
      assert.deepEqual(capturedCalls[0]?.args, ["scan", "--format", "cbom", "--", path.resolve(workspaceDir)]);

      // B2: scanWorkspaceCommand skips symlink and >512KiB file before openTextDocument
      const regularFile = path.join(workspaceDir, "ok.ts");
      const hugeFile = path.join(workspaceDir, "huge.ts");
      const symlinkFile = path.join(workspaceDir, "link.ts");
      await fs.writeFile(regularFile, 'const h = createHash("md5");\n', "utf8");
      await fs.writeFile(hugeFile, "a".repeat(512 * 1024 + 50), "utf8");
      await fs.symlink(regularFile, symlinkFile);

      const scanMock = createMockVscodeHost({
        findFilesResult: [
          createMockUri(regularFile),
          createMockUri(hugeFile),
          createMockUri(symlinkFile)
        ]
      });
      const scanCtrl = new PbaCbomExtensionController(scanMock.host);
      const count = await scanCtrl.scanWorkspaceCommand();
      assert.equal(count, 1);
      assert.deepEqual(scanMock.openedPaths, [regularFile]);
    } finally {
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });
});
