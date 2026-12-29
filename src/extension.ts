import * as vscode from "vscode";
import { PbaCbomExtensionController } from "./vscode/adapter";
import type { VscodeHost } from "./vscode/adapter";

let activeController: PbaCbomExtensionController | undefined;

function createRealVscodeHost(): VscodeHost {
  return {
    DiagnosticSeverity: vscode.DiagnosticSeverity,
    CodeActionKind: vscode.CodeActionKind,
    StatusBarAlignment: vscode.StatusBarAlignment,
    ViewColumn: vscode.ViewColumn,
    createRange: (startLine, startCol, endLine, endCol) =>
      new vscode.Range(startLine, startCol, endLine, endCol),
    createPosition: (line, col) => new vscode.Position(line, col),
    createDiagnostic: (range, message, severity) =>
      new vscode.Diagnostic(
        range as vscode.Range,
        message,
        severity as vscode.DiagnosticSeverity
      ),
    createCodeAction: (title, kind) =>
      new vscode.CodeAction(title, kind as vscode.CodeActionKind),
    createWorkspaceEdit: () => new vscode.WorkspaceEdit(),
    createDiagnosticCollection: (name) =>
      vscode.languages.createDiagnosticCollection(name),
    registerCodeActionsProvider: (selector, provider, metadata) =>
      vscode.languages.registerCodeActionsProvider(
        selector as vscode.DocumentSelector,
        provider as unknown as vscode.CodeActionProvider,
        metadata as vscode.CodeActionProviderMetadata
      ),
    registerCommand: (command, callback) =>
      vscode.commands.registerCommand(command, callback),
    createStatusBarItem: (alignment, priority) =>
      vscode.window.createStatusBarItem(
        alignment as vscode.StatusBarAlignment,
        priority
      ),
    createWebviewPanel: (viewType, title, column, options) =>
      vscode.window.createWebviewPanel(
        viewType,
        title,
        column as vscode.ViewColumn,
        {
          enableScripts: options.enableScripts,
          enableCommandUris: options.enableCommandUris,
          enableForms: options.enableForms,
          localResourceRoots: options.localResourceRoots as vscode.Uri[]
        }
      ),
    onDidOpenTextDocument: (listener) =>
      vscode.workspace.onDidOpenTextDocument((doc) => listener(doc)),
    onDidChangeTextDocument: (listener) =>
      vscode.workspace.onDidChangeTextDocument((event) => listener(event)),
    onDidSaveTextDocument: (listener) =>
      vscode.workspace.onDidSaveTextDocument((doc) => listener(doc)),
    onDidCloseTextDocument: (listener) =>
      vscode.workspace.onDidCloseTextDocument((doc) => listener(doc)),
    getTextDocuments: () => vscode.workspace.textDocuments,
    getWorkspaceFolders: () => vscode.workspace.workspaceFolders ?? [],
    findFiles: async (include, exclude, maxResults) =>
      vscode.workspace.findFiles(include, exclude, maxResults),
    openTextDocument: async (uri) =>
      vscode.workspace.openTextDocument(uri as vscode.Uri),
    getConfiguration: (section) => vscode.workspace.getConfiguration(section),
    showOpenDialog: async (options) => {
      const filters: Record<string, string[]> = {};
      if (options.filters) {
        for (const [label, exts] of Object.entries(options.filters)) {
          filters[label] = [...exts];
        }
      }
      return vscode.window.showOpenDialog({
        canSelectMany: options.canSelectMany,
        openLabel: options.openLabel,
        ...(options.filters ? { filters } : {})
      });
    },
    showSaveDialog: async (options) => {
      const filters: Record<string, string[]> = {};
      if (options.filters) {
        for (const [label, exts] of Object.entries(options.filters)) {
          filters[label] = [...exts];
        }
      }
      return vscode.window.showSaveDialog({
        saveLabel: options.saveLabel,
        ...(options.defaultUri ? { defaultUri: options.defaultUri as vscode.Uri } : {}),
        ...(options.filters ? { filters } : {})
      });
    },
    showInformationMessage: async (message) =>
      vscode.window.showInformationMessage(message),
    showWarningMessage: async (message) =>
      vscode.window.showWarningMessage(message),
    showErrorMessage: async (message) =>
      vscode.window.showErrorMessage(message),
    uriFile: (fsPath) => vscode.Uri.file(fsPath)
  };
}

export function activate(context: vscode.ExtensionContext): void {
  const host = createRealVscodeHost();
  activeController = new PbaCbomExtensionController(host);
  activeController.activate(context);
}

export function deactivate(): void {
  if (activeController) {
    activeController.dispose();
    activeController = undefined;
  }
}
