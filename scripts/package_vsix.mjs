#!/usr/bin/env node
/**
 * Deterministic, zero-dependency Open Packaging Conventions (OPC) .vsix builder.
 * Produces a standard VS Code extension package with [Content_Types].xml,
 * extension.vsixmanifest, and extension/** using raw DEFLATE + IEEE CRC-32.
 */
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SAFE_PKG_IDENT_RE = /^[a-z0-9][a-z0-9._-]*$/i;

// Deterministic DOS timestamp: 2026-01-01 00:00:00 UTC
const DOS_TIME = 0;
const DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1;

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function xmlEscape(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function assertSafeZipEntryName(entryName) {
  if (typeof entryName !== "string" || entryName.length === 0) {
    throw new Error("ZIP entry name must be a non-empty string.");
  }
  if (entryName.startsWith("/") || entryName.includes("\\")) {
    throw new Error(`Unsafe ZIP entry path rejected: ${entryName}`);
  }
  const segments = entryName.split("/");
  if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) {
    throw new Error(`Unsafe ZIP entry segment rejected: ${entryName}`);
  }
}

function buildContentTypesXml() {
  return `<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="vsixmanifest" ContentType="text/xml"/>
  <Default Extension="json" ContentType="application/json"/>
  <Default Extension="js" ContentType="application/javascript"/>
  <Default Extension="ts" ContentType="text/plain"/>
  <Default Extension="md" ContentType="text/markdown"/>
  <Default Extension="txt" ContentType="text/plain"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/extension/LICENSE" ContentType="text/plain"/>
</Types>
`;
}

function buildVsixManifest(pkg) {
  const categories = (pkg.categories || ["Other"]).join(",");
  const tags = (pkg.keywords || []).join(",");
  const iconRel = typeof pkg.icon === "string" && pkg.icon.trim() ? pkg.icon.trim().replace(/^\/+/, "") : "";
  const repoUrl = typeof pkg.repository === "string" ? pkg.repository : pkg.repository?.url || "";
  const bugsUrl = typeof pkg.bugs === "string" ? pkg.bugs : pkg.bugs?.url || "";
  const homepageUrl = typeof pkg.homepage === "string" ? pkg.homepage : "";
  const props = [
    `<Property Id="Microsoft.VisualStudio.Code.Engine" Value="${xmlEscape(pkg.engines?.vscode || "^1.85.0")}" />`,
    `<Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value="" />`,
    `<Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value="" />`,
    `<Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace" />`,
    `<Property Id="Microsoft.VisualStudio.Services.GitHubFlavoredMarkdown" Value="true" />`
  ];
  if (pkg.galleryBanner?.color) {
    props.push(
      `<Property Id="Microsoft.VisualStudio.Services.Branding.Color" Value="${xmlEscape(pkg.galleryBanner.color)}" />`
    );
  }
  if (pkg.galleryBanner?.theme) {
    props.push(
      `<Property Id="Microsoft.VisualStudio.Services.Branding.Theme" Value="${xmlEscape(pkg.galleryBanner.theme)}" />`
    );
  }
  if (repoUrl) {
    const gitUrl = repoUrl.endsWith(".git") ? repoUrl : `${repoUrl}.git`;
    props.push(`<Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="${xmlEscape(gitUrl)}" />`);
    props.push(`<Property Id="Microsoft.VisualStudio.Services.Links.Getstarted" Value="${xmlEscape(gitUrl)}" />`);
    props.push(`<Property Id="Microsoft.VisualStudio.Services.Links.GitHub" Value="${xmlEscape(gitUrl)}" />`);
  }
  if (bugsUrl) {
    props.push(`<Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="${xmlEscape(bugsUrl)}" />`);
  }
  if (homepageUrl) {
    props.push(`<Property Id="Microsoft.VisualStudio.Services.Links.Learn" Value="${xmlEscape(homepageUrl)}" />`);
  }
  const assets = [
    `<Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />`,
    `<Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />`,
    `<Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE" Addressable="true" />`
  ];
  if (iconRel) {
    assets.push(
      `<Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/${xmlEscape(iconRel)}" Addressable="true" />`
    );
  }
  const iconTag = iconRel ? `\n    <Icon>extension/${xmlEscape(iconRel)}</Icon>` : "";
  return `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="${xmlEscape(pkg.name)}" Version="${xmlEscape(pkg.version)}" Publisher="${xmlEscape(pkg.publisher)}" />
    <DisplayName>${xmlEscape(pkg.displayName || pkg.name)}</DisplayName>
    <Description xml:space="preserve">${xmlEscape(pkg.description || "")}</Description>
    <Tags>${xmlEscape(tags)}</Tags>
    <Categories>${xmlEscape(categories)}</Categories>
    <GalleryFlags>Public</GalleryFlags>
    <Properties>
      ${props.join("\n      ")}
    </Properties>
    <License>extension/LICENSE</License>${iconTag}
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>
  </Installation>
  <Dependencies/>
  <Assets>
    ${assets.join("\n    ")}
  </Assets>
</PackageManifest>
`;
}

function createZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    assertSafeZipEntryName(entry.name);
    const nameBuf = Buffer.from(entry.name, "utf8");
    const raw = entry.data;
    const compressed = deflateRawSync(raw, { level: 9 });
    const checksum = crc32(raw);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 flag
    localHeader.writeUInt16LE(8, 8); // deflate
    localHeader.writeUInt16LE(DOS_TIME, 10);
    localHeader.writeUInt16LE(DOS_DATE, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(raw.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4); // version made by
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8
    centralHeader.writeUInt16LE(8, 10); // deflate
    centralHeader.writeUInt16LE(DOS_TIME, 12);
    centralHeader.writeUInt16LE(DOS_DATE, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(raw.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

async function collectFilesRecursive(baseDir, relPrefix, excludeDevArtifacts = false) {
  const results = [];
  const entries = await fs.readdir(baseDir, { withFileTypes: true });
  entries.sort((a, b) => compareCodeUnits(a.name, b.name));
  for (const entry of entries) {
    if (entry.isSymbolicLink() || entry.name.endsWith(".vsix")) {
      continue;
    }
    if (
      excludeDevArtifacts &&
      (entry.name.endsWith(".d.ts") || entry.name.endsWith(".js.map"))
    ) {
      continue;
    }
    const full = path.join(baseDir, entry.name);
    const zipPath = `${relPrefix}/${entry.name}`;
    if (entry.isDirectory()) {
      results.push(...(await collectFilesRecursive(full, zipPath, excludeDevArtifacts)));
    } else if (entry.isFile()) {
      const data = await fs.readFile(full);
      results.push({ name: zipPath, data });
    }
  }
  return results;
}

async function main() {
  const pkgRaw = await fs.readFile(path.join(ROOT, "package.json"), "utf8");
  const pkg = JSON.parse(pkgRaw);
  if (typeof pkg.name !== "string" || !SAFE_PKG_IDENT_RE.test(pkg.name)) {
    throw new Error(`Invalid package.json name: ${String(pkg.name)}`);
  }
  if (typeof pkg.version !== "string" || !SAFE_PKG_IDENT_RE.test(pkg.version)) {
    throw new Error(`Invalid package.json version: ${String(pkg.version)}`);
  }

  const distDir = path.resolve(ROOT, "dist");
  const vsixName = `${pkg.name}-${pkg.version}.vsix`;
  const outPath = path.resolve(distDir, vsixName);
  const relOut = path.relative(distDir, outPath);
  if (relOut.startsWith("..") || path.isAbsolute(relOut) || relOut.includes(path.sep)) {
    throw new Error(`Refusing to write VSIX outside dist/: ${outPath}`);
  }

  const entries = [
    { name: "[Content_Types].xml", data: Buffer.from(buildContentTypesXml(), "utf8") },
    { name: "extension.vsixmanifest", data: Buffer.from(buildVsixManifest(pkg), "utf8") },
    { name: "extension/package.json", data: Buffer.from(pkgRaw, "utf8") },
    { name: "extension/README.md", data: await fs.readFile(path.join(ROOT, "README.md")) },
    { name: "extension/LICENSE", data: await fs.readFile(path.join(ROOT, "LICENSE")) }
  ];
  if (typeof pkg.icon === "string" && pkg.icon.trim()) {
    const iconRel = pkg.icon.trim().replace(/^\/+/, "");
    const iconFull = path.resolve(ROOT, iconRel);
    const relFromRoot = path.relative(ROOT, iconFull);
    if (relFromRoot.startsWith("..") || path.isAbsolute(relFromRoot)) {
      throw new Error(`Unsafe icon path outside extension root: ${pkg.icon}`);
    }
    entries.push({ name: `extension/${iconRel}`, data: await fs.readFile(iconFull) });
  }

  const distFiles = await collectFilesRecursive(distDir, "extension/dist", true);
  const exampleFiles = await collectFilesRecursive(path.join(ROOT, "examples"), "extension/examples", false);
  entries.push(...distFiles, ...exampleFiles);
  entries.sort((a, b) => compareCodeUnits(a.name, b.name));

  const zipBuf = createZipBuffer(entries);
  await fs.writeFile(outPath, zipBuf);

  const sha256 = createHash("sha256").update(zipBuf).digest("hex");
  process.stdout.write(
    `${JSON.stringify(
      {
        vsixPath: outPath,
        bytes: zipBuf.length,
        entries: entries.length,
        sha256
      },
      null,
      2
    )}\n`
  );
}

main().catch((err) => {
  process.stderr.write(`VSIX packaging failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
