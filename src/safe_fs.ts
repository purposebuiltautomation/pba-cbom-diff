import { constants as fsConstants, promises as fs } from "node:fs";
import * as path from "node:path";

export class SafeFsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SafeFsError";
  }
}

const CHUNK_SIZE = 64 * 1024;

/**
 * Open a regular file without following symlinks or blocking on FIFOs/devices,
 * and read at most maxBytes UTF-8 bytes (failing closed if exceeded).
 */
export async function readRegularFileBounded(
  filePath: string,
  maxBytes: number
): Promise<string> {
  if (!Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new SafeFsError("maxBytes must be a non-negative integer.");
  }

  const openFlags =
    fsConstants.O_RDONLY |
    (fsConstants.O_NOFOLLOW ?? 0) |
    (fsConstants.O_NONBLOCK ?? 0);

  let fh: fs.FileHandle | undefined;
  try {
    fh = await fs.open(filePath, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ELOOP") {
      throw new SafeFsError(`Refusing to follow symlink: ${filePath}`);
    }
    throw new SafeFsError(
      `Failed to open file "${filePath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  try {
    const stat = await fh.stat();
    if (!stat.isFile()) {
      throw new SafeFsError(`Refusing to read non-regular file: ${filePath}`);
    }
    if (stat.size > maxBytes) {
      throw new SafeFsError(
        `File "${filePath}" exceeds ${maxBytes} byte limit (${stat.size} bytes).`
      );
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const limit = maxBytes + 1;

    while (totalBytes < limit) {
      const toRead = Math.min(CHUNK_SIZE, limit - totalBytes);
      const buf = Buffer.allocUnsafe(toRead);
      const { bytesRead } = await fh.read(buf, 0, toRead, null);
      if (bytesRead === 0) {
        break;
      }
      totalBytes += bytesRead;
      if (totalBytes > maxBytes) {
        throw new SafeFsError(
          `File "${filePath}" exceeds ${maxBytes} byte read limit.`
        );
      }
      chunks.push(buf.subarray(0, bytesRead));
    }

    return Buffer.concat(chunks, totalBytes).toString("utf8");
  } finally {
    await fh.close();
  }
}

/**
 * Write UTF-8 content to a regular file with O_NOFOLLOW and mode 0o600,
 * refusing to overwrite symlinks or non-regular files.
 */
export async function writeRegularFileNoFollow(
  filePath: string,
  content: string
): Promise<void> {
  const resolved = path.resolve(filePath);
  await fs.mkdir(path.dirname(resolved), { recursive: true });

  try {
    const existing = await fs.lstat(resolved);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new SafeFsError(`Refusing to write to symlink or non-regular file: ${filePath}`);
    }
  } catch (err) {
    if (err instanceof SafeFsError) {
      throw err;
    }
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code !== "ENOENT") {
      throw new SafeFsError(
        `Failed to inspect target path "${filePath}": ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  const writeFlags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_TRUNC |
    (fsConstants.O_NOFOLLOW ?? 0);

  let fh: fs.FileHandle | undefined;
  try {
    fh = await fs.open(resolved, writeFlags, 0o600);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ELOOP") {
      throw new SafeFsError(`Refusing to follow symlink on write: ${filePath}`);
    }
    throw new SafeFsError(
      `Failed to open target file "${filePath}" for writing: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  try {
    await fh.writeFile(content, { encoding: "utf8" });
  } finally {
    await fh.close();
  }
}
