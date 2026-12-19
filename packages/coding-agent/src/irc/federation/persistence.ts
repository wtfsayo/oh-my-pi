import { randomBytes } from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";

export async function ensurePrivateDirectory(directory: string): Promise<void> {
	const stat = await fs.lstat(directory).catch((error: unknown) => {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
		throw error;
	});
	if (stat?.isSymbolicLink()) throw new Error(`Refusing symlinked private directory: ${directory}`);
	await fs.mkdir(directory, { recursive: true, mode: 0o700 });
	const current = await fs.lstat(directory);
	if (!current.isDirectory() || current.isSymbolicLink()) throw new Error(`Invalid private directory: ${directory}`);
	await fs.chmod(directory, 0o700);
}

export async function readJsonFile<T>(filePath: string): Promise<T | undefined> {
	let text: string;
	try {
		const stat = await fs.lstat(filePath);
		if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`Refusing non-regular state file: ${filePath}`);
		if ((stat.mode & 0o077) !== 0) throw new Error(`State file is accessible by other users: ${filePath}`);
		text = await fs.readFile(filePath, "utf8");
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
		throw error;
	}
	return JSON.parse(text) as T;
}

export async function writeFileAtomic(filePath: string, data: string | Uint8Array, mode = 0o600): Promise<void> {
	await ensurePrivateDirectory(path.dirname(filePath));
	const temporary = path.join(
		path.dirname(filePath),
		`.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`,
	);
	let handle: fs.FileHandle | undefined;
	try {
		handle = await fs.open(temporary, "wx", mode);
		await handle.writeFile(data);
		await handle.sync();
		await handle.close();
		handle = undefined;
		await fs.rename(temporary, filePath);
		await fs.chmod(filePath, mode);
	} finally {
		await handle?.close().catch(() => undefined);
		await fs.rm(temporary, { force: true }).catch(() => undefined);
	}
}

export async function writeJsonAtomic(filePath: string, value: unknown): Promise<void> {
	await writeFileAtomic(filePath, `${JSON.stringify(value, null, 2)}\n`);
}
