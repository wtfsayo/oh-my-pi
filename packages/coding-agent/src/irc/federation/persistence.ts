import type { Stats } from "node:fs";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { isEnoent } from "@oh-my-pi/pi-utils";
import { writeFileAtomically } from "../../utils/atomic-file";

async function lstatIfExists(target: string): Promise<Stats | undefined> {
	try {
		return await fs.lstat(target);
	} catch (error) {
		if (isEnoent(error)) return undefined;
		throw error;
	}
}

/**
 * Ensure an owner-only directory exists. Directories this call creates are
 * restricted to 0700; an existing directory (such as the user's chosen parent
 * of an identity file) keeps its permissions.
 */
export async function ensurePrivateDirectory(directory: string): Promise<void> {
	const existing = await lstatIfExists(directory);
	if (existing) {
		if (existing.isSymbolicLink() || !existing.isDirectory()) {
			throw new Error(`Refusing symlinked or non-directory private directory: ${directory}`);
		}
		return;
	}
	const firstCreated = await fs.mkdir(directory, { recursive: true, mode: 0o700 });
	const created = await fs.lstat(directory);
	if (created.isSymbolicLink() || !created.isDirectory()) throw new Error(`Invalid private directory: ${directory}`);
	if (firstCreated === undefined) return;
	// The umask narrows mkdir's mode; restore 0700 on exactly the directories created here.
	const top = path.resolve(firstCreated);
	for (let current = path.resolve(directory); ; current = path.dirname(current)) {
		await fs.chmod(current, 0o700);
		if (current === top || path.dirname(current) === current) break;
	}
}

export async function readJsonFile<T>(filePath: string): Promise<T | undefined> {
	let text: string;
	try {
		const stat = await fs.lstat(filePath);
		if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`Refusing non-regular state file: ${filePath}`);
		if ((stat.mode & 0o077) !== 0) throw new Error(`State file is accessible by other users: ${filePath}`);
		text = await fs.readFile(filePath, "utf8");
	} catch (error) {
		if (isEnoent(error)) return undefined;
		throw error;
	}
	return JSON.parse(text) as T;
}

/** Atomically replace an owner-only (0600) JSON file, refusing to replace a symlink. */
export async function writeJsonAtomic(filePath: string, value: unknown): Promise<void> {
	await ensurePrivateDirectory(path.dirname(filePath));
	if ((await lstatIfExists(filePath))?.isSymbolicLink()) throw new Error(`Refusing symlinked state file: ${filePath}`);
	await writeFileAtomically(filePath, `${JSON.stringify(value, null, 2)}\n`);
}
