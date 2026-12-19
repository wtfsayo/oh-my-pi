import { afterEach, describe, expect, it } from "bun:test";
import Federation from "@oh-my-pi/pi-coding-agent/commands/federation";
import { type CliConfig, CliUsageError } from "@oh-my-pi/pi-utils/cli";

const CONFIG: CliConfig = { bin: "omp", version: "0.0.0-test", commands: new Map() };

const originalStdinTTY = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
const originalStdoutTTY = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");

function setTTY(stdin: boolean, stdout: boolean): void {
	Object.defineProperty(process.stdin, "isTTY", { value: stdin, configurable: true });
	Object.defineProperty(process.stdout, "isTTY", { value: stdout, configurable: true });
}

afterEach(() => {
	if (originalStdinTTY) Object.defineProperty(process.stdin, "isTTY", originalStdinTTY);
	if (originalStdoutTTY) Object.defineProperty(process.stdout, "isTTY", originalStdoutTTY);
});

describe("omp federation pair terminal guards", () => {
	it("refuses to pair when stdin is not a TTY", async () => {
		setTTY(false, true);
		await expect(new Federation(["pair"], CONFIG).run()).rejects.toThrow(
			"Pairing needs a person at a terminal. Run omp federation pair in an interactive shell.",
		);
	});

	it("refuses to pair when stdout is not a TTY", async () => {
		setTTY(true, false);
		await expect(new Federation(["pair"], CONFIG).run()).rejects.toThrowError(CliUsageError);
	});

	it("refuses --json with pair as a usage error", async () => {
		setTTY(true, true);
		await expect(new Federation(["pair", "--json"], CONFIG).run()).rejects.toThrowError(CliUsageError);
	});

	it("reports a missing machine argument as a usage error", async () => {
		setTTY(true, true);
		await expect(new Federation(["remove"], CONFIG).run()).rejects.toThrow(
			"remove needs a machine: omp federation remove <machine>.",
		);
	});
});
