import { logger } from "@oh-my-pi/pi-utils";
import { $ } from "bun";
import { DisasmUnavailableError, type WorkerRuntime } from "../disasm/backend";
import { findWorkerRuntime, memoizeWorkerRuntime } from "../disasm/python-runtime";
import { envPassthroughKey, type PythonRuntime } from "../eval/py/runtime";
import type { ToolSession } from "../tools";
import { cfgKunaInstall } from "./install";
import { cfgKunaMode, cfgKunaPython } from "./settings";

const PROBE = "import json,socket,subprocess,struct,sys;sys.exit(0 if sys.version_info >= (3, 9) else 3)";

/**
 * Resolve the Python 3 runtime and environment that host the Kuna NDJSON worker shim,
 * memoized per (`kuna.python`, `kuna` path, `kuna.mode`, cwd, env passthrough).
 */
export function resolveKunaRuntime(session: ToolSession): Promise<WorkerRuntime> {
	const kunaBin = cfgKunaInstall.get(session.settings);
	if (!kunaBin) {
		return Promise.reject(
			new DisasmUnavailableError(
				"Kuna unavailable: no executable kuna binary found (kuna.binPath, $KUNA_BIN, $PATH, ~/.local/bin/kuna, ~/.cargo/bin/kuna).",
			),
		);
	}
	const python = cfgKunaPython.get(session.settings)?.trim() || undefined;
	const mode = cfgKunaMode.get(session.settings);
	return memoizeWorkerRuntime(
		"kuna",
		[python, kunaBin, mode, session.cwd, envPassthroughKey(session.settings)],
		() =>
			findWorkerRuntime(
				python,
				session.cwd,
				session.settings,
				async candidate => ((await probeCandidate(candidate)) ? buildRuntime(candidate, kunaBin, mode) : undefined),
				tried =>
					new DisasmUnavailableError(
						`Kuna unavailable: no Python 3.9+ interpreter found to run the Kuna worker shim (tried: ${tried}). Set kuna.python to a Python 3 interpreter.`,
					),
			),
	);
}

async function probeCandidate(candidate: PythonRuntime): Promise<boolean> {
	try {
		const result = await $`${candidate.pythonPath} -c ${PROBE}`.env(candidate.env).quiet().nothrow();
		return result.exitCode === 0;
	} catch (error) {
		logger.debug("Kuna worker python probe failed", { pythonPath: candidate.pythonPath, error });
		return false;
	}
}

function buildRuntime(candidate: PythonRuntime, kunaBin: string, mode: string): WorkerRuntime {
	const env: Record<string, string> = {};
	for (const key in candidate.env) {
		const value = candidate.env[key];
		if (typeof value === "string") env[key] = value;
	}
	Object.assign(env, {
		PYTHONUNBUFFERED: "1",
		PYTHONIOENCODING: "utf-8",
		KUNA_BIN: kunaBin,
		KUNA_MODE: mode,
	});
	return { pythonPath: candidate.pythonPath, env };
}
