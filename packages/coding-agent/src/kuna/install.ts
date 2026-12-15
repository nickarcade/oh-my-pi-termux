/**
 * Local Kuna CLI detection used by disassembler backend selection.
 *
 * Detection is synchronous because tool gating and prompt rendering are synchronous; it runs
 * once per settings input change (memoized by the registry), never per call.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { $env, logger } from "@oh-my-pi/pi-utils";
import { cfgKunaBinPath } from "./settings";

/** Everything install discovery reads from the machine besides the filesystem. */
export interface KunaHost {
	platform: NodeJS.Platform;
	env: Record<string, string | undefined>;
	home: string;
}

function isExecutableFile(candidate: string, platform: NodeJS.Platform): boolean {
	try {
		if (!fs.statSync(candidate).isFile()) return false;
		if (platform !== "win32") fs.accessSync(candidate, fs.constants.X_OK);
		return true;
	} catch {
		return false;
	}
}

function defaultCandidates(host: KunaHost): string[] {
	const name = host.platform === "win32" ? "kuna.exe" : "kuna";
	const pathDirs = (host.env.PATH ?? "")
		.split(path.delimiter)
		.filter(Boolean)
		.map(dir => path.join(dir, name));
	return [
		...pathDirs,
		path.join(host.home, ".local", "bin", name),
		path.join(host.home, ".cargo", "bin", name),
	];
}

/**
 * Full path to the `kuna` CLI binary, or undefined when unavailable.
 * An explicit `configured` path is authoritative: if it is not executable, nothing else is tried.
 */
export function locateKunaInstall(
	configured: string | undefined,
	host: KunaHost = { platform: process.platform, env: $env, home: os.homedir() },
): string | undefined {
	if (configured) {
		if (isExecutableFile(configured, host.platform)) return configured;
		logger.warn("kuna.binPath is not an executable file; Kuna features stay hidden", {
			binPath: configured,
		});
		return undefined;
	}
	const envOverride = host.env.KUNA_BIN?.trim();
	if (envOverride && isExecutableFile(envOverride, host.platform)) return envOverride;
	for (const candidate of defaultCandidates(host)) {
		if (isExecutableFile(candidate, host.platform)) return candidate;
	}
	return undefined;
}

/** Installed Kuna CLI path, independent of backend selection. */
export const cfgKunaInstall = cfgKunaBinPath.map(binPath => locateKunaInstall(binPath?.trim() || undefined));
