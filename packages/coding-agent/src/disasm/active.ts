import { cfgBinjaInstall } from "../binja/install";
import { Derived } from "../config/registry";
import type { Settings } from "../config/settings";
import { ghidraHostSupported } from "../ghidra/platform";
import { cfgIdaInstall } from "../ida/install";
import { cfgKunaInstall } from "../kuna/install";
import type { DisasmBackendId } from "./backend";
import { cfgDisassembler } from "./settings";

type BackendInputs = readonly [
	choice: DisasmBackendId | "auto" | "none",
	install: string | undefined,
	kunaFallback: string | undefined,
];

class ActiveBackend extends Derived<DisasmBackendId | undefined> {
	readonly sources = [
		cfgDisassembler,
		...cfgIdaInstall.sources,
		...cfgBinjaInstall.sources,
		...cfgKunaInstall.sources,
	];

	inputs(settings: Settings): BackendInputs {
		const choice = cfgDisassembler.get(settings);
		// Install discovery probes the filesystem. Auto tries IDA, then provisionable Ghidra,
		// falling back to Kuna only on hosts where Ghidra is unsupported (e.g. Android/Termux).
		// Binary Ninja is strictly opt-in because its licence may not allow headless use.
		if (choice === "auto") {
			const ida = cfgIdaInstall.get(settings);
			if (ida !== undefined || ghidraHostSupported()) return [choice, ida, undefined];
			return [choice, undefined, cfgKunaInstall.get(settings)];
		}
		if (choice === "ida") return [choice, cfgIdaInstall.get(settings), undefined];
		if (choice === "binja") return [choice, cfgBinjaInstall.get(settings), undefined];
		if (choice === "kuna") return [choice, cfgKunaInstall.get(settings), undefined];
		return [choice, undefined, undefined];
	}

	compute([choice, install, kunaFallback]: BackendInputs): DisasmBackendId | undefined {
		if (choice === "none") return undefined;
		if (choice === "binja" || choice === "ida" || choice === "kuna") {
			return install !== undefined ? choice : undefined;
		}
		if (choice === "auto" && install !== undefined) return "ida";
		if (ghidraHostSupported()) return "ghidra";
		return choice === "auto" && kunaFallback !== undefined ? "kuna" : undefined;
	}
}

/** Backend serving explicit read analysis and eval's dsm namespace; undefined leaves metadata-only reads. */
export const cfgDisasmBackend: Derived<DisasmBackendId | undefined> = new ActiveBackend();
