/**
 * Settings declared by this domain (see `config/registry.ts`). Declaration order is the
 * settings-panel order; `config/all-settings.ts` registers every domain.
 */
import { register } from "../config/registry";

/** Kuna CLI executable path; blank auto-detects via $KUNA_BIN, $PATH, and standard local bin dirs. */
export const cfgKunaBinPath = register({
	id: "kuna.binPath",
	type: "string",
	default: "",
	ui: {
		tab: "tools",
		group: "Kuna",
		label: "Kuna Binary",
		description:
			"Path to the kuna CLI executable; empty uses $KUNA_BIN, $PATH, ~/.local/bin/kuna, then ~/.cargo/bin/kuna",
	},
});

/** Default Kuna decompiler mode preset passed via `--mode`. */
export const cfgKunaMode = register({
	id: "kuna.mode",
	type: "enum",
	values: ["auto", "reliable", "aggressive", "fast"] as const,
	default: "auto",
	ui: {
		tab: "tools",
		group: "Kuna",
		label: "Kuna Mode",
		description: "Decompiler preset passed to kuna via --mode",
		options: [
			{ value: "auto", label: "Auto", description: "Kuna chooses preset based on input size" },
			{ value: "reliable", label: "Reliable", description: "Conservative transforms for accuracy" },
			{ value: "aggressive", label: "Aggressive", description: "More aggressive recovery transforms" },
			{ value: "fast", label: "Fast", description: "Faster decompilation with fewer passes" },
		],
	},
});

/** Python 3 interpreter that runs the Kuna worker shim; blank auto-detects. */
export const cfgKunaPython = register({
	id: "kuna.python",
	type: "string",
	default: "",
	ui: {
		tab: "tools",
		group: "Kuna",
		label: "Kuna Worker Python",
		description: "Python 3 interpreter used to host the Kuna worker shim (stdlib only); empty auto-detects",
	},
});
