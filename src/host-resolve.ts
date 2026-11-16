/**
 * Locate the running DSH installation's own packages.
 *
 * The plugin is loaded BY the host but declares no dependency on the host's
 * packages, so `koffi`, `@deepseek-ai/dsh-win32-process` and
 * `@deepseek-ai/dsh-sandbox-windows-acl` have to be resolved from a base inside
 * the installation. `process.argv[1]` alone is not enough: under pnpm the CLI
 * only sees its OWN dependencies, while everything else lives in the hashed
 * virtual store (`node_modules/.pnpm/<pkg>@<hash>/node_modules`) and the hoist
 * root reachable only from a base INSIDE that store
 * (`node_modules/.pnpm/node_modules`). Resolving from the CLI entry therefore
 * fails with MODULE_NOT_FOUND even though the packages are installed.
 *
 * This module expands every base into the resolution roots Node can actually
 * use from it (its own directory, its `node_modules`, the pnpm store's hoist
 * root, and the same three for every ancestor), so the lookup works for
 * npm-flat, pnpm-strict and pnpm-hoisted installations alike — without spawning
 * a child process and without guessing a path.
 */
import { readdirSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import path from 'node:path'

/** `createRequire` bound to a base. */
type HostRequire = ReturnType<typeof createRequire>

/** Extra resolution bases, `;`-separated on Windows (tests, exotic layouts). */
export const HOST_BASES_ENV = 'DSH_GRANTWRITE_HOST_BASES'

/** Ancestor depth walked when expanding a base (guard, not a real limit). */
const MAX_ANCESTORS = 32

/** True when `p` is an existing directory. */
function isDirectory(p: string): boolean {
	try {
		return statSync(p).isDirectory()
	} catch {
		return false
	}
}

/**
 * Start paths to resolve from: the DSH entry (`argv[1]`), the env override, then
 * the process cwd (a workspace may carry the packages in its own node_modules).
 */
export function defaultHostBases(): string[] {
	const bases: string[] = []
	const entry = process.argv[1]
	if (typeof entry === 'string' && entry.length > 0) {
		bases.push(entry)
	}
	const override = process.env[HOST_BASES_ENV]
	if (override !== undefined && override.trim().length > 0) {
		bases.push(
			...override.split(process.platform === 'win32' ? ';' : ':').filter(Boolean),
		)
	}
	try {
		bases.push(process.cwd())
	} catch {
		/* cwd may be deleted */
	}
	return bases
}

/** `createRequire` rooted at a file path or a directory. */
export function requireForBase(base: string): HostRequire {
	if (isDirectory(base)) {
		return createRequire(path.join(base, '__host_resolve__.cjs'))
	}
	return createRequire(base)
}

/**
 * Expand one base into every Node resolution root reachable from it: the base
 * itself, `<base>/node_modules`, the pnpm hoist root
 * `<base>/node_modules/.pnpm/node_modules`, and the same set for each ancestor
 * directory.
 */
export function expandHostBases(bases: string[] = defaultHostBases()): string[] {
	const candidates: string[] = []
	for (const base of bases) {
		const dir = isDirectory(base) ? base : path.dirname(base)
		candidates.push(base)
		candidates.push(path.join(dir, 'node_modules'))
		candidates.push(path.join(dir, 'node_modules', '.pnpm', 'node_modules'))
		let current = dir
		for (let depth = 0; depth < MAX_ANCESTORS; depth += 1) {
			const parent = path.dirname(current)
			if (parent === current) {
				break
			}
			current = parent
			candidates.push(path.join(current, 'node_modules'))
			candidates.push(path.join(current, 'node_modules', '.pnpm', 'node_modules'))
		}
	}
	const seen = new Set<string>()
	const unique: string[] = []
	for (const candidate of candidates) {
		const key = process.platform === 'win32' ? candidate.toLowerCase() : candidate
		if (seen.has(key)) {
			continue
		}
		seen.add(key)
		unique.push(candidate)
	}
	return unique
}

/** Every pnpm virtual store reachable from the expanded roots. */
function storeDirs(roots: string[]): string[] {
	const stores: string[] = []
	const seen = new Set<string>()
	for (const root of roots) {
		if (path.basename(root) !== 'node_modules') {
			continue
		}
		const store = path.join(root, '.pnpm')
		const key = process.platform === 'win32' ? store.toLowerCase() : store
		if (seen.has(key)) {
			continue
		}
		seen.add(key)
		if (isDirectory(store)) {
			stores.push(store)
		}
	}
	return stores
}

/**
 * Store slots that can hold `spec`: pnpm names a virtual-store directory
 * `<pkg>@<version>` (or `<pkg>_<hash>` when the name carries peers), so a prefix
 * match on the encoded package name finds the slot without knowing the version.
 */
function storeSlotBases(store: string, spec: string): string[] {
	const encoded = spec.replace('/', '+')
	const prefix = encoded.slice(0, Math.min(encoded.length, 24))
	let names: string[]
	try {
		names = readdirSync(store)
	} catch {
		return []
	}
	const bases: string[] = []
	for (const name of names) {
		if (name === encoded || name.startsWith(`${prefix}@`) || name.startsWith(`${prefix}_`)) {
			bases.push(path.join(store, name, 'node_modules'))
		}
	}
	return bases
}

/** Resolve a specifier from any base; undefined when no base can see it. */
export function resolveHostModule(
	spec: string,
	bases: string[] = defaultHostBases(),
): string | undefined {
	const roots = expandHostBases(bases)
	for (const base of roots) {
		try {
			return requireForBase(base).resolve(spec)
		} catch {
			/* try the next root */
		}
	}
	// Last resort: the package may be installed but hoisted nowhere this base
	// chain can see (pnpm without a hoist root). Look inside the store itself.
	for (const store of storeDirs(roots)) {
		for (const base of storeSlotBases(store, spec)) {
			try {
				return requireForBase(base).resolve(spec)
			} catch {
				/* try the next slot */
			}
		}
	}
	return undefined
}

/**
 * Resolve one of a package's OWN dependencies from that package's entry file.
 * pnpm keeps the dependency next to the package inside the virtual store, so
 * this finds the exact copy the host has loaded even when the store layout
 * hides it from every other base.
 */
export function resolveHostDependency(spec: string, ownerEntry: string): string | undefined {
	try {
		return createRequire(ownerEntry).resolve(spec)
	} catch {
		return undefined
	}
}
