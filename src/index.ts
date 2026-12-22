// dsh-grantwrite-patch — auto-repair the Windows sandbox ACL failure
// `SetNamedSecurityInfoW failed (Win32 5): grantWrite` and retry the command.
//
// Default strategy (mode "auto"): install the FFI-level patch from the
// dsh-acl-sandbox-patch scheme (koffi hook + shared api-table wrap, shipped as
// lib/preload.cjs, MIT), so the grantWrite call succeeds in degraded mode
// without touching any ACL. Large workspaces are probed once and routed to the
// persistent ACL repair instead, because the degraded-mode full-tree DACL
// propagation would otherwise be paid on every DSH restart (44k objects ≈ 20s).
//
// The stock Windows shell tool provisions its workspace write grant by editing
// the workspace root DACL (AclWriteGrant.add -> grantWrite). When a directory on
// the chain lacks effective WRITE_DAC/WRITE_OWNER, SetNamedSecurityInfoW fails
// with Win32 5 (ERROR_ACCESS_DENIED) and every confined command on that
// workspace fails before spawn. The error-path wrapper stays as a fallback:
//
//   1. runs the diagnose-windows-sandbox-acl.ps1 resolved from the
//      @deepseek-ai/dsh-sandbox-windows-acl package assets (DSH >= 0.2.0-rc.2),
//      against the workspace root (adds the signed-in user's full-control ACE where a right is
//      missing, removes foreign AppContainer package ACEs, verifies every
//      change, backs up each DACL);
//   2. if the repair verified, retries the original command once.
//
// The retry succeeds invisibly: the model sees the same result shape as a
// healthy run. If the repair is refused/failed, or the retry still throws, the
// original error propagates (optionally annotated with the RECAP summary), so a
// persistent ACL problem is never masked.

import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import type { CapabilityRepairOutcome } from './capability-repair.ts'
import type { ProtectedDaclOutcome } from './protected-dacl-repair.ts'
import type {
	CtxLike,
	RepairConfig,
	RepairOutcome,
	RepairRunner,
	ResolvedConfig,
	ShellSpec,
} from './types.ts'
import {
	runPostCommandPasses,
	runPreCommandPasses,
	scheduleRelink,
	scheduleStoreRepair,
} from './background.ts'
import { defaultRepoRoots, defaultStoreDirs, type LowLabelOutcome } from './low-label-repair.ts'
import {
	ensureNodeOptions,
	installPatch,
	loadPreload,
	removeNodeOptions,
	sweepStaleTempArtifacts,
} from './patch.ts'
import { defaultHostBases, resolveHostModule } from './host-resolve.ts'
import { probeWorkspaceSize, type ProbeResult } from './size-probe.ts'

export const name = 'dsh-grantwrite-patch'
export const inject = { shell: null } // optional: no shell composition -> inert

// `SetNamedSecurityInfoW failed (Win32 5): grantWrite` — thrown by
// AclWriteGrant.add when the workspace DACL cannot take the write grant.
export const GRANT_WRITE_RE = /SetNamedSecurityInfoW failed \(Win32 \d+\): grantWrite/
// RECAP JSON contains `"nextAction":"verify_original_confined_operation"` when
// the repair verified. Match the token, not the exact layout.
export const VERIFY_ACTION_RE = /verify_original_confined_operation/

/** Directory name of the default DeepSeek Harness home under the OS home. */
const DSH_HOME_DIR_NAME = '.dsh'
/** Environment variable that overrides the default DeepSeek Harness home. */
const DSH_HOME_ENV = 'DSH_HOME'
/** Environment variable naming this DSH installation instance (state-file scoping). */

/** Expand supported tilde prefixes against the OS home (host `expandHomePath` equivalent). */
function expandHomePath(p: string): string {
	if (p === '~') {
		return os.homedir()
	}
	if (p.startsWith('~/') || p.startsWith('~\\')) {
		return path.join(os.homedir(), p.slice(2))
	}
	return p
}

/**
 * Resolve the single-root DeepSeek Harness home: an explicit configured path,
 * then `$DSH_HOME` (blank is treated as unset), then `~/.dsh`. Mirrors
 * @deepseek-ai/dsh-home-paths without depending on the host.
 */
export function resolveDshHome(env: Record<string, string | undefined> = process.env): string {
	const fromEnv = env[DSH_HOME_ENV]
	const base =
		fromEnv !== void 0 && fromEnv.trim().length > 0
			? fromEnv
			: path.join(os.homedir(), DSH_HOME_DIR_NAME)
	return path.resolve(expandHomePath(base))
}

/**
 * Resolve the bundled diagnose script from the sandbox package assets
 * (@deepseek-ai/dsh-sandbox-windows-acl ships assets/diagnose-windows-sandbox-acl
 * since 0.2.0-rc.2). Returns null when the package (or its assets) is absent — the
 * repair path then fails closed and the FFI patch carries the command.
 *
 * The lookup enters the pnpm virtual store ({@link resolveHostModule}): resolving
 * straight from the CLI entry misses host packages that ARE installed.
 */
export function resolveSandboxScript(bases: string[] = defaultHostBases()): string | null {
	const entry = resolveHostModule('@deepseek-ai/dsh-sandbox-windows-acl', bases)
	if (entry === undefined) {
		return null
	}
	const pkgRoot = path.dirname(path.dirname(entry)) // packageRoot/lib/index.js
	const script = path.join(
		pkgRoot,
		'assets',
		'diagnose-windows-sandbox-acl',
		'scripts',
		'diagnose-windows-sandbox-acl.ps1',
	)
	return existsSync(script) ? script : null
}

export function resolveConfig(config: RepairConfig = {}): ResolvedConfig {
	return {
		appendDiagnostics: true,
		cooldownMs: 60000,
		deepScan: true,
		enable: true,
		grantFallback: true,
		lowLabelRepair: true,
		maxRetries: 1,
		mode: 'auto',
		objectThreshold: 20000,
		// Recovery/report data lives under the Harness home like every other user
		// directory, not as a stray sibling of it.
		outDir: path.join(resolveDshHome(), 'grantwrite-patch'),
		probeCooldownMs: 3600000,
		probeTimeoutMs: 10000,
		protectedDaclScan: true,
		relinkCooldownMs: 60000,
		repairTimeoutMs: 120000,
		repoScanRoots: defaultRepoRoots(),
		scriptPath: resolveSandboxScript() ?? '',
		storeDirs: defaultStoreDirs(),
		storeFullScan: false,
		...config,
		// No config schema guards this field: a typo must not silently change a
		// security-relevant level, so anything but the exact opt-in reads as auto.
		integrity: normalizeIntegrity(config.integrity),
	}
}

/** Integrity policy for a confined command: only the exact opt-in leaves the
 * token at its ambient level; every other value (absent, unknown, typo) is the
 * upstream auto policy. */
export function normalizeIntegrity(value: unknown): 'auto' | 'ambient' {
	return value === 'ambient' ? 'ambient' : 'auto'
}

/** Publish the profile's integrity policy where the preload can read it. The
 * value comes from the profile (cordis patch), never from an environment
 * variable: children only inherit the resulting state file. */
export function publishIntegrity(opts: Pick<ResolvedConfig, 'integrity' | 'enable'>): void {
	try {
		const dir = path.join(resolveDshHome(), 'grantwrite-patch')
		mkdirSync(dir, { recursive: true })
		writeFileSync(
			path.join(dir, 'integrity.state'),
			opts.integrity === 'ambient' && opts.enable ? 'ambient' : 'auto',
		)
	} catch {
		/* best effort: a missing file keeps the upstream auto policy */
	}
}

/** The Win32Error may arrive bare or wrapped (AggregateError with cleanup). */
export function isGrantWriteError(err: unknown): boolean {
	if (err instanceof Error) {
		if (GRANT_WRITE_RE.test(err.message)) {
			return true
		}
		if (err instanceof AggregateError) {
			for (const sub of err.errors) {
				if (isGrantWriteError(sub)) {
					return true
				}
			}
		}
		if (isGrantWriteError(err.cause)) {
			return true
		}
	}
	return false
}

/** Workspace root from the spec; fall back to workdir when policy is absent. */
export function resolveRoot(spec: ShellSpec | undefined): string | undefined {
	if (!spec) {
		return undefined
	}
	return spec.sandboxPolicy?.workspaceRoot ?? spec.workdir
}

/** Run the repair script; resolves the outcome, never rejects (caller retries). */
export function runRepairScript(root: string, opts: ResolvedConfig): Promise<RepairOutcome> {
	if (!opts.scriptPath) {
		// No bundled script available (sandbox package without assets): fail
		// closed; the FFI patch still carries the command.
		return Promise.resolve({
			ok: false,
			stderr: 'repair script not found: @deepseek-ai/dsh-sandbox-windows-acl assets missing',
		})
	}
	return new Promise((resolve) => {
		mkdirSync(opts.outDir, { recursive: true })
		const child = spawn(
			'pwsh',
			[
				'-NoLogo',
				'-NoProfile',
				'-NonInteractive',
				'-ExecutionPolicy',
				'Bypass',
				'-File',
				opts.scriptPath,
				'-Path',
				root,
				'-AllowRoot',
				root,
				'-Out',
				opts.outDir,
			],
			{ stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true },
		)
		let stdout = ''
		let stderr = ''
		child.stdout.on('data', (d: Buffer) => (stdout += d.toString()))
		child.stderr.on('data', (d: Buffer) => (stderr += d.toString()))
		const timer = setTimeout(() => child.kill(), opts.repairTimeoutMs)
		child.on('error', (e) => {
			clearTimeout(timer)
			resolve({ ok: false, stderr: `spawn pwsh failed: ${e.message}` })
		})
		child.on('close', (code) => {
			clearTimeout(timer)
			const recapLine = lastRecapLine(stdout)
			const trimmedStderr = stderr.trim()
			resolve({
				ok: isVerifiedRepair(stdout, code),
				...(recapLine === undefined ? {} : { recap: recapLine }),
				...(trimmedStderr === '' ? {} : { stderr: trimmedStderr }),
			})
		})
	})
}

/** True when p is a Windows drive root ("D:\", "D:/", "D:").
 * Used to refuse granting FullControl on a whole drive — grant only real workspaces. */
export function isDriveRoot(p: string): boolean {
	// path.normalize('D:') -> 'D:\\.' on win32; strip trailing dots/slashes, then match X:
	const norm = path
		.normalize(p)
		.replace(/[\\/]+$/, '')
		.replace(/\.+$/, '')
	return /^[A-Z]:$/i.test(norm)
}

/** Resolve the current user account name for icacls /grant. */
export function currentUserName(): string {
	return (process.env.USERNAME ?? process.env.USER ?? os.userInfo().username).trim()
}

/**
 * Fallback repair: a bare `icacls <root> /grant "<user>:(OI)(CI)F"`.
 * Used when the diagnose script is unavailable (sandbox package assets missing) or fails.
 * Refuses drive roots for safety. Does not touch inheritance policy or deny ACEs;
 * roll back with `icacls <root> /remove:g "<user>"`. Never rejects.
 */
export function grantFullControl(root: string, opts: ResolvedConfig): Promise<RepairOutcome> {
	if (isDriveRoot(root)) {
		return Promise.resolve({
			ok: false,
			stderr: 'refused: grantFullControl denied on a drive root (not a workspace)',
		})
	}
	const user = currentUserName()
	if (!user) {
		return Promise.resolve({ ok: false, stderr: 'no current user name to grant to' })
	}
	return new Promise((resolve) => {
		const child = spawn(
			'pwsh',
			[
				'-NoLogo',
				'-NoProfile',
				'-NonInteractive',
				'-Command',
				`icacls '${root.replaceAll("'", "''")}' /grant '${user.replaceAll("'", "''")}:(OI)(CI)F'`,
			],
			{ stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true },
		)
		let stdout = ''
		let stderr = ''
		child.stdout.on('data', (d: Buffer) => (stdout += d.toString()))
		child.stderr.on('data', (d: Buffer) => (stderr += d.toString()))
		const timer = setTimeout(() => child.kill(), opts.repairTimeoutMs)
		child.on('error', (e) => {
			clearTimeout(timer)
			resolve({ ok: false, stderr: `spawn pwsh failed: ${e.message}` })
		})
		child.on('close', (code) => {
			clearTimeout(timer)
			const trimmed = stderr.trim()
			resolve({
				ok: code === 0 && /Successfully processed/i.test(stdout),
				...(trimmed === '' ? {} : { stderr: trimmed }),
			})
		})
	})
}

/**
 * Combined runner: try the diagnose script first (sandbox package assets; safer — has
 * -AllowRoot bounds, backup, verify), fall back to grantFullControl (bare icacls)
 * when the script is unavailable or fails and grantFallback is on. Drive roots are
 * refused either way.
 */
export function runRepair(root: string, opts: ResolvedConfig): Promise<RepairOutcome> {
	return runRepairScript(root, opts).then((outcome) => {
		if (outcome.ok || !opts.grantFallback) {
			return outcome
		}
		return grantFullControl(root, opts)
	})
}

/**
 * A verified repair: exit 0 plus evidence in stdout. The RECAP line carries
 * no nextAction (that lives in the full REPORT summary), so accept any of:
 * a verified verification record, a FIXED>0 SUMMARY count, or the
 * verify_original_confined_operation token.
 */
export function isVerifiedRepair(stdout: string, code: number | null): boolean {
	return (
		code === 0 &&
		(VERIFY_ACTION_RE.test(stdout) ||
			/"status":"verified"/.test(stdout) ||
			/FIXED=[1-9]\d*/.test(stdout))
	)
}

function lastRecapLine(stdout: string): string | undefined {
	const lines = stdout.split(/\r?\n/)
	for (let i = lines.length - 1; i >= 0; i--) {
		const line = lines[i]
		if (line === undefined) {
			continue
		}
		if (line.startsWith('RECAP ')) {
			return line.slice('RECAP '.length).trim()
		}
	}
	return undefined
}

export interface RecoveryState {
	// One in-flight repair per root; concurrent calls share it.
	inflight: Map<string, Promise<boolean>>
	// Last successful repair timestamp per root; cools down repeat repairs.
	lastRepair: Map<string, number>
	// Last probe/decision timestamp per root; avoids re-probing every command.
	decided: Map<string, number>
	// Last capability-SID backfill timestamp per root; avoids rescanning every command.
	capabilityRepaired: Map<string, number>
	// Last background deep-scan timestamp per root (probeCooldownMs window).
	deepScanned: Map<string, number>
	// One in-flight background deep scan per root; concurrent calls share it.
	deepInFlight: Map<string, Promise<void>>
	// Last protected-DACL scan timestamp per root (probeCooldownMs window).
	protectedScanned: Map<string, number>
	// One in-flight protected-DACL scan per root; concurrent calls share it.
	protectedInFlight: Map<string, Promise<void>>
	// Last Low-label node_modules relink timestamp per root.
	relinked: Map<string, number>
	// One in-flight relink per root; concurrent calls share it.
	relinkInFlight: Map<string, Promise<void>>
}

export function makeRecoveryState(): RecoveryState {
	return {
		capabilityRepaired: new Map(),
		decided: new Map(),
		deepInFlight: new Map(),
		deepScanned: new Map(),
		inflight: new Map(),
		lastRepair: new Map(),
		protectedInFlight: new Map(),
		protectedScanned: new Map(),
		relinkInFlight: new Map(),
		relinked: new Map(),
	}
}

/**
 * Repair the ACL once per root (concurrent calls coalesce, cooldown applies).
 * Returns whether the repair verified.
 */
export function repairAcl(
	root: string,
	opts: ResolvedConfig,
	state: RecoveryState,
	runner: RepairRunner = runRepairScript,
): Promise<boolean> {
	const now = Date.now()
	const last = state.lastRepair.get(root)
	if (last !== undefined && now - last < opts.cooldownMs) {
		return Promise.resolve(false)
	}
	const existing = state.inflight.get(root)
	if (existing !== undefined) {
		return existing
	}
	const p = runner(root, opts)
		.then((outcome) => {
			if (outcome.ok) {
				state.lastRepair.set(root, Date.now())
			}
			return outcome.ok
		})
		.finally(() => state.inflight.delete(root))
	state.inflight.set(root, p)
	return p
}

/** Size probe signature; tests inject a stub. */
export type SizeProbe = (root: string, threshold: number, timeoutMs: number) => Promise<ProbeResult>
/** Label probe signature; tests inject a stub. Returns null when unknown. */
export type LabelProbe = (root: string) => boolean | null

/** Injectable collaborators for the workspace decision / command retry paths. */
export interface ApplyDeps {
	runner?: RepairRunner
	probe?: SizeProbe
	labelProbe?: LabelProbe
	/** Background full-tree capability back-fill; tests stub this to avoid
	 * real icacls /T spawns. Defaults to repairCapabilityTreeDeep. */
	deepRunner?: (root: string, opts: { timeoutMs?: number }) => Promise<CapabilityRepairOutcome>
	/** Background full-tree protected-DACL back-fill; tests stub this to avoid
	 * real PowerShell walks. Defaults to repairProtectedDaclTreeDeep. */
	protectedRunner?: (root: string, opts: { timeoutMs?: number }) => Promise<ProtectedDaclOutcome>
	/** Shallow (root children only) protected-DACL back-fill on the command
	 * path; tests stub this. Defaults to repairProtectedDaclTree(recurse:false). */
	protectedShallowRunner?: (
		root: string,
		opts: { timeoutMs?: number; sid?: string },
	) => Promise<ProtectedDaclOutcome>
	/** Shallow capability back-fill on the command path; tests stub this.
	 * Defaults to repairCapabilityTree. */
	capabilityRepairer?: (
		root: string,
		opts: { timeoutMs?: number },
	) => Promise<CapabilityRepairOutcome> | CapabilityRepairOutcome
	/** Low-label node_modules relink; tests stub this. Defaults to relinkNodeModules. */
	relinker?: (root: string, opts?: {}) => Promise<LowLabelOutcome>
	/** Background store repair; tests stub this. Defaults to repairStore. */
	storeRepairer?: (opts?: {}) => Promise<LowLabelOutcome>
	/** Workspace capability SID reader; tests stub this. Empty string means the
	 * sandbox seam has not granted this workspace yet. Defaults to the in-process
	 * SDDL reader from protected-dacl-repair. */
	capabilitySid?: (root: string) => string
}

/**
 * Decide once per workspace (cached for probeCooldownMs): a strict environment
 * (Low label already present) needs nothing; a degraded large workspace gets a
 * proactive persistent ACL repair so it does not pay the full-tree DACL
 * propagation on every restart. Failures never throw — the FFI patch carries
 * the command either way.
 *
 * This runs BEFORE the command, i.e. before the sandbox seam materializes the
 * workspace capability grant: the grant-dependent passes (capability / deep /
 * protected-DACL back-fill) cannot see a capability SID here and therefore run
 * from the post-command hook instead ({@link runPostCommandPasses}).
 */
export async function decideWorkspace(
	root: string,
	opts: ResolvedConfig,
	state: RecoveryState,
	hooks: ApplyDeps = {},
): Promise<void> {
	const probe = hooks.probe ?? probeWorkspaceSize
	const labelProbe = hooks.labelProbe ?? (() => null)
	const runner = hooks.runner ?? runRepairScript
	const now = Date.now()
	const last = state.decided.get(root)
	if (last !== undefined && now - last < opts.probeCooldownMs) {
		return
	}

	// Background passes that do NOT need the workspace capability grant: the
	// Low-label relink repairs node_modules before the command runs so the
	// command itself sees clean inodes.
	scheduleRelink(root, opts, state, hooks, now)

	let label: boolean | null = null
	try {
		label = labelProbe(root)
	} catch {
		label = null
	}
	if (label === true) {
		// Strict environment: grantWrite succeeds with the label, skip stays hot.
		state.decided.set(root, now)
		return
	}

	if (await isLargeWorkspace(probe, root, opts)) {
		// Persistent repair (user FullControl ACE) turns the workspace strict, so
		// later restarts skip the full-tree propagation. Best-effort: a failed
		// repair leaves the FFI patch to carry the degraded path.
		await repairAcl(root, opts, state, runner)
	}
	state.decided.set(root, Date.now())
}

/** Size probe wrapped so a throwing/failing probe reads as "small" (skip). */
async function isLargeWorkspace(
	probe: SizeProbe,
	root: string,
	opts: ResolvedConfig,
): Promise<boolean> {
	try {
		const { large } = await probe(root, opts.objectThreshold, opts.probeTimeoutMs)
		return large
	} catch {
		return false
	}
}

/** Annotate a Win32Error with the repair summary for a persistent failure. */
export function annotateError(err: unknown, root: string, recap: string | undefined): unknown {
	if (!(err instanceof Error) || recap === undefined) {
		return err
	}
	const note = `; dsh-grantwrite-patch: ACL repair of ${root} did not help (recap: ${recap})`
	try {
		const copy = Object.assign(Object.create(Object.getPrototypeOf(err)), err)
		copy.message = `${err.message}${note}`
		return copy
	} catch {
		return err
	}
}

// ---------------------------------------------------------------------------
// FFI patch installation lives in ./patch.ts; re-exported for the host surface.

export { ensureNodeOptions, pickPreloadPath, removeNodeOptions } from './patch.ts'

/**
 * Repair the ACL then retry `run`, once per attempt. Sequential by design — each
 * retry depends on the previous failure — so this recurses instead of looping.
 * Returns the command result on success, or the last grantWrite error once the
 * attempts are exhausted. Non-grantWrite errors propagate immediately, untouched.
 */
async function repairAndRetry(
	run: () => Promise<unknown>,
	repair: () => Promise<boolean>,
	attemptsLeft: number,
	lastErr: unknown,
): Promise<{ value: unknown } | { err: unknown }> {
	const repaired = await repair()
	if (!repaired) {
		return { err: lastErr }
	}
	try {
		return { value: await run() }
	} catch (e) {
		if (!isGrantWriteError(e)) {
			throw e
		}
		if (attemptsLeft <= 1) {
			return { err: e }
		}
		return repairAndRetry(run, repair, attemptsLeft - 1, e)
	}
}

/**
 * Pick the shell call to wrap: native hosts (dsh-pwsh-local/-sandbox,
 * dsh-bash-local/-sandbox) expose execute() and provisioning failures reject
 * it; older compositions may expose a run() convenience instead.
 */
function shellMethodName(shell: NonNullable<CtxLike['shell']>): 'execute' | 'run' | undefined {
	if (typeof shell.execute === 'function') {
		return 'execute'
	}
	if (typeof shell.run === 'function') {
		return 'run'
	}
	return undefined
}

export function apply(ctx: CtxLike, config: RepairConfig = {}, deps: ApplyDeps = {}): void {
	const { shell } = ctx
	if (!shell) {
		return
	}
	const method = shellMethodName(shell)
	if (method === undefined) {
		return
	}
	const opts = resolveConfig(config)
	publishIntegrity(opts)
	if (!opts.enable) {
		return
	}
	// Background store repair (once per plugin start): reverse-map labeled
	// native binaries in the pnpm store and swap their inodes so future
	// installs link clean files. Fire-and-forget; must never block startup.
	scheduleStoreRepair(opts, deps)
	const orig = (shell[method] as (spec: ShellSpec) => Promise<unknown>).bind(shell)
	const state = makeRecoveryState()
	const runner = deps.runner ?? runRepair
	const probe = deps.probe ?? probeWorkspaceSize
	const labelProbe =
		deps.labelProbe ??
		((root: string) =>
			process.platform === 'win32'
				? (loadPreload()?.workspaceHasLowLabel(root) ?? null)
				: null)

	if (opts.mode !== 'repair' && process.platform === 'win32') {
		installPatch()
		// Reclaim the plugin's own stale scratch copies (workspace `.dsh-tmp`
		// first, %TEMP% fallback). Bounded, silent, and skipped while
		// NODE_OPTIONS still references a copy.
		try {
			sweepStaleTempArtifacts()
		} catch {
			/* best-effort: cleanup never blocks startup */
		}
	}

	shell[method] = wrapShell(orig, {
		collaborators: { ...deps, labelProbe, probe, runner },
		opts,
		runner,
		state,
	})
}

/** Config + per-root state + runner + injectable passes shared by the wrapped command. */
interface ShellContext {
	opts: ResolvedConfig
	state: RecoveryState
	runner: RepairRunner
	/** Resolved collaborators (the injected deps with the real defaults filled in). */
	collaborators: ApplyDeps
}

/**
 * The wrapped command: pre-decide the workspace (auto mode), carry the command,
 * and run the grant-dependent back-fill passes once the seam has materialized
 * its workspace grant; on a grantWrite failure repair the ACL and retry
 * invisibly, else rethrow the original error.
 */
function wrapShell(
	orig: (spec: ShellSpec) => Promise<unknown>,
	ctx: ShellContext,
): (spec: ShellSpec) => Promise<unknown> {
	return async (spec: ShellSpec): Promise<unknown> => {
		const root = resolveRoot(spec)
		const auto = ctx.opts.mode === 'auto'
		const sandboxWrite = spec.sandboxPolicy?.mode === 'workspace-write'
		// Child preload is scoped to the commands that can actually hit the
		// sandbox grant (workspace-write). Read-only / danger-full-access runs
		// spawn no ACL seam, and leaving --require in the environment would
		// inject the patch into every later node child (hooks, builds).
		if (process.platform === 'win32') {
			if (sandboxWrite) {
				ensureNodeOptions()
			} else {
				removeNodeOptions()
			}
		}
		try {
			if (auto && root !== undefined) {
				// Shallow back-fill first: the first command of a workspace has no
				// capability ACE on its root yet, and the seam writes it only inside
				// orig(spec) — the deterministic SID closes that gap.
				await runPreCommandPasses(root, ctx.opts, ctx.state, ctx.collaborators, {
					at: Date.now(),
					sandboxWrite,
				})
				await decideWorkspace(root, ctx.opts, ctx.state, ctx.collaborators)
			}
			try {
				return await orig(spec)
			} catch (e) {
				return await recoverFromGrantWrite(orig, spec, e, ctx)
			}
		} finally {
			// Post-command: the seam has now written the workspace capability grant
			// (even across the repair+retry path), so the grant-dependent passes can
			// see the capability SID they must back-fill. Fire-and-forget.
			if (auto && root !== undefined) {
				runPostCommandPasses(root, ctx.opts, ctx.state, ctx.collaborators)
			}
		}
	}
}

/**
 * Error path: repair and retry once the grantWrite failure is recognised.
 * Non-grantWrite errors (and an unresolvable root) propagate untouched.
 */
async function recoverFromGrantWrite(
	orig: (spec: ShellSpec) => Promise<unknown>,
	spec: ShellSpec,
	e: unknown,
	ctx: ShellContext,
): Promise<unknown> {
	if (!isGrantWriteError(e)) {
		throw e
	}
	const root = resolveRoot(spec)
	if (root === undefined) {
		throw e
	}

	const maxRetries = Math.max(0, Math.min(3, ctx.opts.maxRetries))
	const outcome =
		maxRetries > 0
			? await repairAndRetry(
					() => orig(spec),
					() => repairAcl(root, ctx.opts, ctx.state, ctx.runner),
					maxRetries,
					e,
				)
			: { err: e }
	if ('value' in outcome) {
		return outcome.value
	}
	// Persistent grantWrite failure: report it, optionally annotated.
	if (ctx.opts.appendDiagnostics) {
		const recap = ctx.state.lastRepair.has(root)
			? 'repaired but retry still fails'
			: 'repair not verified'
		throw annotateError(outcome.err, root, recap)
	}
	throw outcome.err
}
