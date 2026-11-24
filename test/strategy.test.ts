import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import os from 'node:os'
import path, { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
	decideWorkspace,
	ensureNodeOptions,
	makeRecoveryState,
	pickPreloadPath,
	removeNodeOptions,
	resolveConfig,
	resolveSandboxScript,
} from '../src/index.ts'
import { runPostCommandPasses, runPreCommandPasses } from '../src/background.ts'
import { SCRATCH_ROOT } from './scratch.ts'

function wait(ms: number): Promise<void> {
	return new Promise((r) => setTimeout(r, ms))
}

/** Stub the background deep scan: no real icacls /T spawns in tests. */
const deepStub = async () => ({ fixed: [], skipped: 0 })

test('resolveConfig defaults: mode auto, threshold 20000, probe windows', () => {
	const opts = resolveConfig({})
	assert.equal(opts.mode, 'auto')
	assert.equal(opts.objectThreshold, 20000)
	assert.equal(opts.probeTimeoutMs, 10000)
	assert.equal(opts.probeCooldownMs, 3600000)
	const over = resolveConfig({
		mode: 'patch',
		objectThreshold: 1000,
		probeCooldownMs: 7,
		probeTimeoutMs: 5,
	})
	assert.equal(over.mode, 'patch')
	assert.equal(over.objectThreshold, 1000)
	assert.equal(over.probeTimeoutMs, 5)
	assert.equal(over.probeCooldownMs, 7)
})

test('decideWorkspace: Low-label relink fires for workspaces with node_modules, then cools down', async () => {
	const dir = mkdtempSync(join(SCRATCH_ROOT, 'dsh-rl-'))
	try {
		mkdirSync(join(dir, 'node_modules'), { recursive: true })
		writeFileSync(join(dir, 'node_modules', 'x.dll'), 'x')
		const opts = resolveConfig({ probeCooldownMs: 60000, relinkCooldownMs: 60000 })
		const state = makeRecoveryState()
		let relinks = 0
		const base = {
			deepRunner: deepStub,
			labelProbe: () => false,
			probe: async () => ({ large: false, objects: 1 }),
			relinker: async () => {
				relinks += 1
				return { fixed: [], skipped: 0 }
			},
			runner: async () => ({ ok: true }),
		}
		await decideWorkspace(dir, opts, state, base)
		await wait(10)
		assert.equal(relinks, 1)
		// Cooldown suppresses a second relink within the window.
		await decideWorkspace(dir, opts, state, base)
		await wait(10)
		assert.equal(relinks, 1)
		// Expired cooldown -> relink again.
		const opts2 = resolveConfig({ probeCooldownMs: 60000, relinkCooldownMs: 5 })
		const state2 = makeRecoveryState()
		await decideWorkspace(dir, opts2, state2, base)
		await wait(10)
		assert.equal(relinks, 2)
		// lowLabelRepair off -> never fires.
		const opts3 = resolveConfig({ lowLabelRepair: false, probeCooldownMs: 60000 })
		await decideWorkspace(dir, opts3, makeRecoveryState(), base)
		await wait(10)
		assert.equal(relinks, 2)
	} finally {
		rmSync(dir, { force: true, recursive: true })
	}
})

test('decideWorkspace: relink never fires without node_modules', async () => {
	const opts = resolveConfig({})
	const state = makeRecoveryState()
	let relinks = 0
	await decideWorkspace('R', opts, state, {
		deepRunner: deepStub,
		labelProbe: () => false,
		probe: async () => ({ large: false, objects: 1 }),
		relinker: async () => {
			relinks += 1
			return { fixed: [], skipped: 0 }
		},
		runner: async () => ({ ok: true }),
	})
	await wait(10)
	assert.equal(relinks, 0)
})

test('decideWorkspace: strict label -> no probe, no repair', async () => {
	const opts = resolveConfig({ probeCooldownMs: 60000 })
	const state = makeRecoveryState()
	let probes = 0
	let repairs = 0
	await decideWorkspace('R', opts, state, {
		deepRunner: deepStub,
		labelProbe: () => true,
		probe: async () => {
			probes += 1
			return { large: true, objects: opts.objectThreshold }
		},
		runner: async () => {
			repairs += 1
			return { ok: true }
		},
	})
	assert.equal(probes, 0)
	assert.equal(repairs, 0)
})

test('decideWorkspace: degraded large workspace -> proactive repair, cached', async () => {
	const opts = resolveConfig({ probeCooldownMs: 60000 })
	const state = makeRecoveryState()
	let probes = 0
	let repairs = 0
	const runner = async () => {
		repairs += 1
		return { ok: true }
	}
	const probe = async () => {
		probes += 1
		return { large: true, objects: opts.objectThreshold }
	}

	await decideWorkspace('R', opts, state, { deepRunner: deepStub, labelProbe: () => false, probe, runner })
	assert.equal(probes, 1)
	assert.equal(repairs, 1)

	// Within cooldown: no second probe, no second repair.
	await decideWorkspace('R', opts, state, { deepRunner: deepStub, labelProbe: () => false, probe, runner })
	assert.equal(probes, 1)
	assert.equal(repairs, 1)

	// Different root is not cached.
	await decideWorkspace('R2', opts, state, { deepRunner: deepStub, labelProbe: () => false, probe, runner })
	assert.equal(probes, 2)
	assert.equal(repairs, 2)
})

test('decideWorkspace: small workspace -> no repair', async () => {
	const opts = resolveConfig({})
	const state = makeRecoveryState()
	let repairs = 0
	await decideWorkspace('R', opts, state, {
		deepRunner: deepStub,
		labelProbe: () => false,
		probe: async () => ({ large: false, objects: 3 }),
		runner: async () => {
			repairs += 1
			return { ok: true }
		},
	})
	assert.equal(repairs, 0)
})

test('decideWorkspace: failing probe/repair never throws', async () => {
	const opts = resolveConfig({})
	const state = makeRecoveryState()
	await decideWorkspace('R', opts, state, {
		deepRunner: async () => {
			throw new Error('deep boom')
		},
		labelProbe: () => {
			throw new Error('label boom')
		},
		probe: async () => {
			throw new Error('probe boom')
		},
		runner: async () => {
			throw new Error('repair boom')
		},
	})
	assert.ok(true) // reached: nothing propagated
})

test('decideWorkspace: cooldown expiry re-decides', async () => {
	const opts = resolveConfig({ probeCooldownMs: 5 })
	const state = makeRecoveryState()
	let probes = 0
	let repairs = 0
	const probe = async () => {
		probes += 1
		return { large: false, objects: 1 }
	}
	const runner = async () => {
		repairs += 1
		return { ok: true }
	}
	await decideWorkspace('R', opts, state, { deepRunner: deepStub, labelProbe: () => false, probe, runner })
	await wait(10)
	await decideWorkspace('R', opts, state, { deepRunner: deepStub, labelProbe: () => false, probe, runner })
	assert.equal(probes, 2)
	assert.equal(repairs, 0)
})

test('decideWorkspace: never schedules grant-dependent passes before the command', async () => {
	const opts = resolveConfig({ probeCooldownMs: 60000 })
	const state = makeRecoveryState()
	let deepCalls = 0
	const deepRunner = async () => {
		deepCalls += 1
		return { fixed: [], skipped: 0 }
	}
	await decideWorkspace('R', opts, state, {
		deepRunner,
		labelProbe: () => false,
		probe: async () => ({ large: false, objects: 1 }),
		runner: async () => ({ ok: true }),
	})
	await wait(20)
	// The seam has not granted the workspace yet: decideWorkspace must not run
	// the back-fill that needs the capability SID.
	assert.equal(deepCalls, 0)
})

test('deriveWorkspaceWriteSid: deterministic, canonical, official shape', async () => {
	const { deriveWorkspaceWriteSid } = await import('../src/protected-dacl-repair.ts')
	const dir = mkdtempSync(join(SCRATCH_ROOT, 'dsh-sid-'))
	try {
		const sid = deriveWorkspaceWriteSid(dir)
		assert.match(sid, /^S-1-4-\d+-\d+$/)
		// Same directory, spelled with a trailing separator -> same SID.
		assert.equal(deriveWorkspaceWriteSid(`${dir}\\`), sid)
		assert.equal(deriveWorkspaceWriteSid(dir.toUpperCase()), sid)
		// Different directory -> different SID.
		assert.notEqual(deriveWorkspaceWriteSid(SCRATCH_ROOT), sid)
		// Matches the official derivation when the host package is resolvable.
		const { defaultHostBases, resolveHostModule } = await import('../src/host-resolve.ts')
		const official = resolveHostModule('@deepseek-ai/dsh-sandbox-windows-acl', defaultHostBases())
		if (official !== undefined) {
			const mod = (await import(official)) as { workspaceWriteSid?: (p: string) => string }
			if (typeof mod.workspaceWriteSid === 'function') {
				assert.equal(sid, mod.workspaceWriteSid(realpathSync.native(dir)))
			}
		}
	} finally {
		rmSync(dir, { force: true, recursive: true })
	}
})

test('runPreCommandPasses: derives the SID before the first grant, repairs, then cools down', async () => {
	const opts = resolveConfig({ probeCooldownMs: 60000 })
	const state = makeRecoveryState()
	let capabilityCalls = 0
	let protectedCalls: (string | undefined)[] = []
	const hooks = {
		capabilityRepairer: () => {
			capabilityCalls += 1
			return { fixed: [], skipped: 0 }
		},
		capabilitySid: () => '',
		protectedShallowRunner: async (_root: string, passOpts: { sid?: string }) => {
			protectedCalls.push(passOpts.sid)
			return { errors: [], fixed: [], seen: 0 }
		},
	}
	// Read-only / ungranted: nothing to do without a workspace-write spec.
	await runPreCommandPasses('R', opts, state, hooks, { at: Date.now(), sandboxWrite: false })
	assert.equal(capabilityCalls, 0)
	assert.equal(protectedCalls.length, 0)
	// workspace-write spec: the derived SID stands in for the missing grant.
	await runPreCommandPasses('R', opts, state, hooks, { at: Date.now(), sandboxWrite: true })
	assert.equal(capabilityCalls, 1)
	assert.equal(protectedCalls.length, 1)
	assert.match(protectedCalls[0] ?? '', /^S-1-4-\d+-\d+$/)
	// Cooldown: a second command in the window does no extra work.
	await runPreCommandPasses('R', opts, state, hooks, { at: Date.now(), sandboxWrite: true })
	assert.equal(capabilityCalls, 1)
	// Once the seam has granted the workspace, the root's own SID wins.
	const grantedState = makeRecoveryState()
	const grantedSids: string[] = []
	await runPreCommandPasses(
		'R',
		opts,
		grantedState,
		{
			...hooks,
			capabilitySid: () => 'S-1-4-7-8',
			protectedShallowRunner: async (_root: string, passOpts: { sid?: string }) => {
				grantedSids.push(passOpts.sid ?? '')
				return { errors: [], fixed: [], seen: 0 }
			},
		},
		{ at: Date.now(), sandboxWrite: true },
	)
	assert.deepEqual(grantedSids, ['S-1-4-7-8'])
})

test('runPostCommandPasses: skips while the workspace has no capability grant, then runs once', async () => {
	const opts = resolveConfig({ probeCooldownMs: 60000 })
	const state = makeRecoveryState()
	let deepCalls = 0
	let protectedCalls = 0
	let sid = ''
	const hooks = {
		capabilitySid: () => sid,
		deepRunner: async () => {
			deepCalls += 1
			return { fixed: [], skipped: 0 }
		},
		protectedRunner: async () => {
			protectedCalls += 1
			return { errors: [], fixed: [], seen: 0 }
		},
	}
	// Before the command: no grant -> nothing to back-fill, no cooldown burned.
	runPostCommandPasses('R', opts, state, hooks)
	await wait(20)
	assert.equal(deepCalls, 0)
	assert.equal(protectedCalls, 0)
	// After the command: the grant exists -> both passes fire once.
	sid = 'S-1-4-1-2'
	runPostCommandPasses('R', opts, state, hooks)
	await wait(20)
	assert.equal(deepCalls, 1)
	assert.equal(protectedCalls, 1)
	// Inside the cooldown: no repeat.
	runPostCommandPasses('R', opts, state, hooks)
	await wait(20)
	assert.equal(deepCalls, 1)
	assert.equal(protectedCalls, 1)
	// deepScan/protectedDaclScan off: never scheduled.
	const offOpts = resolveConfig({ deepScan: false, protectedDaclScan: false })
	runPostCommandPasses('R2', offOpts, makeRecoveryState(), { ...hooks, capabilitySid: () => 'S-1-4-1-2' })
	await wait(20)
	assert.equal(deepCalls, 1)
	assert.equal(protectedCalls, 1)
})

test('pickPreloadPath returns a preload path; build ships preload.cjs next to index.js', () => {
	const p = pickPreloadPath()
	assert.match(p, /preload\.cjs$/)
	const shipped = fileURLToPath(new URL('../lib/preload.cjs', import.meta.url))
	assert.ok(existsSync(shipped))
})

test('ensureNodeOptions injects exactly once', () => {
	const before = process.env.NODE_OPTIONS ?? ''
	try {
		ensureNodeOptions()
		ensureNodeOptions()
		const after = process.env.NODE_OPTIONS ?? ''
		const arg = `--require=${pickPreloadPath()}`
		const hits = after.split(/\s+/).filter((s) => s === arg).length
		assert.equal(hits, 1)
	} finally {
		process.env.NODE_OPTIONS = before
	}
})

test("removeNodeOptions drops only this plugin's own require", () => {
	const before = process.env.NODE_OPTIONS ?? ''
	try {
		process.env.NODE_OPTIONS = '--max-old-space-size=2048'
		ensureNodeOptions()
		assert.ok((process.env.NODE_OPTIONS ?? '').includes('--require='))
		removeNodeOptions()
		assert.equal(process.env.NODE_OPTIONS, '--max-old-space-size=2048')
		removeNodeOptions()
		assert.equal(process.env.NODE_OPTIONS, '--max-old-space-size=2048')
		process.env.NODE_OPTIONS = ''
		ensureNodeOptions()
		removeNodeOptions()
		assert.equal(process.env.NODE_OPTIONS, undefined)
	} finally {
		process.env.NODE_OPTIONS = before
	}
})

test('preload.cjs loads as CJS with expected exports', () => {
	const req = createRequire(import.meta.url)
	const preload = req('../lib/preload.cjs')
	for (const fn of [
		'install',
		'clearDegradedState',
		'isDegraded',
		'workspaceHasLowLabel',
		'markDegraded',
		'stateFilePaths',
		'workspaceFromArgv',
	]) {
		assert.equal(typeof preload[fn], 'function', fn)
	}
	// Marker: state paths anchored at the Harness home (not tmpdir).
	const primary = preload.stateFilePaths()[0]
	assert.ok(primary.endsWith('degraded.state'))
	assert.ok(
		primary.includes('grantwrite-patch'),
		'primary state path must live under grantwrite-patch',
	)
	assert.ok(!primary.startsWith(os.tmpdir()), 'primary state path must not be under tmpdir')
})

test('resolveSandboxScript resolves from sandbox package assets (fake pkg)', () => {
	const tmp = mkdtempSync(path.join(SCRATCH_ROOT, 'dsh-grw-pkg-'))
	try {
		const pkgRoot = path.join(tmp, 'node_modules', '@deepseek-ai', 'dsh-sandbox-windows-acl')
		const scriptDir = path.join(pkgRoot, 'assets', 'diagnose-windows-sandbox-acl', 'scripts')
		mkdirSync(path.join(pkgRoot, 'lib'), { recursive: true })
		mkdirSync(scriptDir, { recursive: true })
		writeFileSync(path.join(pkgRoot, 'lib', 'index.js'), 'export {}')
		writeFileSync(
			path.join(pkgRoot, 'package.json'),
			JSON.stringify({ main: 'lib/index.js', name: '@deepseek-ai/dsh-sandbox-windows-acl' }),
		)
		const ps1 = path.join(scriptDir, 'diagnose-windows-sandbox-acl.ps1')
		writeFileSync(ps1, '# dummy\n')
		const resolved = resolveSandboxScript([tmp])
		assert.ok(resolved, 'expected the fake package assets script')
		assert.equal(resolved, ps1)
	} finally {
		rmSync(tmp, { force: true, recursive: true })
	}
})

test('resolveSandboxScript returns null without the sandbox package', () => {
	const tmp = mkdtempSync(path.join(SCRATCH_ROOT, 'dsh-grw-nopkg-'))
	try {
		assert.equal(resolveSandboxScript([tmp]), null)
	} finally {
		rmSync(tmp, { force: true, recursive: true })
	}
})

