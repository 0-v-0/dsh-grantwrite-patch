import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { normalizeIntegrity, publishIntegrity, resolveConfig } from '../src/index.ts'

const require = createRequire(import.meta.url)

/** The built preload is a gitignored artifact: the cross-process contract can
 * only be asserted after a build. */
const PRELOAD = fileURLToPath(new URL('../lib/preload.cjs', import.meta.url))

/** Point DSH_HOME at a scratch dir for one test; returns the restore function. */
function withDshHome(home: string): () => void {
	const prior = process.env.DSH_HOME
	process.env.DSH_HOME = home
	return () => {
		if (prior === undefined) {
			delete process.env.DSH_HOME
		} else {
			process.env.DSH_HOME = prior
		}
	}
}

test('resolveConfig: integrity defaults to auto and keeps a valid opt-in', () => {
	assert.equal(resolveConfig({}).integrity, 'auto')
	assert.equal(resolveConfig({ integrity: 'ambient' }).integrity, 'ambient')
	assert.equal(resolveConfig({ integrity: 'auto' }).integrity, 'auto')
})

test('normalizeIntegrity: only the exact opt-in leaves the token alone', () => {
	assert.equal(normalizeIntegrity('ambient'), 'ambient')
	for (const value of ['auto', 'high', 'medium', 'low', 'AMBIENT', ' ambient ', true, false, 1, null, undefined]) {
		assert.equal(normalizeIntegrity(value), 'auto', `expected auto for ${String(value)}`)
	}
})

test('normalizeIntegrity: a typo in the profile config cannot pick a level', () => {
	// No schema guards the patch config: a mistyped opt-in must fall back to the
	// upstream policy rather than silently inventing a level.
	assert.equal(resolveConfig({ integrity: 'high' as 'ambient' }).integrity, 'auto')
})

test('publishIntegrity: ambient opt-in writes the state file, disable resets it', () => {
	const home = mkdtempSync(path.join(os.tmpdir(), 'grantwrite-integrity-'))
	const restore = withDshHome(home)
	const stateFile = path.join(home, 'grantwrite-patch', 'integrity.state')
	try {
		publishIntegrity({ enable: true, integrity: 'ambient' })
		assert.equal(readFileSync(stateFile, 'utf8'), 'ambient')
		publishIntegrity({ enable: true, integrity: 'auto' })
		assert.equal(readFileSync(stateFile, 'utf8'), 'auto')
		// A disabled plugin republishes auto: a stale 'ambient' would outlive the
		// config that asked for it.
		publishIntegrity({ enable: false, integrity: 'ambient' })
		assert.equal(readFileSync(stateFile, 'utf8'), 'auto')
	} finally {
		restore()
		rmSync(home, { force: true, recursive: true })
	}
})

test('preload reads the published policy (built lib/preload.cjs)', { skip: !existsSync(PRELOAD) }, () => {
	const home = mkdtempSync(path.join(os.tmpdir(), 'grantwrite-integrity-'))
	const restore = withDshHome(home)
	try {
		publishIntegrity({ enable: true, integrity: 'ambient' })
		const preload = require(PRELOAD) as {
			ambientIntegrityEnabled: () => boolean
			integrityFilePaths: () => string[]
		}
		assert.equal(preload.ambientIntegrityEnabled(), true)
		assert.deepEqual(preload.integrityFilePaths(), [path.join(home, 'grantwrite-patch', 'integrity.state')])
		// Read per call, not cached at load: a long-lived child sees a republish.
		publishIntegrity({ enable: true, integrity: 'auto' })
		assert.equal(preload.ambientIntegrityEnabled(), false)
	} finally {
		restore()
		rmSync(home, { force: true, recursive: true })
	}
})
