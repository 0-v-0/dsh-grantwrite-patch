import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { SCRATCH_ROOT } from './scratch.ts'
import {
	HOST_BASES_ENV,
	defaultHostBases,
	expandHostBases,
	requireForBase,
	resolveHostDependency,
	resolveHostModule,
} from '../src/host-resolve.ts'

function makeTempDir(): string {
	return mkdtempSync(path.join(SCRATCH_ROOT, 'resolve-'))
}

/** Write a minimal package.json so Node can resolve the directory as a package. */
function writePackage(dir: string, name: string, main = 'index.js'): string {
	mkdirSync(dir, { recursive: true })
	writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ main, name }))
	const entry = path.join(dir, main)
	writeFileSync(entry, 'module.exports = {}\n')
	return entry
}

test('expandHostBases reaches the pnpm virtual-store hoist root', () => {
	const tmp = makeTempDir()
	try {
		const base = path.join(tmp, 'install', 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js')
		const expanded = expandHostBases([base])
		const hoist = path.join(tmp, 'install', 'node_modules', '.pnpm', 'node_modules')
		assert.ok(expanded.includes(hoist), `expected ${hoist} in ${expanded.length} roots`)
		// The base itself and its own node_modules stay first: local wins.
		assert.equal(expanded[0], base)
		assert.equal(
			expanded[1],
			path.join(tmp, 'install', 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'node_modules'),
		)
		// Deduplicated (ancestors overlap).
		assert.equal(new Set(expanded).size, expanded.length)
	} finally {
		rmSync(tmp, { force: true, recursive: true })
	}
})

test('resolveHostModule finds a store-only package the CLI entry cannot see', () => {
	const tmp = makeTempDir()
	try {
		// pnpm strict layout: the CLI has no dependency on koffi; koffi lives in
		// the virtual store, reachable only from the hoist root.
		writePackage(
			path.join(tmp, 'node_modules', '.pnpm', 'koffi@3.1.1', 'node_modules', 'koffi'),
			'koffi',
		)
		const cliEntry = path.join(tmp, 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js')
		mkdirSync(path.dirname(cliEntry), { recursive: true })
		writeFileSync(cliEntry, '\n')
		// The naive lookup (the bug) misses it…
		assert.throws(() => requireForBase(cliEntry).resolve('koffi'), /MODULE_NOT_FOUND|Cannot find/)
		// …the shared resolver does not.
		const resolved = resolveHostModule('koffi', [cliEntry])
		assert.ok(resolved, 'expected koffi from the pnpm store')
		assert.ok(resolved.includes(path.join('.pnpm', 'koffi@3.1.1')), resolved)
	} finally {
		rmSync(tmp, { force: true, recursive: true })
	}
})

test('resolveHostModule returns undefined for a package that is not installed', () => {
	const tmp = makeTempDir()
	try {
		assert.equal(resolveHostModule('@deepseek-ai/definitely-missing-pkg', [tmp]), undefined)
	} finally {
		rmSync(tmp, { force: true, recursive: true })
	}
})

test('resolveHostDependency reads a dependency from its owner package', () => {
	const tmp = makeTempDir()
	try {
		const owner = writePackage(
			path.join(tmp, 'node_modules', '.pnpm', '@deepseek-ai+dsh-win32-proc_x', 'node_modules', '@deepseek-ai', 'dsh-win32-process'),
			'@deepseek-ai/dsh-win32-process',
		)
		writePackage(
			path.join(tmp, 'node_modules', '.pnpm', '@deepseek-ai+dsh-win32-proc_x', 'node_modules', 'koffi'),
			'koffi',
		)
		const resolved = resolveHostDependency('koffi', owner)
		assert.ok(resolved, 'expected the sibling copy of koffi')
		assert.ok(resolved.includes('koffi'), resolved)
	} finally {
		rmSync(tmp, { force: true, recursive: true })
	}
})

test('defaultHostBases includes the env override and the entry', () => {
	const previous = process.env[HOST_BASES_ENV]
	try {
		process.env[HOST_BASES_ENV] = process.platform === 'win32' ? 'C:\\custom\\a;C:\\custom\\b' : '/custom/a:/custom/b'
		const bases = defaultHostBases()
		assert.ok(bases.includes(process.argv[1] ?? ''), 'entry missing')
		assert.ok(bases.includes('C:\\custom\\a') || bases.includes('/custom/a'))
		assert.ok(bases.includes('C:\\custom\\b') || bases.includes('/custom/b'))
	} finally {
		if (previous === undefined) {
			delete process.env[HOST_BASES_ENV]
		} else {
			process.env[HOST_BASES_ENV] = previous
		}
	}
})
