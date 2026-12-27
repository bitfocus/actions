// Decides which Windows PE files in a built Companion module package may be signed with the Bitfocus key.
//
// A file is approved only when it is byte-identical to a file in a published npm tarball, that version has
// verified npm provenance, and it has been public for long enough. See README.md for the full policy.
//
// The package is untrusted data. Nothing in it is ever executed or imported, it is only read and hashed.
//
// Exit codes: 0 done (in enforce mode: nothing refused), 1 package refused or bad input, 2 infrastructure error.

import { createHash } from 'node:crypto'
import { appendFileSync, closeSync, existsSync, lstatSync, openSync, readdirSync, readFileSync, readSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { gunzipSync } from 'node:zlib'
import { createVerifier, TUFError } from 'sigstore'

const REGISTRY = 'https://registry.npmjs.org'
const SLSA_PROVENANCE = 'https://slsa.dev/provenance/v1'
const ALLOWED_OIDC_ISSUERS = new Set(['https://token.actions.githubusercontent.com', 'https://gitlab.com'])
const DEFAULT_MIN_AGE_DAYS = 3
const MAX_FILES = 64
const MAX_TOTAL_BYTES = 64 * 1024 * 1024
const MAX_TARBALL_BYTES = 512 * 1024 * 1024
const FETCH_ATTEMPTS = 3
const FETCH_TIMEOUT_MS = 120_000

const NPM_NAME_RE = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i
const VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/

/** A network or service failure. Never reported as a policy refusal. */
class InfraError extends Error {}
/** The package itself is malformed or unsafe to process. */
class PackageError extends Error {}

const { values: args } = parseArgs({
	options: {
		'package-dir': { type: 'string' },
		'native-packages': { type: 'string' },
		trusted: { type: 'string' },
		mode: { type: 'string', default: 'warn' },
		'module-name': { type: 'string', default: '' },
		output: { type: 'string' },
	},
})

const mode = args.mode
if (!['warn', 'sign', 'enforce'].includes(mode)) fatal(`Unknown mode '${mode}', expected warn, sign or enforce`, 1)
if (!args['package-dir']) fatal('--package-dir is required', 1)

async function main() {
	const root = findModuleRoot(args['package-dir'])
	const trusted = loadTrusted(args.trusted)
	const nativePackages = loadNativePackages(args['native-packages'])

	const peFiles = []
	walk(root, '', peFiles)
	console.log(`Found ${peFiles.length} PE file(s) in ${root}`)

	const packages = new PackageCache()
	const results = []
	for (const file of peFiles) {
		results.push(await evaluate(root, file, nativePackages, trusted, packages))
	}

	// Rule 6: limits. Exceeding them refuses signing of every file, rather than an arbitrary subset.
	const approved = results.filter((r) => r.status === 'approved')
	const totalBytes = approved.reduce((sum, r) => sum + r.size, 0)
	if (approved.length > MAX_FILES || totalBytes > MAX_TOTAL_BYTES) {
		const reason = `package has ${approved.length} signable files totalling ${(totalBytes / 1024 / 1024).toFixed(1)} MB, over the limit of ${MAX_FILES} files or ${MAX_TOTAL_BYTES / 1024 / 1024} MB`
		for (const r of approved) {
			r.status = 'failed'
			r.rule = 'limits'
			r.reason = reason
		}
	}

	const failed = results.filter((r) => r.status === 'failed')
	const refused = mode === 'enforce' ? failed.filter((r) => !isAllowedUnsigned(r, trusted)) : []

	report(results, refused)

	const toSign = results.filter((r) => r.status === 'approved')
	setOutputs(toSign)

	if (refused.length) {
		fatal(
			`Package refused: ${refused.length} Windows binar${refused.length === 1 ? 'y does' : 'ies do'} not meet the code signing policy. See the job summary for details.`,
			1,
		)
	}
}

/** Evaluate one PE file against the policy. */
async function evaluate(root, file, nativePackages, trusted, packages) {
	const base = { path: file.rel, size: file.size, sha256: file.sha256 }

	if (file.signed) return { ...base, status: 'already-signed', reason: 'already has an Authenticode signature' }

	const candidates = findCandidates(root, file.rel, nativePackages)
	if (candidates.length === 0) {
		return {
			...base,
			status: 'failed',
			rule: 'origin',
			reason: 'not inside node_modules/<package> or a prebuilds folder from a listed package',
		}
	}

	// Rule 3: shipped inside the npm tarball. The first candidate with a matching file decides.
	let match
	const mismatches = []
	for (const candidate of candidates) {
		const pkg = await packages.get(candidate.name, candidate.version)
		if (pkg.error) {
			mismatches.push(`${candidate.name}@${candidate.version}: ${pkg.error}`)
			continue
		}
		const tarHash = pkg.files.get(candidate.tarPath)
		if (tarHash === file.sha256) {
			match = { candidate, pkg }
			break
		}
		mismatches.push(
			tarHash
				? `${candidate.name}@${candidate.version}: ${candidate.tarPath} differs from the published file`
				: `${candidate.name}@${candidate.version}: ${candidate.tarPath} is not in the published tarball`,
		)
	}
	if (!match) {
		return {
			...base,
			status: 'failed',
			rule: 'tarball',
			packageNames: candidates.map((c) => c.name),
			reason: `not found in a published npm tarball (${mismatches.join('; ')})`,
		}
	}

	const { candidate, pkg } = match
	const source = `${candidate.name}@${candidate.version}`
	const withSource = { ...base, source, packageNames: [candidate.name], version: candidate.version }

	const override = findPackageRule(trusted.overrides, candidate.name, candidate.version)
	if (override) {
		return { ...withSource, status: 'approved', reason: `override: ${override.reason || 'no reason given'}` }
	}

	// Rule 4: provenance
	const provenance = await packages.provenance(pkg)
	if (!provenance.ok) return { ...withSource, status: 'failed', rule: 'provenance', reason: provenance.reason }

	// Rule 5: age
	const trustedEntry = findPackageRule(trusted.trusted, candidate.name, candidate.version)
	const minAgeDays = trustedEntry?.minAgeDays ?? trusted.minAgeDays
	const publishedAt = pkg.publishedAt
	if (!publishedAt) return { ...withSource, status: 'failed', rule: 'age', reason: 'registry has no publish time' }
	const eligibleAt = new Date(publishedAt.getTime() + minAgeDays * 24 * 60 * 60 * 1000)
	if (eligibleAt > new Date()) {
		return {
			...withSource,
			status: 'failed',
			rule: 'age',
			temporary: true,
			reason: `published ${publishedAt.toISOString()}, less than ${minAgeDays} days ago. Rebuild this release after ${eligibleAt.toISOString()} to sign it`,
		}
	}

	return { ...withSource, status: 'approved', reason: `provenance from ${provenance.repository}` }
}

/** Work out which npm package (and path inside its tarball) a file claims to come from. */
function findCandidates(root, rel, nativePackages) {
	const segments = rel.split('/')

	const nmIndex = segments.lastIndexOf('node_modules')
	if (nmIndex !== -1) {
		const scoped = segments[nmIndex + 1]?.startsWith('@')
		const nameLength = scoped ? 2 : 1
		const name = segments.slice(nmIndex + 1, nmIndex + 1 + nameLength).join('/')
		const rest = segments.slice(nmIndex + 1 + nameLength)
		if (!NPM_NAME_RE.test(name) || rest.length === 0) return []

		const pkgJsonPath = path.join(root, ...segments.slice(0, nmIndex + 1 + nameLength), 'package.json')
		const version = readJsonSafe(pkgJsonPath)?.version
		if (typeof version !== 'string' || !VERSION_RE.test(version)) return []

		return [{ name, version, tarPath: rest.join('/') }]
	}

	if (segments[0] === 'prebuilds' && segments.length > 1) {
		const rest = segments.slice(1).join('/')
		return nativePackages.map((p) => ({ name: p.name, version: p.version, tarPath: path.posix.join(p.path, rest) }))
	}

	return []
}

/** Fetches and caches npm version metadata, tarball contents and provenance */
class PackageCache {
	#packuments = new Map()
	#versions = new Map()
	#verifier

	async get(name, version) {
		const key = `${name}@${version}`
		if (!this.#versions.has(key)) this.#versions.set(key, this.#load(name, version))
		return this.#versions.get(key)
	}

	async #packument(name) {
		if (!this.#packuments.has(name)) {
			this.#packuments.set(name, fetchJson(`${REGISTRY}/${name.replace('/', '%2f')}`))
		}
		return this.#packuments.get(name)
	}

	async #load(name, version) {
		const packument = await this.#packument(name)
		const meta = packument?.versions?.[version]
		if (!meta) return { error: 'version not found in the npm registry' }

		const integrity = parseSha512Integrity(meta.dist?.integrity)
		if (!integrity) return { error: 'registry metadata has no sha512 integrity' }

		const tarballUrl = meta.dist?.tarball
		if (typeof tarballUrl !== 'string' || !tarballUrl.startsWith(`${REGISTRY}/`)) {
			return { error: `unexpected tarball url ${tarballUrl}` }
		}

		const tarball = await fetchBuffer(tarballUrl)
		if (!tarball) return { error: 'tarball not found' }
		if (!createHash('sha512').update(tarball).digest().equals(integrity)) {
			return { error: 'tarball does not match the registry integrity hash' }
		}

		let files
		try {
			files = readTarball(tarball)
		} catch (e) {
			return { error: `could not read tarball: ${e.message}` }
		}

		const time = packument.time?.[version]
		return {
			name,
			version,
			integrityHex: integrity.toString('hex'),
			files,
			publishedAt: time ? new Date(time) : undefined,
			attestationsUrl: meta.dist?.attestations?.url,
		}
	}

	async #getVerifier() {
		if (!this.#verifier) {
			this.#verifier = withRetries('fetching the Sigstore trust root', () => createVerifier())
		}
		return this.#verifier
	}

	async provenance(pkg) {
		if (!pkg.provenancePromise) pkg.provenancePromise = this.#checkProvenance(pkg)
		return pkg.provenancePromise
	}

	async #checkProvenance(pkg) {
		let url = `${REGISTRY}/-/npm/v1/attestations/${pkg.name.replace('/', '%2f')}@${pkg.version}`
		if (typeof pkg.attestationsUrl === 'string' && pkg.attestationsUrl.startsWith(`${REGISTRY}/`)) {
			url = pkg.attestationsUrl
		}
		const body = await fetchJson(url)
		const attestation = body?.attestations?.find?.((a) => a?.predicateType === SLSA_PROVENANCE)
		if (!attestation) return { ok: false, reason: 'version was published without npm provenance' }

		const verifier = await this.#getVerifier()
		let signer
		try {
			signer = verifier.verify(attestation.bundle)
		} catch (e) {
			return { ok: false, reason: `provenance attestation does not verify: ${e.message}` }
		}

		const issuer = signer.identity?.extensions?.issuer
		if (!ALLOWED_OIDC_ISSUERS.has(issuer)) {
			return { ok: false, reason: `provenance was not issued to a supported CI provider (issuer ${issuer})` }
		}

		let statement
		try {
			const envelope = attestation.bundle.dsseEnvelope
			if (envelope.payloadType !== 'application/vnd.in-toto+json') throw new Error('unexpected payload type')
			statement = JSON.parse(Buffer.from(envelope.payload, 'base64').toString('utf8'))
		} catch (e) {
			return { ok: false, reason: `provenance statement is unreadable: ${e.message}` }
		}

		if (statement.predicateType !== SLSA_PROVENANCE) {
			return { ok: false, reason: 'provenance statement has the wrong predicate type' }
		}
		const expectedSubject = `pkg:npm/${pkg.name}@${pkg.version}`
		const subjectOk = statement.subject?.some?.(
			(s) => safeDecode(s?.name) === expectedSubject && s?.digest?.sha512 === pkg.integrityHex,
		)
		if (!subjectOk) return { ok: false, reason: 'provenance is for a different package or tarball' }

		const workflow = statement.predicate?.buildDefinition?.externalParameters?.workflow
		const repository =
			workflow?.repository ??
			statement.predicate?.buildDefinition?.externalParameters?.CI_PROJECT_URL ??
			signer.identity?.subjectAlternativeName
		if (!repository) return { ok: false, reason: 'provenance does not name a source repository' }

		return { ok: true, repository: workflow?.path ? `${repository} (${workflow.path})` : repository }
	}
}

/** Recursively list PE files. Refuses the package on anything that is not a plain file or directory. */
function walk(root, rel, out) {
	const dir = path.join(root, rel)
	for (const name of readdirSync(dir).sort()) {
		const childRel = rel ? `${rel}/${name}` : name
		const full = path.join(root, childRel)
		const stat = lstatSync(full)
		if (stat.isSymbolicLink()) throw new PackageError(`${childRel} is a symlink`)
		if (stat.isDirectory()) {
			walk(root, childRel, out)
		} else if (stat.isFile()) {
			const pe = inspectPE(full)
			if (pe) out.push({ rel: childRel, size: stat.size, sha256: pe.sha256, signed: pe.signed })
		} else {
			throw new PackageError(`${childRel} is not a regular file or directory`)
		}
	}
}

/** Returns undefined when the file is not a PE file, otherwise its hash and whether it has a signature. */
function inspectPE(file) {
	const fd = openSync(file, 'r')
	let head
	try {
		head = Buffer.alloc(2)
		if (readSync(fd, head, 0, 2, 0) !== 2) return undefined
	} finally {
		closeSync(fd)
	}
	if (head[0] !== 0x4d || head[1] !== 0x5a) return undefined // MZ

	const data = readFileSync(file)
	if (data.length < 0x40 || data[0] !== 0x4d || data[1] !== 0x5a) return undefined // MZ
	const peOffset = data.readUInt32LE(0x3c)
	if (peOffset + 24 > data.length || data.readUInt32LE(peOffset) !== 0x00004550) return undefined // PE\0\0

	const optionalHeader = peOffset + 24
	if (optionalHeader + 2 > data.length) return undefined
	const magic = data.readUInt16LE(optionalHeader)
	let numberOfRvaAndSizesOffset
	if (magic === 0x10b) numberOfRvaAndSizesOffset = optionalHeader + 92
	else if (magic === 0x20b) numberOfRvaAndSizesOffset = optionalHeader + 108
	else return undefined

	let signed = false
	if (numberOfRvaAndSizesOffset + 4 <= data.length) {
		const count = data.readUInt32LE(numberOfRvaAndSizesOffset)
		// The certificate table is data directory 4
		const certDir = numberOfRvaAndSizesOffset + 4 + 4 * 8
		if (count > 4 && certDir + 8 <= data.length) {
			signed = data.readUInt32LE(certDir + 4) > 0
		}
	}

	return { sha256: createHash('sha256').update(data).digest('hex'), signed }
}

/** Read a .tgz from npm into a map of path (first component stripped) to sha256 */
function readTarball(gz) {
	const data = gunzipSync(gz, { maxOutputLength: MAX_TARBALL_BYTES })
	const files = new Map()
	let offset = 0
	let paxPath
	let longName

	while (offset + 512 <= data.length) {
		const header = data.subarray(offset, offset + 512)
		if (header.every((b) => b === 0)) break

		const size = readTarSize(header.subarray(124, 136))
		const type = String.fromCharCode(header[156])
		const bodyStart = offset + 512
		const body = data.subarray(bodyStart, bodyStart + size)
		if (body.length !== size) throw new Error('truncated tar entry')
		offset = bodyStart + Math.ceil(size / 512) * 512

		if (type === 'x') {
			paxPath = parsePaxPath(body) ?? paxPath
			continue
		}
		if (type === 'g') continue
		if (type === 'L') {
			longName = body.toString('utf8').replace(/\0.*$/s, '')
			continue
		}

		let name = readTarString(header.subarray(0, 100))
		if (header.subarray(257, 262).toString('latin1') === 'ustar') {
			const prefix = readTarString(header.subarray(345, 500))
			if (prefix) name = `${prefix}/${name}`
		}
		name = paxPath ?? longName ?? name
		paxPath = undefined
		longName = undefined

		if (type !== '0' && type !== '\0' && type !== '7') continue

		// npm strips the first path component, whatever it is called
		const parts = name.split('/').filter((p) => p !== '' && p !== '.')
		if (parts.length < 2 || parts.includes('..')) continue
		files.set(parts.slice(1).join('/'), createHash('sha256').update(body).digest('hex'))
	}

	return files
}

function readTarString(buf) {
	const end = buf.indexOf(0)
	return buf.subarray(0, end === -1 ? buf.length : end).toString('utf8')
}

function readTarSize(buf) {
	if (buf[0] & 0x80) {
		// base-256
		let value = 0
		for (let i = 1; i < buf.length; i++) value = value * 256 + buf[i]
		return value
	}
	const value = parseInt(readTarString(buf).trim() || '0', 8)
	if (!Number.isSafeInteger(value) || value < 0) throw new Error('invalid tar entry size')
	return value
}

function parsePaxPath(body) {
	let pos = 0
	let result
	while (pos < body.length) {
		const space = body.indexOf(0x20, pos)
		if (space === -1) break
		const len = parseInt(body.subarray(pos, space).toString('latin1'), 10)
		if (!len) break
		const record = body.subarray(space + 1, pos + len - 1).toString('utf8')
		const eq = record.indexOf('=')
		if (eq !== -1 && record.slice(0, eq) === 'path') result = record.slice(eq + 1)
		pos += len
	}
	return result
}

/** The tools put the module either directly in the folder, or in a single subfolder named after it */
function findModuleRoot(dir) {
	if (existsSync(path.join(dir, 'companion', 'manifest.json'))) return dir
	const subdirs = readdirSync(dir, { withFileTypes: true }).filter(
		(d) => d.isDirectory() && existsSync(path.join(dir, d.name, 'companion', 'manifest.json')),
	)
	if (subdirs.length !== 1) throw new PackageError(`could not find the module (companion/manifest.json) in ${dir}`)
	return path.join(dir, subdirs[0].name)
}

function loadTrusted(file) {
	const result = { minAgeDays: DEFAULT_MIN_AGE_DAYS, trusted: [], overrides: [], allowUnsigned: [] }
	if (!file) return result
	let json
	try {
		json = JSON.parse(readFileSync(file, 'utf8'))
	} catch (e) {
		fatal(`Could not read trusted list ${file}: ${e.message}`, 1)
	}
	if (typeof json.minAgeDays === 'number') result.minAgeDays = json.minAgeDays
	for (const key of ['trusted', 'overrides', 'allowUnsigned']) {
		if (json[key] === undefined) continue
		if (!Array.isArray(json[key])) fatal(`${file}: ${key} must be an array`, 1)
		result[key] = json[key]
	}
	return result
}

/** native-packages.json is written by the build job, so it is only a claim. The tarball hash decides. */
function loadNativePackages(file) {
	if (!file || !existsSync(file)) return []
	const json = readJsonSafe(file)
	const list = Array.isArray(json?.prebuilds) ? json.prebuilds : []
	const result = []
	for (const entry of list) {
		const prebuildsPath = typeof entry?.path === 'string' ? path.posix.normalize(entry.path) : 'prebuilds'
		if (
			typeof entry?.name !== 'string' ||
			!NPM_NAME_RE.test(entry.name) ||
			typeof entry?.version !== 'string' ||
			!VERSION_RE.test(entry.version) ||
			prebuildsPath.startsWith('/') ||
			prebuildsPath.split('/').includes('..')
		) {
			console.log(`::warning::Ignoring invalid entry in native-packages.json: ${escapeAnnotation(JSON.stringify(entry))}`)
			continue
		}
		result.push({ name: entry.name, version: entry.version, path: prebuildsPath })
	}
	return result
}

/** Find the first rule matching the package (`@scope/*` or an exact name) and version (all, if not listed) */
function findPackageRule(rules, name, version) {
	return rules.find((rule) => {
		if (typeof rule?.package !== 'string') return false
		const nameMatches = rule.package.endsWith('/*')
			? name.startsWith(rule.package.slice(0, -1))
			: rule.package === name
		if (!nameMatches) return false
		return !Array.isArray(rule.versions) || (version !== undefined && rule.versions.includes(version))
	})
}

function isAllowedUnsigned(result, trusted) {
	if (args['module-name'] && trusted.allowUnsigned.some((rule) => rule?.module === args['module-name'])) return true
	return (result.packageNames ?? []).some((name) => findPackageRule(trusted.allowUnsigned, name, result.version))
}

function report(results, refused) {
	const refusedSet = new Set(refused)
	const lines = []
	lines.push('### Windows code signing')
	lines.push('')
	if (results.length === 0) {
		lines.push('No Windows binaries found.')
	} else {
		lines.push(`Mode: \`${mode}\``)
		lines.push('')
		lines.push('| File | Source | Result |')
		lines.push('| --- | --- | --- |')
		for (const r of results) {
			let result
			if (r.status === 'approved') result = mode === 'warn' ? '✅ would be signed' : '✅ will be signed'
			else if (r.status === 'already-signed') result = '➖ already signed'
			else if (refusedSet.has(r)) result = `❌ refused (${r.rule}): ${r.reason}`
			else result = `⚠️ left unsigned (${r.rule}): ${r.reason}`
			lines.push(`| \`${mdEscape(r.path)}\` | ${r.source ? `\`${mdEscape(r.source)}\`` : ''} | ${mdEscape(result)} |`)
		}
	}
	const markdown = lines.join('\n') + '\n'

	if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown)

	for (const r of results) {
		console.log(`${r.status.padEnd(14)} ${r.path}${r.source ? ` (${r.source})` : ''}: ${r.reason}`)
		if (r.status === 'failed') {
			const level = refusedSet.has(r) ? 'error' : 'warning'
			const what = refusedSet.has(r) ? 'refused' : 'will not be signed'
			console.log(`::${level}::${escapeAnnotation(`Windows binary ${r.path} ${what} (${r.rule}): ${r.reason}`)}`)
		}
	}
}

function setOutputs(toSign) {
	const files = toSign.map((r) => ({ path: r.path, sha256: r.sha256, source: r.source }))
	if (args.output) writeFileSync(args.output, JSON.stringify({ files }, null, 2) + '\n')
	if (process.env.GITHUB_OUTPUT) {
		appendFileSync(process.env.GITHUB_OUTPUT, `has-files=${files.length > 0}\n`)
		appendFileSync(process.env.GITHUB_OUTPUT, `approved=${JSON.stringify({ files })}\n`)
	}
}

async function withRetries(what, fn) {
	let lastError
	for (let attempt = 1; attempt <= FETCH_ATTEMPTS; attempt++) {
		try {
			return await fn()
		} catch (e) {
			if (e instanceof RetryableError || e instanceof TypeError || e?.name === 'TimeoutError' || isSigstoreFetchError(e)) {
				lastError = e
				if (attempt < FETCH_ATTEMPTS) {
					const delay = 2000 * 2 ** (attempt - 1)
					console.log(`${what} failed (${e.message}), retrying in ${delay / 1000}s`)
					await new Promise((resolve) => setTimeout(resolve, delay))
				}
				continue
			}
			throw e
		}
	}
	throw new InfraError(`${what} failed after ${FETCH_ATTEMPTS} attempts: ${lastError?.message}`)
}

function isSigstoreFetchError(e) {
	// TUF errors while fetching the trust root are network failures, not verification results
	return e instanceof TUFError
}

class RetryableError extends Error {}

/** Fetch a url. Returns undefined on 404. Retries network errors, 429 and 5xx; other statuses are an InfraError. */
async function fetchOk(url, accept) {
	return withRetries(`GET ${url}`, async () => {
		const res = await fetch(url, {
			headers: { accept, 'user-agent': 'bitfocus-codesign-scan' },
			signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
		})
		if (res.status === 404) return undefined
		if (res.status === 429 || res.status >= 500) throw new RetryableError(`HTTP ${res.status}`)
		if (!res.ok) throw new InfraError(`GET ${url} returned HTTP ${res.status}`)
		return Buffer.from(await res.arrayBuffer())
	})
}

async function fetchJson(url) {
	const buf = await fetchOk(url, 'application/json')
	if (!buf) return undefined
	try {
		return JSON.parse(buf.toString('utf8'))
	} catch {
		throw new InfraError(`GET ${url} returned invalid JSON`)
	}
}

async function fetchBuffer(url) {
	return fetchOk(url, 'application/octet-stream')
}

function parseSha512Integrity(integrity) {
	if (typeof integrity !== 'string') return undefined
	for (const part of integrity.split(/\s+/)) {
		if (part.startsWith('sha512-')) return Buffer.from(part.slice(7).split('?')[0], 'base64')
	}
	return undefined
}

function readJsonSafe(file) {
	try {
		return JSON.parse(readFileSync(file, 'utf8'))
	} catch {
		return undefined
	}
}

function safeDecode(value) {
	try {
		return typeof value === 'string' ? decodeURIComponent(value) : undefined
	} catch {
		return undefined
	}
}

function mdEscape(value) {
	return String(value).replace(/[|\\`<>]/g, (c) => `\\${c}`).replace(/\r?\n/g, ' ')
}

function escapeAnnotation(value) {
	return String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')
}

function fatal(message, code) {
	console.log(`::error::${escapeAnnotation(message)}`)
	process.exit(code)
}

try {
	await main()
} catch (e) {
	if (e instanceof InfraError) {
		const msg = `Code signing scan could not complete because of a network or service failure, not because of anything in the module. Re-running the workflow should fix it. ${e.message}`
		if (mode === 'warn') {
			console.log(`::warning::${escapeAnnotation(msg)}`)
			setOutputs([])
			process.exit(0)
		}
		fatal(msg, 2)
	} else if (e instanceof PackageError) {
		if (mode === 'warn') {
			console.log(`::warning::${escapeAnnotation(`Windows code signing would refuse this package: ${e.message}`)}`)
			setOutputs([])
			process.exit(0)
		}
		fatal(`Package refused: ${e.message}`, 1)
	} else {
		throw e
	}
}
