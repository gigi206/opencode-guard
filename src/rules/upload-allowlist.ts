// `uploadAllowlist` option: the HTTP upload destinations the `upload` rule does not ask about.
// An entry is an `http`/`https` URL whose path may hold wildcards; scheme, host and port are compared
// exactly after both sides went through the URL parser. Nothing here compares URLs as substrings.
//
// The allowlist is a deliberate trust decision of the administrator: it checks the literal http(s)
// URLs the command TEXT holds, and nothing else. It is NOT a guarantee that the call contacts only
// the destination the command names — what the shell expands, what curl's options, a config file or
// the server's environment add, is not read here. The limit is documented (docs/rules.md#upload-allowlist).

/** Longest entry accepted (bounds the compiled path tokens). */
const MAX_ENTRY_CHARS = 2000

/**
 * One compiled token of the entry's path: a run of literal characters, `*` (within one segment) or
 * `**` (across segments). `star` is true for `**`, false for `*`.
 */
export type PathToken = { readonly literal: string } | { readonly star: boolean }

/** One compiled `uploadAllowlist` entry. */
export interface UploadTarget {
  /** The entry as written, trimmed: for the log and the settings, never for matching. */
  readonly source: string
  /** Scheme without the colon, lowercase (`http`, `https`). */
  readonly scheme: string
  /** Hostname, lowercase, IPv6 in brackets (what `URL.hostname` gives). */
  readonly host: string
  /** Port as `URL.port`: empty for the scheme's default, so a default port matches either way. */
  readonly port: string
  /** The entry's path as match tokens; case-sensitive, as a path is. */
  readonly path: readonly PathToken[]
}

export type UploadEntryParse = { readonly ok: true; readonly target: UploadTarget } | { readonly ok: false; readonly reason: string }

/** Compile the entry's path: `**` a token crossing segments, `*` one staying within, every other character literal. */
function compilePath(path: string): readonly PathToken[] {
  const tokens: PathToken[] = []
  let literal = ""
  const flush = () => {
    if (literal) tokens.push({ literal })
    literal = ""
  }
  for (let i = 0; i < path.length; i++) {
    const char = path[i]!
    if (char === "*") {
      flush()
      if (path[i + 1] === "*") {
        tokens.push({ star: true })
        i++
      } else tokens.push({ star: false })
    } else literal += char
  }
  flush()
  return tokens
}

/**
 * Does the pathname match the entry's tokens — `*` within one segment, `**` across — with the same
 * semantics the compiled pattern had? An iterative dynamic program over tokens × positions: every
 * cell decides in O(1) — a literal consumes its run, a `*` zero or one further NON-`/` character, a
 * `**` zero or one further character — so the whole match runs in |tokens| × |pathname| steps with
 * |pathname| of memory: polynomial and bounded, and COMPLETE for mixed wildcards, where backtracking
 * to the last star alone misses matches (an earlier `**` may have to consume more before a `*` can
 * work: a pattern of `**`, x, `*`, z matches /a/x/b/x/c/z with `**` taking a/x/b). Matching runs
 * synchronously in the shell check, so an agent-controlled URL must not stall the server.
 */
function pathMatches(tokens: readonly PathToken[], pathname: string): boolean {
  const n = pathname.length
  let prev = new Uint8Array(n + 1) // the row of tokens processed so far
  let curr = new Uint8Array(n + 1)
  prev[0] = 1 // no token consumes nothing of nothing… every prefix of zero tokens matches only the empty path
  for (const token of tokens) {
    curr.fill(0)
    if ("literal" in token) {
      const len = token.literal.length
      for (let j = len; j <= n; j++) curr[j] = prev[j - len] === 1 && pathname.startsWith(token.literal, j - len) ? 1 : 0
    } else if (token.star) {
      curr[0] = prev[0]
      for (let j = 1; j <= n; j++) curr[j] = prev[j] === 1 || curr[j - 1] === 1 ? 1 : 0 // `**`: any run, `/` included
    } else {
      curr[0] = prev[0]
      for (let j = 1; j <= n; j++) curr[j] = prev[j] === 1 || (curr[j - 1] === 1 && pathname[j - 1] !== "/") ? 1 : 0 // `*`: a run within one segment
    }
    const swap = prev
    prev = curr
    curr = swap
  }
  return prev[n] === 1
}

/**
 * One `uploadAllowlist` entry: an `http` or `https` URL without credentials, query or fragment,
 * wildcards only in its path. The reason never quotes the entry (an entry may name a private host).
 */
export function parseUploadEntry(value: unknown): UploadEntryParse {
  if (typeof value !== "string") return { ok: false, reason: "a URL string is expected" }
  const entry = value.trim()
  if (!entry) return { ok: false, reason: "empty" }
  if (entry.length > MAX_ENTRY_CHARS) return { ok: false, reason: `longer than ${MAX_ENTRY_CHARS} characters` }
  if (/\s/.test(entry)) return { ok: false, reason: "it contains whitespace" }
  // The parser folds a backslash into a slash (collapsing dot segments over it): such an entry means another destination than written.
  if (entry.includes("\\")) return { ok: false, reason: "it contains a backslash" }
  let url: URL
  try {
    url = new URL(entry)
  } catch {
    return { ok: false, reason: "it is not a valid URL" }
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return { ok: false, reason: "only http and https are accepted" }
  if (url.username || url.password) return { ok: false, reason: "credentials in the URL are not accepted" }
  if (url.search || url.hash) return { ok: false, reason: "a query or fragment is not accepted: only the destination counts" }
  const authority = authorityOf(entry)
  if (authority !== undefined && authority.includes("*")) return { ok: false, reason: "wildcards are accepted in the path only, not in the host or port" }
  if (authority !== undefined && authority.includes("%")) return { ok: false, reason: "the host contains a percent-encoded character" }
  return { ok: true, target: { source: entry, scheme: url.protocol.slice(0, -1), host: url.hostname, port: url.port, path: compilePath(url.pathname) } }
}

/** The entry as written up to its first path character (what follows the authority). */
function authorityOf(entry: string): string | undefined {
  const start = entry.indexOf("://")
  if (start < 0) return undefined
  const rest = entry.slice(start + 3)
  const end = rest.search(/[/\\?#]/)
  return end < 0 ? rest : rest.slice(0, end)
}

/** Compile validated entries (the ones `parseUploadEntry` accepted); an entry refused here is dropped. */
export function compileUploadTargets(entries: readonly string[]): readonly UploadTarget[] {
  const targets: UploadTarget[] = []
  for (const entry of entries) {
    const parsed = parseUploadEntry(entry)
    if (parsed.ok) targets.push(parsed.target)
  }
  return targets
}

/**
 * Does this parsed URL name one of the compiled entries' destinations? Compared component by
 * component (scheme, host, port, path); the URL's query and fragment do not change the destination
 * and are not compared.
 */
export function uploadTargetMatches(target: UploadTarget, url: URL): boolean {
  return url.protocol === `${target.scheme}:` && url.hostname === target.host && url.port === target.port && pathMatches(target.path, url.pathname)
}

/** Does any compiled entry cover this parsed URL? */
export function uploadTargetCovered(targets: readonly UploadTarget[], url: URL): boolean {
  return targets.some((target) => uploadTargetMatches(target, url))
}

/**
 * The literal URL candidates of the command text. A QUOTED URL (`'…'` or `"…"`) keeps every character
 * up to its closing quote: inside quotes `&`, `;` and `,` are path content, not shell separators —
 * `'https://u/allowed;other'` is one argument curl dials as written, and matching a truncated
 * `/allowed` against an exact entry would vouch for a destination the call does not use; the same
 * holds for parentheses. An UNQUOTED URL ends at the whitespace, quote, backtick or shell operator
 * that ends the word (`<`, `>`, `|`, `&`, `;`), and at a bare `(` or `)`: `(curl … https://u/x)` and
 * `$(curl … https://u/x)` pass the URL without the closing parenthesis, and a POSIX shell refuses a
 * word holding one. A comma does not end it — no shell operator splits on one. The scheme is matched
 * in any case: the parser lowercases it, as curl reads schemes case-insensitively.
 */
const COMMAND_URL = /(['"])(https?:\/\/[\s\S]*?)\1|\b(https?:\/\/[^\s"'`<>|&;()]+)/gi

/** The candidates in order: the quoted URL whole, else the unquoted one up to the shell's word end. */
function commandUrlCandidates(command: string): string[] {
  const candidates: string[] = []
  for (const match of command.matchAll(COMMAND_URL)) {
    const url = match[2] ?? match[3]
    if (url !== undefined) candidates.push(url)
  }
  return candidates
}

/**
 * Characters a candidate must not hold for the allowlist to vouch for it: the URL parser folds a
 * backslash into a slash (collapsing dot segments over it — an entry holding one is refused,
 * `parseUploadEntry`) and strips tabs and newlines, while the shell keeps them in the word.
 * `trusted.invalid\@other` is curl's username-prefix before the `@`, dialling `other`; the parser
 * reads the host `trusted.invalid` — no single destination, so the confirmation stays.
 */
const READ_DIFFERENTLY = /[\\"\t\n\r]/

/**
 * The reason of the `upload` finding, naming the destinations the command text holds: the decision
 * log (and the confirmation) show WHICH upload triggered it. Best effort — the candidates as written,
 * query and fragment left out (they do not change the destination), at most three; a credential in a
 * URL is masked by the redactor before the line is written.
 */
export function uploadFindingReason(command: string): string {
  const clean = [...new Set(commandUrlCandidates(command).map((url) => url.replace(/[?#].*$/, "")))]
  if (clean.length === 0) return "data upload over HTTP"
  const shown = clean.slice(0, 3).join(", ")
  return `data upload over HTTP (${shown}${clean.length > 3 ? `, +${clean.length - 3} more` : ""})`
}

/**
 * Is every recognisable upload target of this command among the allowlist? The command text yields
 * its literal http(s) URLs — a URL anywhere in it counts, a payload URL included; every one must
 * match an entry. No URL in the command, one that does not match, one the parser cannot read, or one
 * holding a character the parser folds or strips (`READ_DIFFERENTLY`) keeps the confirmation — a
 * candidate is never dropped in silence: dropping it could let the rest vouch for a call that also
 * names it.
 *
 * This is the trust decision it claims to be: the URLs as written are checked, and nothing else is
 * read — not what the shell would expand, not what curl's options, a config file or the server's
 * environment would add. That is the documented limit (docs/rules.md#upload-allowlist), not an
 * oversight to be patched with more checks.
 */
export function uploadCovered(command: string, allowlist: readonly UploadTarget[] | undefined): boolean {
  if (!allowlist?.length) return false
  const candidates = commandUrlCandidates(command)
  if (candidates.length === 0) return false
  for (const raw of candidates) {
    if (READ_DIFFERENTLY.test(raw)) return false
    let url: URL
    try {
      url = new URL(raw)
    } catch {
      return false
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return false
    if (!uploadTargetCovered(allowlist, url)) return false
  }
  return true
}
