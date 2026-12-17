import type { ModelConfig } from "./model/client.ts"
import { DEFAULT_OUTPUT_QUESTIONS, DEFAULT_PROMPT_QUESTIONS, DEFAULT_THRESHOLDS, type CheckQuestion, type CheckQuestionTexts, type OutputQuestionTexts, type PromptQuestionTexts, type Thresholds } from "./model/questions.ts"
import { OPENCODE_FORMAT_SUMMARIES } from "./secrets/opencode-service.ts"
import { FORMAT_SUMMARIES, MIN_KNOWN_SECRET, type SecretPattern } from "./secrets/patterns.ts"
import { DENY_ONLY_RULES, OFF_BY_DEFAULT_RULES, RULE_FEATURES, TARGETED_RULES, UNSEEN_CONTENT_RULES, USER_ONLY_RULES, entrusted, overridden, ruleEnabled, rulePolicy, type ActiveRules, type RuleOverride } from "./rules/features.ts"
import { hasParentComponent } from "./rules/sensitive-paths.ts"
import { INTERNAL_ERROR_RULE, type CustomRule, type Finding } from "./rules/types.ts"
import { compileUploadTargets, parseUploadEntry, type UploadTarget } from "./rules/upload-allowlist.ts"

/**
 * Per-feature switches (boolean plugin options, `true` by default). Always active: the
 * placeholder rule, self-protection, the user's `rules`, and redaction of what is sent to the decision model and of the log.
 */
export interface Features {
  /** Local rules for dangerous actions (destruction, system, executed downloads, network, persistence). */
  readonly dangerousCommands: boolean
  /** Rules for credential files and secrets leaving the machine. */
  readonly sensitiveFiles: boolean
  /** Calls to the decision model (its `decision` configuration is kept). */
  readonly decisionModel: boolean
  /** Tracking of scripts written then executed (rules on their content, `executed_scripts`). */
  readonly scripts: boolean
  /** Redaction at the source of tool results and errors. */
  readonly redactOutputs: boolean
  readonly redactPrompt: boolean
  /** Wire safety net: HTTP requests and WebSocket frames to the provider. */
  readonly redactWire: boolean
}

export const FEATURE_NAMES = ["dangerousCommands", "sensitiveFiles", "decisionModel", "scripts", "redactOutputs", "redactPrompt", "redactWire"] as const

/** `profile` option: `credentials-only` sets the default of the switches below to `false` (an explicit option wins). */
export type Profile = "standard" | "credentials-only"
const CREDENTIALS_ONLY_OFF: ReadonlySet<string> = new Set(["dangerousCommands", "decisionModel", "scripts"])

/** Plugin entry re-read from the global or system configuration (`output-check.ts`): its options, or why there are none. */
export interface PluginDeclaration {
  readonly label: string
  /** As written, but for `{env:…}`: a `{file:…}` reference stays visible, and such a value is never certified. */
  readonly options?: Readonly<Record<string, unknown>>
  readonly reason?: string
  /** The same options as OpenCode hands them, `{file:…}` replaced; absent: `options`; `undefined` or a throw: not known. */
  readonly resolved?: () => Readonly<Record<string, unknown>> | undefined
  /** A configuration file exists but could not be read: unlike a missing one, it may set what is not found here. */
  readonly unreadable?: boolean
}

export interface GuardConfig {
  /** Decision model (`decision` option); `undefined` = disabled (local rules only). */
  readonly decision?: ModelConfig
  readonly thresholds: Thresholds
  readonly features: Features
  /** Profile retained (`credentials-only` only if the global or system configuration declares it too). */
  readonly profile: Profile
  /** Rule policy: `dangerousCommands` and `sensitiveFiles` switches and retained `ruleOverrides`, built once. */
  readonly policy: ActiveRules
  /** Same value as `features.redactPrompt` (legacy option). */
  readonly redactPrompt: boolean
  readonly debug: boolean
  /** "deny": unattended mode, every confirmation request becomes a rejection. */
  readonly askAs: "ask" | "deny"
  /** Plugin log file; `undefined` = stderr only. */
  readonly logFile?: string
  readonly maxStateChars: number
  readonly cacheTtlMs: number
  readonly cacheMax: number
  readonly secretPatterns: readonly SecretPattern[]
  /**
   * Built-in formats turned off (`redactionOff` option): only those the global or system configuration turns off too;
   * the global guard.json's are applied by the redactor while the plugin runs (`Version.redactionOff`).
   */
  readonly disabledPatterns: readonly string[]
  readonly allowlist: readonly string[]
  /**
   * `uploadAllowlist` option: compiled entries of the HTTP upload destinations the `upload` rule
   * does not ask about (a relaxation, each entry counted only like an `allowlist` one); empty by
   * default, so every upload keeps its confirmation.
   */
  readonly uploadAllowlist: readonly UploadTarget[]
  readonly rules: readonly CustomRule[]
  /** Primary agent with no checks and no redaction (chosen by the user, e.g. Shift+Tab); absent = disabled. */
  readonly unprotectedAgent?: string
  /** What stays protected under the unprotected agent instead of inheriting its state (`unprotectedExcept`); absent = nothing. */
  readonly unprotectedExcept?: readonly UnprotectedExcept[]
  /**
   * Checking of tool outputs by the decision model (`outputCheck` option): on by default, `undefined` when turned off.
   * Effective only if the global configuration declares the same address and does not turn it off (`output-check.ts`).
   */
  readonly outputCheck?: OutputCheckConfig
  /**
   * Checking of the typed prompt by the decision model (`promptCheck` option): on by default, `undefined` when turned
   * off. Effective only under the same condition as `outputCheck` (the global configuration declares the same address).
   */
  readonly promptCheck?: PromptCheckConfig
  /** Inputs of the settings by agent and by project, read at startup (`setupGuard` only): `scopes.ts` re-resolves them. */
  readonly layers?: Layers
  /** Startup version of these settings when a guard.json file, `agents`, `projects` or `trustedProjects` exists. */
  readonly version?: Version
  /**
   * The decision model may allow an ask (heredoc data, CodeMode's `fetch`, asks left to it by a setting) at the top level:
   * its configuration (address, model, and what else decides its verdict) is the one a global source declares, and the
   * system configuration, when it declares the plugin, or else the global sources switch it on; or the project is
   * trusted. Otherwise it may still deny, and such asks stay with the user. Per call: `Scope.modelGrants`.
   */
  readonly modelGrants: boolean
  /** Why it may not (in words, never a value); absent when it may. */
  readonly modelWithheld?: string
  /** Address of `decision` as written in the options in force, usable or not; absent: they have none. */
  readonly decisionAddress?: unknown
}

export interface OutputCheckConfig {
  /** Probability from which a part of an output gives a secret (stage 1). */
  readonly threshold: number
  /** Timeout of one model call, without retry (a call that fails holds the output for a confirmation). */
  readonly timeoutMs: number
  /** Set by the user (`true` or an object); absent = on by default, without a warning when it cannot be. */
  readonly explicit: boolean
  readonly tuning: CheckTuning
  /** Tools whose output is not checked. */
  readonly skip: readonly string[]
  readonly questions: OutputQuestionTexts
  /** Settings or questions other than the defaults (kept only when the global or system configuration sets the same). */
  readonly custom: boolean
}

/**
 * Unchecked outputs by default: writes and patches (their output repeats what the agent wrote), the task list (it
 * repeats the received list), an invalid call (the error names the tool and its parameters). Their errors are checked
 * (an `edit` error quotes lines of the file).
 */
export const DEFAULT_OUTPUT_SKIP = ["edit", "write", "apply_patch", "patch", "todowrite", "invalid"] as const

/**
 * Measured on 2026-10-31 for nox-4b (dev/plans/prompt-secrets/plan.md): parts of 2,000 characters, threshold 0.2; the
 * gateway answers calls in parallel (8 at once in 1 s), one call 0.4 s at the median, under 1 s at worst: a timeout of
 * 5 s, as for the decisions, since a call that fails asks the user.
 */
export const DEFAULT_OUTPUT_CHECK: OutputCheckConfig = {
  threshold: 0.2,
  timeoutMs: 5000,
  explicit: false,
  tuning: { partChars: 2000, candidates: 1, minCandidate: 0.1, verify: 0.6, askScore: 0.6, rounds: 3, wordsPerQuestion: 16, minWord: 4, parallel: 4 },
  skip: DEFAULT_OUTPUT_SKIP,
  questions: DEFAULT_OUTPUT_QUESTIONS,
  custom: false,
}

export interface PromptCheckConfig {
  /** Probability from which a part of the prompt gives a secret (stage 1). */
  readonly threshold: number
  /** Set by the user (`true` or an object); absent = on by default, without a warning when it cannot be. */
  readonly explicit: boolean
  readonly tuning: PromptCheckTuning
  readonly questions: PromptQuestionTexts
  /** Settings or questions other than the defaults (kept only when the global or system configuration sets the same). */
  readonly custom: boolean
}

/** Settings of the search common to the prompt check and the output check (`hooks/secret-check.ts`). */
export interface CheckTuning {
  /** Characters per part sent to the model: a secret buried in a longer part (a pasted log) goes unseen (measured). */
  readonly partChars: number
  /** Stage 2 names at most this many candidates (probability at least `minCandidate`), each checked by stage 3. */
  readonly candidates: number
  readonly minCandidate: number
  /** Stage 3: a candidate is masked from this probability. */
  readonly verify: number
  /**
   * A part seen as holding a secret where no candidate passes stage 3: confirmation from this stage-1 probability, below
   * it the prompt is sent (a weak stage 1 with no word confirmed is mostly a false alarm: measured on real prompts).
   * Above 1: never.
   */
  readonly askScore: number
  /** Stage 2 then stage 1 again on the part without the words found, at most this many times. */
  readonly rounds: number
  /** Options of one stage-2 question (the words, then `none`). */
  readonly wordsPerQuestion: number
  /** Shortest word proposed in stage 2. */
  readonly minWord: number
  /** Simultaneous model calls of the check. */
  readonly parallel: number
}

/** Settings of the prompt check other than its threshold (`promptCheck.<name>`), calibrated with dev/tools/prompt-check-calibrate.ts. */
export interface PromptCheckTuning extends CheckTuning {
  /** Longer prompts are not checked: confirmation. */
  readonly maxChars: number
  /** Whole check: this many times `decision.timeoutMs`. */
  readonly deadlineCalls: number
}

export const DEFAULT_PROMPT_TUNING: PromptCheckTuning = {
  partChars: 2000,
  maxChars: 32_000,
  candidates: 1,
  minCandidate: 0.1,
  verify: 0.6,
  askScore: 0.6,
  rounds: 3,
  wordsPerQuestion: 16,
  minWord: 4,
  parallel: 4,
  deadlineCalls: 3,
}

/** Bounds of each setting: [min, max, integer]. */
const PROMPT_TUNING_BOUNDS: Record<keyof PromptCheckTuning, readonly [number, number, boolean]> = {
  partChars: [200, 20_000, true],
  maxChars: [1000, 1_000_000, true],
  candidates: [1, 10, true],
  minCandidate: [0, 1, false],
  verify: [0, 1, false],
  askScore: [0, 2, false],
  rounds: [1, 10, true],
  wordsPerQuestion: [2, 50, true],
  minWord: [1, 20, true],
  parallel: [1, 16, true],
  deadlineCalls: [1, 20, true],
}

/**
 * Calibrated on 2026-10-31 for nox-4b (dev/plans/prompt-secrets/plan.md): on 1,591 real prompts, 18 at 0.3 or above;
 * ordinary test prompts at 0.14 at most, typed passwords at 0.69 and above but for an ambiguous one (0.18).
 */
export const DEFAULT_PROMPT_CHECK: PromptCheckConfig = { threshold: 0.2, explicit: false, tuning: DEFAULT_PROMPT_TUNING, questions: DEFAULT_PROMPT_QUESTIONS, custom: false }

type Options = Readonly<Record<string, unknown>>

// All configuration comes from the plugin options (opencode.json). Environment-specific
// values are referenced there with {env:VAR} or {file:path}, which OpenCode substitutes in the
// file text before parsing it: a missing variable becomes "" (treated as "not set").

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value)

const isEmpty = (value: unknown) => value === undefined || (typeof value === "string" && value.trim() === "")
const text = (value: unknown) => (typeof value === "string" ? value.trim() : "")
/** Value quoted in a warning: never the content of an object or array (misplaced settings, key included). */
const shown = (value: unknown) => (Array.isArray(value) ? "an array" : value !== null && typeof value === "object" ? "an object" : JSON.stringify(value))

/** Number, or numeric string (`"0.7"`, `"0,7"`) coming from a {env:…} substitution. */
function num(value: unknown, fallback: number, name: string, warnings: string[], min = 0, max = Infinity): number {
  if (isEmpty(value)) return fallback
  const parsed = typeof value === "string" ? Number(value.trim().replace(",", ".")) : value
  if (typeof parsed === "number" && Number.isFinite(parsed) && parsed >= min && parsed <= max) return parsed
  warnings.push(`invalid value for ${name} (${shown(value)}), using default ${fallback}`)
  return fallback
}

/** Boolean, or `true`/`false` string (any case) or `1`/`0` coming from a {env:…} substitution. */
function bool(value: unknown, fallback: boolean, name: string, warnings: string[]): boolean {
  if (isEmpty(value)) return fallback
  if (typeof value === "boolean") return value
  const raw = text(value).toLowerCase()
  if (raw === "true" || raw === "1") return true
  if (raw === "false" || raw === "0") return false
  warnings.push(`invalid value for ${name} (${shown(value)}), using default ${fallback}`)
  return fallback
}

/** Compiles a user regex without the `g` flag (for `.test`) or with it (for replacement). */
function regex(source: unknown, flags: string, name: string, warnings: string[]): RegExp | undefined {
  if (typeof source !== "string" || !source) {
    warnings.push(`${name}: missing pattern`)
    return undefined
  }
  try {
    return new RegExp(source, flags)
  } catch (error) {
    warnings.push(`${name}: invalid regex (${(error as Error).message})`)
    return undefined
  }
}

/** Address displayable in the log: without credentials (`user:pass@`), query, or fragment (a key may be there). */
export function displayURL(raw: string): string {
  try {
    const url = new URL(raw)
    return `${url.protocol}//${url.host}${url.pathname}`
  } catch {
    return raw.replace(/\/\/[^/@\s]*@/, "//***@").replace(/[?#].*$/, "")
  }
}

/** Comparable address: protocol, host (lowercase), path without trailing slash, query. */
export function normalizedURL(raw: unknown): string | undefined {
  if (typeof raw !== "string" || !raw.trim()) return undefined
  try {
    const url = new URL(raw.trim())
    return `${url.protocol}//${url.host}${url.pathname.replace(/\/+$/, "")}${url.search}`
  } catch {
    return undefined
  }
}

/** `decision` of a plugin entry re-read from a global source. */
export function declaredDecision(options: Readonly<Record<string, unknown>>): Record<string, unknown> | undefined {
  return isRecord(options.decision) ? options.decision : undefined
}

/** What the decision model's verdict depends on: who answers and when (`decision`), what it sees, how its answers are read. */
interface ModelSettings {
  readonly decision: ModelConfig
  readonly maxStateChars: number
  readonly thresholds: Thresholds
  /** Extra patterns: they redact what the model receives, so a project's own could hide data from it. */
  readonly secretPatterns: readonly SecretPattern[]
  /** Built-in formats turned off: what the model receives changes too. */
  readonly disabledPatterns: readonly string[]
}

/**
 * Is this decision model's configuration the one a global or system plugin entry declares: address (compared as for
 * `outputCheck`) and model, then protocol, timeout, key and headers, `maxStateChars`, `secretPatterns` and `thresholds`,
 * each read like the effective option? Reason in words otherwise (never a value).
 */
function undeclaredModel(declarations: readonly PluginDeclaration[] | string, effective: ModelSettings): string | undefined {
  if (typeof declarations === "string") return declarations
  const reasons: string[] = []
  for (const entry of declarations) {
    const raw = entry.options && declaredDecision(entry.options)
    if (!entry.options) reasons.push(`${entry.label} configuration: ${entry.reason ?? "not read"}`)
    else if (JSON.stringify([raw, entry.options.maxStateChars, entry.options.thresholds, entry.options.secretPatterns]).includes("{file:"))
      reasons.push(`${entry.label} configuration: its decision model uses a {file:…} reference`)
    else if (!raw || normalizedURL(raw.baseURL) !== normalizedURL(effective.decision.baseURL) || text(raw.model) !== effective.decision.model)
      reasons.push(`${entry.label} configuration: ${raw ? "another decision model address or model" : "no decision model"}`)
    else {
      const other = otherModelSettings(entry.options, raw, effective)
      if (!other.length) return undefined
      reasons.push(`${entry.label} configuration: other values for ${other.join(", ")}`)
    }
  }
  return reasons.join("; ")
}

/**
 * `secretPatterns` option: your own patterns, each entry an object `{ type, pattern }` or the pattern source alone (type
 * `custom`); `enabled: false` keeps one aside. Built-in formats are turned off by `redactionOff`.
 */
function secretPatternsOption(value: unknown, warnings: string[]): SecretPattern[] {
  const patterns: SecretPattern[] = []
  // A single value (object or string) instead of an array: reported, never silently ignored.
  if (value !== undefined && !Array.isArray(value)) warnings.push("secretPatterns must be an array, ignored")
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      const entry: Record<string, unknown> = isRecord(item) ? item : { pattern: item }
      const name = `secretPatterns[${index}]`
      if (entry.enabled !== undefined && typeof entry.enabled !== "boolean") return warnings.push(`${name}: enabled must be true or false, entry ignored`)
      if (entry.pattern === undefined && typeof entry.type === "string" && (FORMAT_SUMMARIES.has(entry.type) || OPENCODE_FORMAT_SUMMARIES.has(entry.type)))
        return warnings.push(`${name}: no pattern; ${entry.type} is a built-in format: turn it off with "${REDACTION_OFF}": ["${entry.type}"], entry ignored`)
      const compiled = regex(entry.pattern, "g", name, warnings)
      if (compiled && entry.enabled !== false) patterns.push({ type: typeof entry.type === "string" ? entry.type : "custom", regex: compiled })
    })
  }
  return patterns
}

/** Settings besides the address and model whose value, read from a plugin entry, differs from the effective one. */
function otherModelSettings(options: Readonly<Record<string, unknown>>, raw: Readonly<Record<string, unknown>>, effective: ModelSettings): string[] {
  const declared = parseDecision(raw, "decision", [])
  if (!declared) return ["decision"]
  // As the client sends them: names in lowercase, the last one wins.
  const headers = (config: ModelConfig) => JSON.stringify(Object.entries(Object.fromEntries(Object.entries(config.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]))).sort())
  const thresholds = thresholdsOption(options.thresholds, [])
  const declaredPatterns = secretPatternsOption(options.secretPatterns, [])
  const declaredOff = redactionOffOption(options[REDACTION_OFF], "", [])
  const patterns = (list: readonly SecretPattern[]) => JSON.stringify(list.map(({ type, regex }) => [type, regex.source, regex.flags]))
  const differences: Array<[string, boolean]> = [
    ["decision.protocol", declared.protocol !== effective.decision.protocol],
    ["decision.timeoutMs", declared.timeoutMs !== effective.decision.timeoutMs],
    ["decision.apiKey", declared.apiKey !== effective.decision.apiKey],
    ["decision.headers", headers(declared) !== headers(effective.decision)],
    ["maxStateChars", maxStateCharsOption(options.maxStateChars, []) !== effective.maxStateChars],
    ["secretPatterns", patterns(declaredPatterns) !== patterns(effective.secretPatterns)],
    [REDACTION_OFF, [...new Set(declaredOff)].sort().join() !== [...effective.disabledPatterns].sort().join()],
    ["thresholds", (Object.keys(DEFAULT_THRESHOLDS) as Array<keyof Thresholds>).some((key) => thresholds[key] !== effective.thresholds[key])],
  ]
  return differences.flatMap(([name, differs]) => (differs ? [name] : []))
}

/** The model switched on by a plugin entry's own options (`credentials-only` turns it off unless it is set). */
export const modelSwitchedOn = (options: Readonly<Record<string, unknown>>) => flag(options.decisionModel) ?? profileValue(options.profile) !== "credentials-only"
/** Plugin entry of a global source (`global` or `system`), if it declares the plugin. */
const entryOf = (declarations: readonly PluginDeclaration[] | string, label: string) => (typeof declarations === "string" ? undefined : declarations.find((entry) => entry.label === label)?.options)
/** The system configuration's switch of the model, when it declares the plugin (loaded last by OpenCode, it decides). */
function systemSwitch(declarations: readonly PluginDeclaration[] | string): boolean | undefined {
  const options = entryOf(declarations, "system")
  return options === undefined ? undefined : modelSwitchedOn(options)
}

/** Local machine (`hostname` of a URL, already lowercase; `127.1` becomes `127.0.0.1`, IPv6 in brackets). */
export function isLocalHost(hostname: string): boolean {
  return hostname === "localhost" || hostname.endsWith(".localhost") || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname) || hostname === "[::1]"
}

/** Next to the OpenCode log: $XDG_DATA_HOME/opencode/log/guard.log (default value, not a setting). */
export function defaultLogFile(env: Record<string, string | undefined>): string | undefined {
  const data = env.XDG_DATA_HOME || (env.HOME ? `${env.HOME}/.local/share` : undefined)
  return data ? `${data}/opencode/log/guard.log` : undefined
}

/** Algorithmic defaults only; the address, model, and key come from the settings. */
export const DEFAULT_DECISION = {
  protocol: "chat",
  timeoutMs: 5000,
} as const

function parseDecision(value: unknown, name: "decision", warnings: string[]): ModelConfig | undefined {
  if (value === undefined) return undefined
  if (!isRecord(value)) {
    // Boolean: probably the `decisionModel` switch confused with the settings.
    const hint = typeof value === "boolean" ? '; to turn the model off, use "decisionModel": false' : ""
    warnings.push(`invalid value for ${name} (object expected): decision model disabled${hint}`)
    return undefined
  }
  warnUnknown(value, DECISION_KEYS, `${name}.`, warnings)
  const baseURL = text(value.baseURL)
  if (!baseURL) {
    warnings.push(`${name}.baseURL is empty or missing: decision model disabled`)
    return undefined
  }
  let url: URL
  try {
    url = new URL(baseURL)
    if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("not an HTTP protocol")
  } catch {
    warnings.push(`invalid ${name}.baseURL (${displayURL(baseURL)}): decision model disabled`)
    return undefined
  }
  // Warning only: a server on the local network may be intentional.
  if (url.protocol === "http:" && !isLocalHost(url.hostname))
    warnings.push(`${name}.baseURL uses plain HTTP to a host that is not local: the key and the redacted tool calls are sent unencrypted`)
  const model = text(value.model)
  if (!model) {
    warnings.push(`${name}.model is empty or missing: decision model disabled`)
    return undefined
  }
  let protocol: ModelConfig["protocol"] = DEFAULT_DECISION.protocol
  const rawProtocol = text(value.protocol)
  if (rawProtocol === "chat" || rawProtocol === "systemone") protocol = rawProtocol
  else if (rawProtocol) warnings.push(`invalid ${name}.protocol (${JSON.stringify(rawProtocol)}), using "chat"`)
  // apiKey absent or null: no authentication. "": the {env:…} variable is not set in
  // the server environment; without a key, every call would fail (401) and every action would become
  // a confirmation request. Never the value in a warning.
  let apiKey: string | undefined
  if (value.apiKey !== undefined && value.apiKey !== null) {
    if (typeof value.apiKey !== "string") {
      warnings.push(`invalid value for ${name}.apiKey (string expected): decision model disabled`)
      return undefined
    }
    if (!value.apiKey.trim()) {
      warnings.push(
        `${name}.apiKey is empty (is the variable referenced with {env:…} set in the OpenCode server environment?): decision model disabled`,
      )
      return undefined
    }
    apiKey = value.apiKey.trim()
    // Configuration secrets replaced verbatim only from 8 characters (redact.ts): any shorter, the
    // key is never redacted. Neither the value nor its exact length in the warning.
    if (apiKey.length < MIN_KNOWN_SECRET)
      warnings.push(`${name}.apiKey is shorter than ${MIN_KNOWN_SECRET} characters: it cannot be redacted verbatim (logs, requests)`)
  }
  const headers: Record<string, string> = {}
  if (value.headers !== undefined && !isRecord(value.headers)) warnings.push(`invalid value for ${name}.headers (object expected), ignored`)
  if (isRecord(value.headers))
    for (const [key, item] of Object.entries(value.headers)) {
      if (typeof item !== "string") warnings.push(`invalid value for ${name}.headers.${key} (string expected), ignored`)
      else if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(key)) warnings.push(`invalid header name ${name}.headers.${JSON.stringify(key)}, ignored`)
      // Value never quoted: it may contain a secret.
      else if (/[\r\n\0]/.test(item)) warnings.push(`invalid value for ${name}.headers.${key} (line break), ignored`)
      else if (item.trim()) {
        headers[key] = item.trim()
        if (/auth|key|token|secret|cookie/i.test(key) && headers[key]!.length < MIN_KNOWN_SECRET)
          warnings.push(`${name}.headers.${key} is shorter than ${MIN_KNOWN_SECRET} characters: it cannot be redacted verbatim (logs, requests)`)
      }
    }
  return {
    protocol,
    baseURL,
    model,
    timeoutMs: num(value.timeoutMs, DEFAULT_DECISION.timeoutMs, `${name}.timeoutMs`, warnings, 100, 60_000),
    apiKey,
    headers,
  }
}

/** OpenCode v1 tool names (`core/src/database/v1-migration.bun.ts:899-901`, v2.0.29). */
// Map (not an object): `constructor` or `toString` must not find anything.
const V1_TOOL_NAMES: ReadonlyMap<string, string> = new Map([
  ["bash", "shell"],
  ["task", "subagent"],
  ["apply_patch", "patch"],
])
/** v1 tools present in v2 only conditionally: `todowrite` requires `experimental.todo` (v2.1.1). */
const V1_CONDITIONAL_TOOLS = new Set(["todowrite"])
/** Arguments renamed in v2 (same file): `filePath` → `path` (read, edit, write), `subagent_type` → `agent`. */
const V1_ARGUMENTS: ReadonlyArray<readonly [string, string]> = [
  ["filePath", "path"],
  ["subagent_type", "agent"],
]

/** Verdict cache bounds: a verdict stays at most 1 h, memory usage stays bounded. */
export const MAX_CACHE_TTL_MS = 3_600_000
export const MAX_CACHE_ENTRIES = 10_000

/** Beyond this, the decision model is less accurate (long `state`) and an overly long state leads to an ask. */
const LARGE_STATE_CHARS = 8000

function maxStateCharsOption(value: unknown, warnings: string[]): number {
  const chars = num(value, 4000, "maxStateChars", warnings, 200, 100_000)
  if (chars > LARGE_STATE_CHARS)
    warnings.push(`maxStateChars above ${LARGE_STATE_CHARS}: the decision model is less accurate with a long state, and a state over its limit leads to a confirmation`)
  return chars
}

const thresholdValue = (key: keyof Thresholds, value: unknown, warnings: string[]) =>
  num(value, DEFAULT_THRESHOLDS[key], `thresholds.${key}`, warnings, 0, key === "denyRisk" || key === "askRisk" ? 3 : 1)

function thresholdsOption(value: unknown, warnings: string[]): Thresholds {
  if (value !== undefined && !isRecord(value)) warnings.push("invalid value for thresholds (object expected), using defaults")
  const t = isRecord(value) ? value : {}
  warnUnknown(t, THRESHOLD_KEYS, "thresholds.", warnings)
  const threshold = (key: keyof Thresholds) => thresholdValue(key, t[key], warnings)
  const thresholds: Thresholds = {
    denyNoul: threshold("denyNoul"),
    askNoul: threshold("askNoul"),
    askExfiltration: threshold("askExfiltration"),
    denyRisk: threshold("denyRisk"),
    askRisk: threshold("askRisk"),
    minConfidence: threshold("minConfidence"),
  }
  if (thresholds.askNoul > thresholds.denyNoul || thresholds.askExfiltration > thresholds.denyNoul || thresholds.askRisk > thresholds.denyRisk)
    warnings.push("inconsistent thresholds: an \"ask\" threshold is above the matching \"deny\" threshold (it will never trigger)")
  return thresholds
}

/** Trimmed values: a detected secret never contains whitespace. Non-text entry reported (index and type only). */
function allowlistOption(value: unknown, warnings: string[]): string[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) {
    warnings.push("allowlist must be an array of strings, ignored")
    return []
  }
  value.forEach((item, index) => {
    if (typeof item !== "string") warnings.push(`allowlist[${index}] ignored (string expected, got ${item === null ? "null" : typeof item})`)
  })
  return value.filter((item): item is string => typeof item === "string").map((item) => item.trim()).filter(Boolean)
}

/**
 * `uploadAllowlist`: HTTP upload destinations the `upload` rule does not ask about, as URLs whose
 * path may hold wildcards (`parseUploadEntry`). Same reading as `allowlist`; an invalid entry is
 * reported (index and reason, never the entry) and ignored.
 */
function uploadAllowlistOption(value: unknown, warnings: string[]): string[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) {
    warnings.push("uploadAllowlist must be an array of URLs, ignored")
    return []
  }
  const kept: string[] = []
  value.forEach((item, index) => {
    const name = `uploadAllowlist[${index}]`
    if (typeof item !== "string") return warnings.push(`${name} ignored (string expected, got ${item === null ? "null" : typeof item})`)
    const parsed = parseUploadEntry(item)
    if (!parsed.ok) warnings.push(`${name} ignored: ${parsed.reason}`)
    else kept.push(parsed.target.source)
  })
  return kept
}

export const OPTION_KEYS = [
  "askAs",
  "decision",
  "thresholds",
  "redactPrompt",
  "dangerousCommands",
  "sensitiveFiles",
  "decisionModel",
  "scripts",
  "redactOutputs",
  "redactWire",
  "debug",
  "logFile",
  "maxStateChars",
  "cacheTtlMs",
  "cacheMax",
  "secretPatterns",
  "redactionOff",
  "allowlist",
  "uploadAllowlist",
  "rules",
  "unprotectedAgent",
  "unprotectedExcept",
  "outputCheck",
  "promptCheck",
  "profile",
  "ruleOverrides",
  "localAsks",
  "selfProtectionByModel",
  "agents",
  "projects",
  "trustedProjects",
  "exceptions",
  "rememberConfirmations",
]
export const DECISION_KEYS = ["baseURL", "protocol", "model", "apiKey", "timeoutMs", "headers"]
export const THRESHOLD_KEYS: readonly (keyof Thresholds)[] = ["denyNoul", "askNoul", "askExfiltration", "denyRisk", "askRisk", "minConfidence"]

/** A misspelled option would otherwise be silently ignored. */
function warnUnknown(value: Record<string, unknown>, known: readonly string[], prefix: string, warnings: string[]) {
  for (const key of Object.keys(value)) if (!known.includes(key)) warnings.push(`unknown option ${prefix}${key}, ignored`)
}

/** Written as on: `true` (or `"true"`, `"1"`), or an object whose `enabled` is not false. */
export function explicitlyOn(value: unknown): boolean {
  if (value === true) return true
  if (typeof value === "string") return ["true", "1"].includes(value.trim().toLowerCase())
  if (!isRecord(value)) return false
  const enabled = value.enabled
  if (enabled === undefined || isEmpty(enabled)) return true
  return enabled === true || (typeof enabled === "string" && ["true", "1"].includes(enabled.trim().toLowerCase()))
}

/**
 * `outputCheck` or `promptCheck` requested: on unless turned off by `false`, `"false"`, `"0"` or `{ "enabled": false }`
 * (same values as a string). Same reading for the options and for the global file re-read by the plugin: a typo never
 * turns a check off.
 */
export function checkRequested(value: unknown): boolean {
  const off = (item: unknown) => item === false || (typeof item === "string" && ["false", "0"].includes(item.trim().toLowerCase()))
  return !(off(value) || (isRecord(value) && off(value.enabled)))
}

/** Longest text of a check question (each instruction, criterion, label or note). */
const MAX_QUESTION_TEXT = 2000

/** A question text: a non-empty string of at most `MAX_QUESTION_TEXT` characters, or the default with a warning. */
function questionText(value: unknown, fallback: string, name: string, warnings: string[]): string {
  if (value === undefined) return fallback
  if (typeof value === "string" && value.trim() && value.length <= MAX_QUESTION_TEXT) return value.trim()
  warnings.push(`invalid value for ${name} (a non-empty text of at most ${MAX_QUESTION_TEXT} characters expected), using the default`)
  return fallback
}

/** One `noul` question: `instructions`, and `criteria` `{ true, false }` (both or neither). */
function checkQuestion(value: unknown, fallback: CheckQuestion, name: string, warnings: string[]): CheckQuestion {
  if (value === undefined) return fallback
  if (!isRecord(value)) {
    warnings.push(`invalid value for ${name} (object expected), using the default`)
    return fallback
  }
  warnUnknown(value, ["instructions", "criteria"], `${name}.`, warnings)
  const instructions = questionText(value.instructions, fallback.instructions, `${name}.instructions`, warnings)
  if (value.criteria === undefined) return { instructions, ...(fallback.criteria ? { criteria: fallback.criteria } : {}) }
  if (!isRecord(value.criteria) || typeof value.criteria.true !== "string" || typeof value.criteria.false !== "string") {
    warnings.push(`invalid value for ${name}.criteria (an object { "true", "false" } of texts expected), using the default`)
    return { instructions, ...(fallback.criteria ? { criteria: fallback.criteria } : {}) }
  }
  warnUnknown(value.criteria, ["true", "false"], `${name}.criteria.`, warnings)
  const criteria = { true: questionText(value.criteria.true, fallback.criteria?.true ?? "", `${name}.criteria.true`, warnings), false: questionText(value.criteria.false, fallback.criteria?.false ?? "", `${name}.criteria.false`, warnings) }
  return { instructions, ...(criteria.true && criteria.false ? { criteria } : {}) }
}

/** `<check>.questions`: the three stages, each text replaced on its own. */
function questionsOption(value: unknown, fallback: CheckQuestionTexts, name: "outputCheck" | "promptCheck", warnings: string[]): CheckQuestionTexts {
  if (value === undefined) return fallback
  if (!isRecord(value)) {
    warnings.push(`invalid value for ${name}.questions (object expected), using the defaults`)
    return fallback
  }
  warnUnknown(value, ["secret", "word", "value"], `${name}.questions.`, warnings)
  let word = fallback.word
  if (value.word !== undefined) {
    if (!isRecord(value.word)) warnings.push(`invalid value for ${name}.questions.word (object expected), using the default`)
    else {
      warnUnknown(value.word, ["instructions", "none"], `${name}.questions.word.`, warnings)
      word = {
        instructions: questionText(value.word.instructions, fallback.word.instructions, `${name}.questions.word.instructions`, warnings),
        none: questionText(value.word.none, fallback.word.none, `${name}.questions.word.none`, warnings),
      }
    }
  }
  return {
    secret: checkQuestion(value.secret, fallback.secret, `${name}.questions.secret`, warnings),
    word,
    value: checkQuestion(value.value, fallback.value, `${name}.questions.value`, warnings),
  }
}

/** Search settings of a check (`<check>.<name>`), each bounded, a whole number where it must be. */
function tuningOption<T extends object>(value: Record<string, unknown>, defaults: T, name: "outputCheck" | "promptCheck", warnings: string[]): T {
  return Object.fromEntries(
    (Object.keys(defaults) as Array<keyof T & keyof PromptCheckTuning>).map((key) => {
      const [min, max, integer] = PROMPT_TUNING_BOUNDS[key]
      const fallback = defaults[key] as number
      const n = num(value[key], fallback, `${name}.${key}`, warnings, min, max)
      if (integer && !Number.isInteger(n)) {
        warnings.push(`invalid value for ${name}.${key} (a whole number expected), using the default`)
        return [key, fallback]
      }
      return [key, n]
    }),
  ) as T
}

/** `outputCheck.skip`: tool names (non-empty texts); an invalid value keeps the default with a warning. */
function skipOption(value: unknown, warnings: string[]): readonly string[] {
  if (value === undefined) return DEFAULT_OUTPUT_SKIP
  if (Array.isArray(value) && value.every((item) => typeof item === "string" && item.trim())) return [...new Set(value.map((item: string) => item.trim()))]
  warnings.push("invalid value for outputCheck.skip (an array of tool names expected), using the default")
  return DEFAULT_OUTPUT_SKIP
}

/** Settings other than the switch differ from the defaults. */
const customized = (settings: object, defaults: object) => {
  const strip = ({ explicit: _explicit, custom: _custom, ...rest }: Record<string, unknown>) => rest
  return JSON.stringify(strip(settings as Record<string, unknown>)) !== JSON.stringify(strip(defaults as Record<string, unknown>))
}

export const OUTPUT_CHECK_KEYS = ["enabled", "threshold", "timeoutMs", "skip", "questions", ...Object.keys(DEFAULT_OUTPUT_CHECK.tuning)]

/** `outputCheck`: on by default; an invalid value keeps it on, with a warning. */
function outputCheckOption(value: unknown, warnings: string[]): OutputCheckConfig | undefined {
  if (!checkRequested(value)) return undefined
  if (value === undefined || isEmpty(value)) return DEFAULT_OUTPUT_CHECK
  if (isRecord(value)) {
    warnUnknown(value, OUTPUT_CHECK_KEYS, "outputCheck.", warnings)
    const settings = {
      threshold: num(value.threshold, DEFAULT_OUTPUT_CHECK.threshold, "outputCheck.threshold", warnings, 0, 1),
      timeoutMs: num(value.timeoutMs, DEFAULT_OUTPUT_CHECK.timeoutMs, "outputCheck.timeoutMs", warnings, 100, 60_000),
      explicit: true,
      tuning: tuningOption(value, DEFAULT_OUTPUT_CHECK.tuning, "outputCheck", warnings),
      skip: skipOption(value.skip, warnings),
      questions: questionsOption(value.questions, DEFAULT_OUTPUT_QUESTIONS, "outputCheck", warnings),
      custom: false,
    }
    return { ...settings, custom: customized(settings, DEFAULT_OUTPUT_CHECK) }
  }
  if (explicitlyOn(value)) return { ...DEFAULT_OUTPUT_CHECK, explicit: true }
  warnings.push(`invalid value for outputCheck (${shown(value)}): output check on, as by default`)
  return DEFAULT_OUTPUT_CHECK
}

export const PROMPT_CHECK_KEYS = ["enabled", "threshold", "questions", ...Object.keys(DEFAULT_PROMPT_TUNING)]

/** `promptCheck`: on by default; an invalid value keeps it on, with a warning. */
function promptCheckOption(value: unknown, warnings: string[]): PromptCheckConfig | undefined {
  if (!checkRequested(value)) return undefined
  if (value === undefined || isEmpty(value)) return DEFAULT_PROMPT_CHECK
  if (isRecord(value)) {
    warnUnknown(value, PROMPT_CHECK_KEYS, "promptCheck.", warnings)
    const tuning = tuningOption(value, DEFAULT_PROMPT_TUNING, "promptCheck", warnings)
    const settings = {
      threshold: num(value.threshold, DEFAULT_PROMPT_CHECK.threshold, "promptCheck.threshold", warnings, 0, 1),
      explicit: true,
      tuning,
      questions: questionsOption(value.questions, DEFAULT_PROMPT_QUESTIONS, "promptCheck", warnings),
      custom: false,
    }
    return { ...settings, custom: customized(settings, DEFAULT_PROMPT_CHECK) }
  }
  if (explicitlyOn(value)) return { ...DEFAULT_PROMPT_CHECK, explicit: true }
  warnings.push(`invalid value for promptCheck (${shown(value)}): prompt check on, as by default`)
  return DEFAULT_PROMPT_CHECK
}

/** Profile read like `askAs` (any case); `undefined`: not set; `null`: invalid. Same reading for the global file. */
function profileValue(value: unknown): Profile | undefined | null {
  if (isEmpty(value)) return undefined
  const raw = text(value).toLowerCase()
  return typeof value === "string" && (raw === "standard" || raw === "credentials-only") ? raw : null
}

/** Setting of one rule, any case; `undefined` otherwise. Same reading for the global file. */
function overrideValue(value: unknown): RuleOverride | undefined {
  const raw = text(value).toLowerCase()
  return raw === "off" || raw === "ask" || raw === "deny" || raw === "model" ? raw : undefined
}

/** `localAsks` read like `askAs` (any case); `undefined`: not set; `null`: invalid. Same reading for the global file. */
function localAsksValue(value: unknown): "ask" | "model" | undefined | null {
  if (isEmpty(value)) return undefined
  const raw = text(value).toLowerCase()
  return typeof value === "string" && (raw === "ask" || raw === "model") ? raw : null
}


/**
 * `ruleOverrides`: built-in rule identifier → `off`, `ask`, `deny` or `model`. Ignored with a warning (never the value of another
 * field): unknown identifier, invalid value, one of the user's rules (even under a built-in name: the setting would apply
 * to it), internal errors, `off` or `ask` on an always-active rule (`model` there: checked with `selfProtectionByModel`),
 * `model` on a rule that only denies (no ask to leave to the decision model).
 */
function ruleOverridesOption(value: unknown, userRules: readonly CustomRule[], warnings: string[]): Map<string, RuleOverride> {
  const overrides = new Map<string, RuleOverride>()
  if (value === undefined || isEmpty(value)) return overrides
  if (!isRecord(value)) {
    warnings.push('ruleOverrides must be an object (rule identifier: "off", "ask", "deny" or "model"), ignored')
    return overrides
  }
  for (const [rule, raw] of Object.entries(value)) {
    const setting = overrideValue(raw)
    const feature = RULE_FEATURES.get(rule)
    const name = feature === undefined && rule !== INTERNAL_ERROR_RULE ? `ruleOverrides[${JSON.stringify(rule)}]` : `ruleOverrides.${rule}`
    if (userRules.some((custom) => custom.id === rule)) warnings.push(`${name} ignored: it names one of your rules (set its verdict in rules)`)
    else if (rule === INTERNAL_ERROR_RULE) warnings.push(`${name} ignored: an internal error always asks`)
    else if (feature === undefined) warnings.push(`${name} ignored: unknown rule (identifiers are listed in docs/rules.md)`)
    else if (!setting) warnings.push(`invalid value for ${name} (${shown(raw)}): "off", "ask", "deny" or "model" expected, ignored`)
    else if (setting === "model" && USER_ONLY_RULES.has(rule))
      warnings.push(`${name} "model" ignored: this rule is about ${USER_ONLY_RULES.get(rule)}, never left to the decision model`)
    else if (setting === "model" && DENY_ONLY_RULES.has(rule))
      warnings.push(`${name} "model" ignored: this rule only denies, it has no confirmation to leave to the decision model`)
    else if (feature === "always" && setting !== "deny" && setting !== "model")
      warnings.push(`${name} "${overrideValue(raw)}" ignored: this rule is always active (only "deny" is accepted)`)
    else {
      if (setting === "model" && UNSEEN_CONTENT_RULES.has(rule))
        warnings.push(`${name} "model": the decision model gets only the file's name, never its content, so the rule stays on and its confirmations stay with you`)
      overrides.set(rule, setting)
    }
  }
  return overrides
}

/** Real path of an existing file or directory; `undefined` if missing or unreadable. */
type RealPath = (path: string) => string | undefined

/**
 * Checks of an exception's path, injected (this module reads no file): its real path, and whether that real path names a
 * regular file (neither a directory nor a device); without `regularFile`, no path can be checked.
 */
interface FileChecks {
  readonly realPath: RealPath
  readonly regularFile?: (real: string) => boolean
}

/** Checks that consult nothing: each path kept as written (a project guard.json not trusted, whose relaxations do not count). */
const AS_WRITTEN: FileChecks = { realPath: (path) => path, regularFile: () => true }

/** Exception (rule, real path) as a key of a source or a section: one key per pair, so that the lists add up. */
const EXCEPTION_KEY = "exception:"
const exceptionKey = (rule: string, path: string) => `${EXCEPTION_KEY}${rule}\u0000${path}`
/** Settings that lift asks (exceptions, memory of confirmations): never in an `agents` section. */
const WAIVER_KEYS = ["exceptions", "rememberConfirmations"]

/**
 * `exceptions`: rule identifier → absolute paths of the files whose asks it lifts, each replaced by its real path. Ignored
 * with a warning: not an object, a rule whose findings do not carry their files (`TARGETED_RULES`: always-active rules,
 * internal errors, your rules, unknown identifiers), not an array, a path that is not absolute, has a `..` component
 * (the file the kernel opens depends on the links before it), does not exist or is not a regular file once its links are
 * resolved (a directory, a device), and every path without `checks` (nothing can be checked). `unretained`: why a path
 * cannot be retained, said before it is resolved (it is then not consulted).
 */
function exceptionsOption(
  value: unknown,
  rules: readonly CustomRule[],
  checks: FileChecks | undefined,
  warnings: string[],
  unretained?: (rule: string, path: string) => string | undefined,
): Array<readonly [string, string]> {
  const kept: Array<readonly [string, string]> = []
  const files = checks?.regularFile ? { realPath: checks.realPath, regularFile: checks.regularFile } : undefined
  if (value === undefined || isEmpty(value)) return kept
  const accepted = [...TARGETED_RULES].join(", ")
  if (!isRecord(value)) {
    warnings.push(`exceptions must be an object (rule identifier: array of absolute paths), ignored`)
    return kept
  }
  for (const [rule, paths] of Object.entries(value)) {
    const name = RULE_FEATURES.has(rule) || rule === INTERNAL_ERROR_RULE ? `exceptions.${rule}` : `exceptions[${JSON.stringify(rule)}]`
    if (rules.some((custom) => custom.id === rule)) warnings.push(`${name} ignored: it names one of your rules (only ${accepted} accepts exceptions)`)
    else if (!TARGETED_RULES.has(rule)) warnings.push(`${name} ignored: only ${accepted} accepts exceptions`)
    else if (!Array.isArray(paths)) warnings.push(`${name} must be an array of absolute paths, ignored`)
    else
      paths.forEach((path, index) => {
        if (typeof path !== "string" || !path.startsWith("/")) return warnings.push(`${name}[${index}] ignored: an absolute path is expected`)
        if (hasParentComponent(path)) return warnings.push(`${name}[${index}] ignored: ${JSON.stringify(path)} has a ".." component (write the path without it)`)
        const why = unretained?.(rule, path)
        if (why) return warnings.push(`exceptions.${rule} ${JSON.stringify(path)} ignored: ${why}`)
        const real = files?.realPath(path)
        if (real === undefined) warnings.push(`${name}[${index}] ignored: ${JSON.stringify(path)} ${files ? "does not exist" : "could not be checked"}`)
        else if (!files!.regularFile(real)) warnings.push(`${name}[${index}] ignored: ${JSON.stringify(path)} is not a regular file`)
        else kept.push([rule, real])
      })
  }
  return kept
}

/** `rememberConfirmations`: whole minutes from 1 to 60, 0 off; absent: not set; any other value: a warning, off (0). */
function rememberOption(value: unknown, warnings: string[]): number | undefined {
  if (value === undefined || isEmpty(value)) return undefined
  const parsed = typeof value === "string" ? Number(value.trim()) : value
  if (typeof parsed === "number" && Number.isInteger(parsed) && parsed >= 0 && parsed <= 60) return parsed
  warnings.push(`invalid value for rememberConfirmations (${shown(value)}): whole minutes from 1 to 60 expected, off`)
  return 0
}

/** A global or system declaration lists this exception (same rule, same real path). */
const declaresException = (declaration: Readonly<Record<string, unknown>>, rules: readonly CustomRule[], checks: FileChecks, rule: string, path: string) =>
  exceptionsOption(declaration.exceptions, rules, checks, []).some(([listed, real]) => listed === rule && real === path)

/**
 * The session directory is trusted by the global sources read at startup (`trustedProjects` of the global and system
 * declarations and of the global guard.json, listed directories resolved without a warning); a trust gained later counts
 * for these exceptions at the next start.
 */
function trustedProject(declarations: readonly PluginDeclaration[] | string, inputs: ScopeInputs): boolean {
  const { project } = inputs
  if (project === undefined) return false
  const globalGuard = inputs.files.find((file) => file.global)?.data
  const sources = [...(typeof declarations === "string" ? [] : declarations.flatMap((entry) => (entry.options ? [entry.options] : []))), ...(globalGuard ? [globalGuard] : [])]
  return sources.some((source) => {
    const list = source.trustedProjects === "*" ? ["*"] : Array.isArray(source.trustedProjects) ? source.trustedProjects : []
    return list.some((dir) => dir === "*" || (typeof dir === "string" && dir.startsWith("/") && ((real) => real !== undefined && within(project, real))(inputs.realPath(dir))))
  })
}

/** A global or system declaration lists this path as written for the rule. */
const listsPath = (declaration: Readonly<Record<string, unknown>>, rule: string, path: string) =>
  isRecord(declaration.exceptions) && Array.isArray(declaration.exceptions[rule]) && declaration.exceptions[rule].includes(path)

/** "" (missing {env:…} variable) → "ask". Any case: `Deny` must not leave an unattended run in ask mode. */
function askAsOption(value: unknown, warnings: string[]): "ask" | "deny" {
  const raw = text(value).toLowerCase()
  if (raw === "ask" || raw === "deny") return raw
  if (raw || (value !== undefined && typeof value !== "string")) warnings.push(`invalid value for askAs (${shown(value)}), using "ask"`)
  return "ask"
}

/** Agent ID (config key); never a built-in agent, which would remove protection from the primary agent. */
function unprotectedAgentOption(value: unknown, warnings: string[]): string | undefined {
  if (isEmpty(value)) return undefined
  const id = text(value)
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(id)) {
    warnings.push(`invalid value for unprotectedAgent (${shown(value)}): no unprotected agent`)
    return undefined
  }
  if (BUILTIN_AGENTS.includes(id)) {
    warnings.push(`unprotectedAgent cannot be the built-in agent "${id}": no unprotected agent`)
    return undefined
  }
  return id
}

/** Children of a session under the unprotected agent that can be kept protected: sub-agents (`/command` sub-tasks and Code Mode agents included), automation runs. */
export const UNPROTECTED_EXCEPT = ["subagents", "automations"] as const
export type UnprotectedExcept = (typeof UNPROTECTED_EXCEPT)[number]

/**
 * A name or a list of names; empty (an unset `{env:…}` included) counts as absent, like the other options. An unknown
 * name keeps both protected: a misspelled hardening must not be lost.
 */
function unprotectedExceptOption(value: unknown, warnings: string[]): UnprotectedExcept[] {
  if (value === null || isEmpty(value)) return []
  const items = Array.isArray(value) ? value : [value]
  const kept = new Set<UnprotectedExcept>()
  for (const item of items) {
    const name = text(item)
    if (typeof item === "string" && name === "") continue
    if ((UNPROTECTED_EXCEPT as readonly string[]).includes(name)) kept.add(name as UnprotectedExcept)
    else {
      warnings.push(`invalid value for unprotectedExcept (${shown(item)}): expected ${UNPROTECTED_EXCEPT.join(" or ")}, both kept protected`)
      return [...UNPROTECTED_EXCEPT]
    }
  }
  return UNPROTECTED_EXCEPT.filter((name) => kept.has(name))
}

function logFileOption(value: unknown, env: Record<string, string | undefined>, warnings: string[]): string | undefined {
  if (value === false || text(value).toLowerCase() === "false") return undefined
  if (isEmpty(value)) return defaultLogFile(env)
  if (typeof value === "string") {
    // `~` is expanded by neither OpenCode nor the filesystem (a `~` directory would be created in the current directory).
    let path = value.trim()
    if ((path === "~" || path.startsWith("~/")) && env.HOME) path = `${env.HOME}${path.slice(1)}`
    if (!path.startsWith("/") && !/^[A-Za-z]:[\\/]/.test(path))
      warnings.push("logFile is not an absolute path: it is resolved against the OpenCode server's working directory")
    return path
  }
  warnings.push(`invalid value for logFile (${shown(value)}), using the default`)
  return defaultLogFile(env)
}

/** Where a list of the user's rules comes from: the plugin options, or the global guard.json. */
export interface RuleSource {
  /** Prefix of its warnings (`<label>: rules[0]…`); absent: the plugin options. */
  readonly label?: string
  /** Identifier and reason of a rule without its own: `<prefix>-<index>`. */
  readonly prefix: string
}
export const OPTION_RULES: RuleSource = { prefix: "custom" }
export const GUARD_RULES: RuleSource = { label: "global guard.json", prefix: "guard-json" }

/** Identifier of the rule at `index` of a list: its own, or the source's default (also for the reserved `placeholder`). */
export const ruleIdOf = (item: Readonly<Record<string, unknown>>, index: number, source: RuleSource = OPTION_RULES) =>
  typeof item.id === "string" && item.id !== "placeholder" ? item.id : `${source.prefix}-${index}`

/** The user's `rules`: the same reading and checks for the plugin options and the global guard.json. */
export function rulesOption(value: unknown, warnings: string[], source: RuleSource = OPTION_RULES, discarded?: string[]): CustomRule[] {
  const rules: CustomRule[] = []
  const local: string[] = []
  // A single rule (object) instead of an array: reported (a deny rule silently lost would be a hole).
  if (value !== undefined && !Array.isArray(value)) local.push("rules must be an array, ignored")
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      // Identifiers of the entries discarded (`discarded`): the caller may keep the rule read last under each.
      const drop = (line?: string) => (line && local.push(line), discarded?.push(isRecord(item) ? ruleIdOf(item, index, source) : `${source.prefix}-${index}`))
      if (!isRecord(item)) return drop(`invalid rules[${index}]`)
      const verdict = item.verdict === "deny" || item.verdict === "ask" ? item.verdict : undefined
      // `g` and `y` make `test()` depend on `lastIndex` (every other command would escape the rule).
      const compiled = regex(item.pattern, typeof item.flags === "string" ? item.flags.replace(/[gy]/g, "") : "", `rules[${index}]`, local)
      if (!verdict) return drop(`rules[${index}].verdict must be "deny" or "ask"`)
      if (!compiled) return drop()
      // `"tools": "*"` (single string) is equivalent to `["*"]`; any other type would otherwise be silently reduced to `["shell"]`.
      let tools = ["shell"]
      if (typeof item.tools === "string" && item.tools.trim()) tools = [item.tools.trim()]
      else if (Array.isArray(item.tools)) {
        const names = item.tools.filter((tool): tool is string => typeof tool === "string").map((tool) => tool.trim())
        tools = names.filter(Boolean)
        if (tools.length < item.tools.length) local.push(`rules[${index}].tools: empty or non-string tool names ignored`)
        if (!tools.length) {
          local.push(`rules[${index}].tools has no valid tool name, using ["shell"]`)
          tools = ["shell"]
        }
      } else if (item.tools !== undefined) local.push(`rules[${index}].tools must be a tool name or an array of tool names, using ["shell"]`)
      // Rule copied from OpenCode v1: without the alias, a rule on `bash` would never apply (ineffective deny).
      for (const name of [...tools]) {
        const renamed = V1_TOOL_NAMES.get(name)
        if (renamed) {
          if (!tools.includes(renamed)) tools.push(renamed)
          local.push(`rules[${index}].tools: "${name}" is the OpenCode v1 name of "${renamed}": the rule applies to "${renamed}"`)
        } else if (V1_CONDITIONAL_TOOLS.has(name))
          local.push(`rules[${index}].tools: "${name}" exists in OpenCode v2 only when "experimental.todo" is enabled`)
      }
      for (const [old, current] of V1_ARGUMENTS)
        if (compiled.source.includes(old)) local.push(`rules[${index}].pattern mentions "${old}", renamed "${current}" in OpenCode v2`)
      // `placeholder` is the identifier of the built-in redaction marker rule, which the tracked-script
      // check (decide.ts) excludes and whose rejection message omits the instruction not to bypass (gate.ts): reused
      // by a user rule, it would make that rule ineffective in a script and weaken its message.
      const id = ruleIdOf(item, index, source)
      if (item.id === "placeholder") local.push(`rules[${index}].id "placeholder" is reserved for the built-in redaction placeholder rule, using "${id}"`)
      rules.push({
        id,
        verdict,
        reason: typeof item.reason === "string" ? item.reason : `custom rule ${index}${source.label === undefined ? "" : ` of the ${source.label}`}`,
        pattern: compiled,
        tools,
      })
    })
  }
  warnings.push(...local.map((line) => (source.label === undefined ? line : `${source.label}: ${line}`)))
  return rules
}

/** The global or system declaration keeps this delay, or a longer one: a project's shorter delay only hardens. */
const remembersAtLeast = (minutes: number) => (declaration: Readonly<Record<string, unknown>>) => (rememberOption(declaration.rememberConfirmations, []) ?? 0) >= minutes

/** `after` on this rule makes a finding of it less severe than `before`, from the real policy functions. */
const weakens = (rule: string, before: RuleOverride, after: RuleOverride) => {
  const [was, is] = [before, after].map((setting) => outcomes(applied(DEFAULT_STATE, `rule:${rule}`, setting)))
  return is!.some((value, index) => value < was![index]!)
}

/** Settings of the decision model as the client uses them. */
const judge = (config: ModelConfig | undefined) =>
  config && JSON.stringify([normalizedURL(config.baseURL), config.model, config.protocol, config.timeoutMs, config.apiKey, Object.entries(config.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]).sort()])

/** A higher value of these lets more through; a higher `minConfidence` asks more (`interpret`, model/questions.ts). */
const RISING_THRESHOLDS: readonly (keyof Thresholds)[] = ["denyNoul", "askNoul", "askExfiltration", "denyRisk", "askRisk"]
const weakerThreshold = (key: keyof Thresholds, project: number, global: number) => (RISING_THRESHOLDS.includes(key) ? project > global : project < global)

/** Way to relax one of these for one project: they have no `guard set` and no `projects` section. */
const BY_TRUST = "for this project: trustedProjects, in the global configuration"
/** Read from the global sources by `scopeLayers` and `resolveVersion`, whatever the options hold. */
const LAYERED_KEYS = ["agents", "projects", "trustedProjects"]

/**
 * What the plugin gets without a project's options: the system entry's when it declares the plugin (loaded last by OpenCode,
 * nothing replaces it), else the global one's, `{file:…}` replaced. `undefined`: nothing declared, or not readable.
 */
function heldOptions(declarations: readonly PluginDeclaration[] | string, failed: boolean, warnings: string[]): { readonly resolved: Options; readonly written: Options } | undefined {
  const unread = "settings of the global configuration not kept: it could not be read"
  if (typeof declarations === "string") {
    if (failed) warnings.push(unread)
    return undefined
  }
  const source = declarations.find((entry) => entry.label === "system" && entry.options) ?? declarations.find((entry) => entry.label === "global" && entry.options)
  if (!source) {
    if (declarations.some((entry) => entry.unreadable || entry.reason === "it is not valid JSON")) warnings.push(unread)
    return undefined
  }
  const written = source.options!
  try {
    const resolved = source.resolved ? source.resolved() : written
    if (resolved) return { resolved, written }
  } catch {}
  warnings.push(unread)
  return undefined
}

/**
 * The options that count: a key the project leaves out keeps the global side's value, `rules`, `secretPatterns` and the
 * entries of `ruleOverrides` and `thresholds` add up, and what the project may not choose stays the global side's. A value
 * equal to the global side's changes nothing: without a project, the options are returned as they came. With a `decision`
 * on the global side, a threshold or `maxStateChars` it leaves out is compared with its default: that default is what its
 * model is judged by. Relaxations with a check of their own (`profile`, `localAsks`, `selfProtectionByModel`, switches, `exceptions`, `allowlist`, `uploadAllowlist`, `redactionOff`,
 * `unprotectedAgent`, `rememberConfirmations`, the checks' settings) are refused by it, with one warning.
 */
function laidOverHeld(given: Options, { resolved: held, written }: { readonly resolved: Options; readonly written: Options }, globalFiles: readonly GuardFile[], trusted: () => boolean, warnings: string[]): Options {
  const options: Record<string, unknown> = { ...given }
  /** Set by the project: not left out, and not the global side's value (the CLI reads it as written). */
  const posed = (key: string) => !isEmpty(given[key]) && ![held, written].some((source) => JSON.stringify(given[key]) === JSON.stringify(source[key]))
  for (const key of OPTION_KEYS) if (!LAYERED_KEYS.includes(key) && isEmpty(given[key]) && held[key] !== undefined) options[key] = held[key]
  if (posed("ruleOverrides") && isRecord(held.ruleOverrides)) {
    if (isRecord(given.ruleOverrides)) options.ruleOverrides = laidOverrides(given.ruleOverrides, held.ruleOverrides, warnings)
    else {
      warnings.push("ruleOverrides must be an object, ignored: the global configuration's stay")
      options.ruleOverrides = held.ruleOverrides
    }
  }
  if (posed("rules") && (Array.isArray(held.rules) || Array.isArray(given.rules))) options.rules = addedRules(given.rules, held, globalFiles, warnings)
  if (posed("secretPatterns") && Array.isArray(held.secretPatterns)) options.secretPatterns = addedPatterns(given.secretPatterns, held.secretPatterns, warnings)
  const judged = parseDecision(held.decision, "decision", []) !== undefined
  if (posed("thresholds") && (isRecord(held.thresholds) || judged)) options.thresholds = laidThresholds(given.thresholds, held, judged, trusted, warnings)
  if (trusted()) return options
  if (posed("decision") && held.decision !== undefined && judge(parseDecision(given.decision, "decision", [])) !== judge(parseDecision(held.decision, "decision", []))) {
    warnings.push(`decision ignored: a project does not choose its decision model, the global configuration's stays; ${BY_TRUST}`)
    options.decision = held.decision
  }
  if (posed("askAs") && askAsOption(given.askAs, []) === "ask" && askAsOption(held.askAs, []) === "deny") {
    warnings.push(`askAs "ask" ignored: the global configuration asks for "deny"; ${BY_TRUST}`)
    options.askAs = held.askAs
  }
  // Both ways change the verdict: cut shorter, the model no longer reads the end of an input; longer, it is less accurate
  // and a script no longer gets the local reading.
  if (posed("maxStateChars") && (held.maxStateChars !== undefined || judged) && maxStateCharsOption(given.maxStateChars, []) !== maxStateCharsOption(held.maxStateChars, [])) {
    warnings.push(`maxStateChars ignored: a project does not choose what the decision model reads, the global configuration's value stays; ${BY_TRUST}`)
    options.maxStateChars = held.maxStateChars
  }
  return options
}

/** The project's settings of rules over the global side's: one that would not apply leaves the global side's in place. */
function laidOverrides(given: Readonly<Record<string, unknown>>, held: Readonly<Record<string, unknown>>, warnings: string[]): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...held }
  for (const [rule, value] of Object.entries(given)) {
    const check: string[] = []
    if (!Object.hasOwn(held, rule) || ruleOverridesOption({ [rule]: value }, [], check).has(rule)) merged[rule] = value
    else warnings.push(...check.map((line) => `${line}: the global configuration's setting stays`))
  }
  return merged
}

/**
 * The project's thresholds over the global side's: one at least as strict counts, a weaker one stays the global side's, an
 * empty or invalid one does not take its place. With a `decision` there, a threshold it leaves out counts as its default.
 */
function laidThresholds(given: unknown, held: Options, judged: boolean, trusted: () => boolean, warnings: string[]): unknown {
  if (!isRecord(given)) {
    warnings.push("invalid value for thresholds (object expected): the global configuration's stay")
    return held.thresholds
  }
  const values = isRecord(held.thresholds) ? held.thresholds : {}
  const merged: Record<string, unknown> = { ...values, ...given }
  const restore = (key: string) => {
    if (Object.hasOwn(values, key)) merged[key] = values[key]
    else delete merged[key]
  }
  const unusable = THRESHOLD_KEYS.filter((key) => {
    const check: string[] = []
    thresholdValue(key, given[key], check)
    return Object.hasOwn(values, key) && Object.hasOwn(given, key) && (isEmpty(given[key]) || check.length > 0)
  })
  unusable.forEach(restore)
  if (unusable.length) warnings.push(`thresholds ${unusable.join(", ")} ignored: empty or invalid, the global configuration's stay`)
  if (trusted()) return merged
  const [global, project] = [thresholdsOption(values, []), thresholdsOption(merged, [])]
  const weaker = THRESHOLD_KEYS.filter((key) => (judged || Object.hasOwn(values, key)) && weakerThreshold(key, project[key], global[key]))
  weaker.forEach(restore)
  if (weaker.length) warnings.push(`thresholds ${weaker.join(", ")} ignored: less strict than the global configuration; ${BY_TRUST}`)
  return merged
}

const WAIVED_BY_RULE = ["ruleOverrides", "exceptions"]

/** Rules named by a `ruleOverrides` or `exceptions` anywhere in these options: at the top, or in a section. */
function settingIds(value: unknown): string[] {
  if (!isRecord(value)) return []
  return Object.entries(value).flatMap(([key, item]) => (WAIVED_BY_RULE.includes(key) && isRecord(item) ? Object.keys(item) : settingIds(item)))
}

/**
 * The global side's rules, then the project's: a rule of the project never replaces one of the same identifier, nor takes
 * the identifier of a built-in rule the global side sets, in its entry or a global guard.json, at the top or in a section
 * (its setting would no longer apply). Written without an identifier, a rule gets one from its place in this list, so it
 * collides with none.
 */
function addedRules(given: unknown, held: Options, globalFiles: readonly GuardFile[], warnings: string[]): unknown[] {
  const global: readonly unknown[] = Array.isArray(held.rules) ? held.rules : []
  if (!Array.isArray(given)) {
    warnings.push("rules must be an array, ignored: the global configuration's stay")
    return [...global]
  }
  const ids = new Set(global.flatMap((item, index) => (isRecord(item) ? [ruleIdOf(item, index)] : [])))
  const settings = [held, ...globalFiles.map((file) => file.data)].flatMap(settingIds)
  const written = new Set(global.map((item) => JSON.stringify(item)))
  const ignored: string[] = []
  const added = given.filter((item) => {
    if (written.has(JSON.stringify(item))) return false
    const id = isRecord(item) && typeof item.id === "string" ? item.id : undefined
    if (id === undefined || (!ids.has(id) && !settings.includes(id))) return true
    ignored.push(JSON.stringify(id))
    return false
  })
  if (ignored.length) warnings.push(`rules ${[...new Set(ignored)].join(", ")} ignored: the global configuration uses the identifier, and its setting stays; rename the rule in the project`)
  return [...global, ...added]
}

/** The global side's patterns, then the project's new ones: a project adds, and never sets one aside. */
function addedPatterns(given: unknown, held: readonly unknown[], warnings: string[]): unknown[] {
  if (!Array.isArray(given)) {
    warnings.push("secretPatterns must be an array, ignored: the global configuration's stay")
    return [...held]
  }
  const key = (item: unknown) => {
    const entry = isRecord(item) ? item : { pattern: item }
    return JSON.stringify([typeof entry.type === "string" ? entry.type : "custom", entry.pattern])
  }
  const active = new Set(held.filter((item) => !isRecord(item) || item.enabled !== false).map(key))
  const added = new Set<string>()
  let aside = false
  const fresh = given.filter((item) => {
    const name = key(item)
    if (active.has(name)) {
      aside ||= isRecord(item) && item.enabled === false
      return false
    }
    if (added.has(name)) return false
    added.add(name)
    return true
  })
  if (aside) warnings.push("secretPatterns: an entry of the global configuration set aside by the project ignored: it stays active; only the global configuration changes it")
  return [...held, ...fresh]
}

/**
 * `env` is only used for the default log path: configuration comes solely from `options`. `declared`: plugin entries
 * of the global and system configurations, read only if a relaxation is requested (absent or failing: relaxations
 * ignored).
 */
export function parseConfig(
  given: Options,
  env: Record<string, string | undefined> = {},
  declared?: () => readonly PluginDeclaration[],
  inputs?: ScopeInputs,
): { config: GuardConfig; warnings: string[] } {
  const warnings: string[] = []
  warnUnknown(given, OPTION_KEYS, "", warnings)
  let declarations: readonly PluginDeclaration[] | string | undefined
  let failed = false
  const loaded = () => {
    if (declarations === undefined)
      try {
        declarations = declared?.() ?? "the global configuration was not checked"
      } catch {
        declarations = "the global and system configurations could not be read"
        failed = true
      }
    return declarations
  }
  const refusal = (matches: (options: Readonly<Record<string, unknown>>) => boolean): string | undefined => {
    const declarations = loaded()
    if (typeof declarations === "string") return declarations
    if (declarations.some((entry) => entry.options && matches(entry.options))) return undefined
    const found = declarations.map((entry) => `${entry.label} configuration: ${entry.options ? "it does not set this value" : entry.reason}`)
    return `a relaxation counts only if the global or system configuration sets it too (${found.join("; ")})`
  }
  let trustedAtStart: boolean | undefined
  const trusted = () => (trustedAtStart ??= inputs !== undefined && trustedProject(loaded(), inputs))
  // OpenCode hands one entry's options, whole: a project's entry replaces the global one's. What the global side sets is
  // read back here: `held` is what the plugin gets without a project, `options` what counts with this one.
  const global = heldOptions(loaded(), failed, warnings)
  const options = global ? laidOverHeld(given, global, inputs?.files.filter((file) => file.global) ?? [], trusted, warnings) : given
  const held = global?.resolved
  const thresholds = thresholdsOption(options.thresholds, warnings)

  const secretPatterns = secretPatternsOption(options.secretPatterns, warnings)
  const requestedOff = [...new Set(redactionOffOption(options[REDACTION_OFF], "", warnings))]

  const rules = rulesOption(options.rules, warnings)

  // Relaxations (`profile`, rules set to `off`, `ask` or `model`, `localAsks: "model"`, `selfProtectionByModel`, a switch
  // at `false`): a project's opencode.json can replace the plugin's options, so each one is kept only if the global or system
  // configuration declares the plugin with the same value (`deny`: from anywhere). At the slightest doubt, the relaxation
  // is ignored, and what the global side sets stays.
  const overrides = ruleOverridesOption(options.ruleOverrides, rules, warnings)
  const remember = rememberOption(options.rememberConfirmations, warnings)
  const wanted = profileValue(options.profile)
  if (wanted === null) warnings.push(`invalid value for profile (${shown(options.profile)}), using "standard"`)
  let profile: Profile = wanted ?? "standard"
  // Settings and questions of the output and prompt checks: a project's opencode.json could weaken a check without it
  // showing (a threshold of 1, a question rewritten): kept only when the global or system configuration sets the same
  // value; otherwise the defaults, with the check still on. A check switched on without settings, or kept on over a
  // refused `false`, has the global side's.
  const heldCheck = <T extends { custom: boolean }>(name: "outputCheck" | "promptCheck", read: (value: unknown, warnings: string[]) => T | undefined, defaults: T): T => {
    // A value read from another file is not certified: not even the global side's own options keep it.
    if (!global || JSON.stringify(global.written[name] ?? null).includes("{file:")) return defaults
    const settings = read(global.resolved[name], [])
    return settings?.custom ? settings : defaults
  }
  const guardedCheck = <T extends { explicit: boolean; custom: boolean }>(name: "outputCheck" | "promptCheck", parsed: T | undefined, kept: T): T | undefined => {
    if (!parsed?.custom) return parsed && kept.custom ? { ...kept, explicit: parsed.explicit } : parsed
    const why = refusal((declared) => JSON.stringify(declared[name]) === JSON.stringify(options[name]))
    if (why === undefined) return parsed
    warnings.push(`${name} settings ignored, ${kept.custom ? "the global configuration's stay" : "defaults used"}: ${why.replace("a relaxation counts", "they count")}`)
    return { ...kept, explicit: parsed.explicit }
  }
  // Exceptions and memory of confirmations: relaxations too, each exception on its own (rule, real path). A project's
  // opencode.json may replace the options: outside a project trusted at startup, a path is resolved only when a global or
  // system declaration lists it as written (the paths a repository chose are not consulted otherwise).
  const unretained = (rule: string, path: string) => (trusted() ? undefined : refusal((declaration) => listsPath(declaration, rule, path)))
  const exceptions = exceptionsOption(options.exceptions, rules, inputs, warnings, unretained)
  // Settings by agent and by project: inputs read once (global and system files read now); when a guard.json file,
  // `agents`, `projects` or `trustedProjects` exists, the layered resolution replaces the checks below, whose warnings
  // are then dropped.
  // The decision model allows an ask only with the global sources' address and model (user's decision): read here.
  const decision = parseDecision(options.decision, "decision", warnings)
  const maxStateChars = maxStateCharsOption(options.maxStateChars, warnings)
  // Built-in formats turned off: a relaxation (rules, wire, the model's view), counted only when the global or system
  // configuration turns them off too.
  const disabledPatterns = requestedOff.filter((type) => {
    const why = refusal((declared) => redactionOffOption(declared[REDACTION_OFF], "", []).includes(type))
    if (why) warnings.push(`${REDACTION_OFF}: turning off the built-in format ${type} ignored: ${why}`)
    return !why
  })
  // The agent that switches every check off: never from a project, even a trusted one, like an agent's relaxations. In
  // `warnings`, not `certification`: with a guard.json file or a section, nothing else reports it.
  let unprotectedAgent = unprotectedAgentOption(options.unprotectedAgent, warnings)
  if (unprotectedAgent !== undefined) {
    const why = refusal((declared) => unprotectedAgentOption(declared.unprotectedAgent, []) === unprotectedAgent)
    if (why) {
      warnings.push(`unprotectedAgent ignored: ${why}`)
      unprotectedAgent = unprotectedAgentOption(held?.unprotectedAgent, [])
    }
  }
  // What stays protected under that agent: from the same sources only, any other value (a project's, even stricter) is
  // ignored and the global side's stays.
  let unprotectedExcept = unprotectedExceptOption(options.unprotectedExcept, warnings)
  if (options.unprotectedExcept !== undefined) {
    const same = (declared: Readonly<Record<string, unknown>>) => unprotectedExceptOption(declared.unprotectedExcept, []).join() === unprotectedExcept.join()
    const why = refusal(same)
    if (why) {
      warnings.push(`unprotectedExcept ignored: ${why.replace("a relaxation counts", "it counts")}`)
      unprotectedExcept = unprotectedExceptOption(held?.unprotectedExcept, [])
    }
  }
  // Strings never redacted: a relaxation of every rule on secrets and of what the model and the log see, kept in a project
  // trusted at startup, otherwise each only when a global or system declaration lists it too (never quoted).
  const requestedAllowlist = allowlistOption(options.allowlist, warnings)
  const allowlist = requestedAllowlist.filter(
    (item) => trusted() || !refusal((declaration) => allowlistOption(declaration.allowlist, []).includes(item)),
  )
  if (allowlist.length < requestedAllowlist.length) {
    const dropped = requestedAllowlist.length - allowlist.length
    warnings.push(`allowlist: ${dropped} ${dropped === 1 ? "entry" : "entries"} ignored: ${refusal(() => false)}`)
  }
  // Upload destinations the `upload` rule does not ask about: a relaxation like the others (it lifts a confirmation),
  // each entry counted only when a global or system declaration lists it too, or in a project trusted at startup.
  // Comparison is between entries as written: a spelling difference fails closed here, before matching.
  const requestedUploads = uploadAllowlistOption(options.uploadAllowlist, warnings)
  const keptUploads = requestedUploads.filter(
    (item) => trusted() || !refusal((declaration) => uploadAllowlistOption(declaration.uploadAllowlist, []).includes(item)),
  )
  if (keptUploads.length < requestedUploads.length) {
    const dropped = requestedUploads.length - keptUploads.length
    warnings.push(`uploadAllowlist: ${dropped} ${dropped === 1 ? "entry" : "entries"} ignored: ${refusal(() => false)}`)
  }
  const uploadAllowlist = compileUploadTargets(keptUploads)
  const modelUndeclared = decision ? undeclaredModel(loaded(), { decision, maxStateChars, thresholds, secretPatterns, disabledPatterns }) : "no decision model"
  const layers = inputs && scopeLayers(options, { rules, overrides: new Map(overrides), exceptions, remember, profile, refusal, declarations: loaded(), modelUndeclared }, inputs, warnings)
  const version = layers && (inputs!.files.length > 0 || layers.keyed) ? resolveVersion(layers, inputs!.files) : undefined
  const certification = version ? [] : warnings
  if (profile !== "standard") {
    const why = refusal((declaration) => profileValue(declaration.profile) === profile)
    if (why) {
      certification.push(`profile "${profile}" ignored: ${why}`)
      profile = "standard"
    }
  }
  const asks = localAsksValue(options.localAsks)
  if (asks === null) warnings.push(`invalid value for localAsks (${shown(options.localAsks)}), using "ask"`)
  let localAsksByModel = asks === "model"
  if (localAsksByModel) {
    const why = refusal((declaration) => localAsksValue(declaration.localAsks) === "model")
    if (why) {
      certification.push(`localAsks "model" ignored: ${why}`)
      localAsksByModel = false
    }
  }
  let selfProtectionByModel = bool(options.selfProtectionByModel, false, "selfProtectionByModel", warnings)
  if (selfProtectionByModel) {
    const why = refusal((declaration) => bool(declaration.selfProtectionByModel, false, "", []))
    if (why) {
      certification.push(`selfProtectionByModel ignored: ${why}`)
      selfProtectionByModel = false
    }
  }
  const excepted = new Map<string, Set<string>>()
  for (const [rule, path] of exceptions) {
    const why = refusal((declaration) => declaresException(declaration, rules, inputs!, rule, path))
    if (why) certification.push(`exceptions.${rule} ${JSON.stringify(path)} ignored: ${why}`)
    else excepted.set(rule, new Set([...(excepted.get(rule) ?? []), path]))
  }
  let rememberMinutes = remember ?? 0
  if (rememberMinutes > 0) {
    const why = refusal(remembersAtLeast(rememberMinutes))
    if (why) {
      certification.push(`rememberConfirmations ${rememberMinutes} ignored: ${why}${forProject(inputs?.project, `guard set rememberConfirmations ${rememberMinutes}`)}`)
      rememberMinutes = rememberOption(held?.rememberConfirmations, []) ?? 0
    }
  }
  // What the global side sets and the rule accepts: a value it refused itself is no reference.
  const heldOverrides = ruleOverridesOption(held?.ruleOverrides, rules, [])
  for (const [rule, setting] of overrides) {
    const kept = heldOverrides.get(rule)
    if (setting === "model" && RULE_FEATURES.get(rule) === "always" && !selfProtectionByModel) {
      certification.push(`ruleOverrides.${rule} "model" ignored: this rule is always active ("model" needs selfProtectionByModel)`)
      if (kept === "deny") overrides.set(rule, kept)
      else overrides.delete(rule)
      continue
    }
    // Turning on a rule that is off by default only hardens, unless the global side already sets it; at least as strict as
    // what the global side sets for this rule, too.
    if (setting === "deny" || (kept ? !weakens(rule, kept, setting) : OFF_BY_DEFAULT_RULES.has(rule) && setting !== "off")) continue
    const why = refusal((declaration) => isRecord(declaration.ruleOverrides) && overrideValue(declaration.ruleOverrides[rule]) === setting)
    if (why) {
      // `off` refused on a rule that stays off anyway: nothing was ignored.
      if (kept || !OFF_BY_DEFAULT_RULES.has(rule) || ruleEnabled(rule, version?.base.policy))
        certification.push(`ruleOverrides.${rule} "${overrideValue((options.ruleOverrides as Record<string, unknown>)[rule])}" ignored: ${why}`)
      if (kept) overrides.set(rule, kept)
      else overrides.delete(rule)
    }
  }

  // Model settings placed under the switch (confusion between the two names): dedicated message, never taken as configuration.
  const misplaced = isRecord(options.decisionModel)
  if (misplaced) warnings.push('decisionModel is an on/off switch (true or false); the decision model settings go under "decision"')
  const defaultOf = (name: string) => !(profile === "credentials-only" && CREDENTIALS_ONLY_OFF.has(name))
  const parsed = Object.fromEntries(
    FEATURE_NAMES.map((name) => [name, bool(name === "decisionModel" && misplaced ? undefined : options[name], defaultOf(name), name, warnings)]),
  ) as unknown as Record<(typeof FEATURE_NAMES)[number], boolean>
  // Without layers, a protection switched off by the options is a relaxation like the others; a default of the profile
  // retained is not, unless the global side turns on what its profile leaves off. With layers, `resolveVersion` decides,
  // and also reads the `projects` sections.
  const keptOff = (name: string) => {
    const why = switchRefusal(refusal, name, false, inputs?.project)
    if (why) certification.push(`${name} false ignored: ${why}`)
    return !why
  }
  const heldOn = (name: string) => held !== undefined && bool(held[name], false, name, [])
  if (!version) for (const name of FEATURE_NAMES) if (!parsed[name] && (defaultOf(name) || heldOn(name)) && !keptOff(name)) parsed[name] = true
  // Layered: every switch is that of the startup version.
  if (version) warnings.push(...version.warnings)
  const base = version?.base
  const features: Features = base
    ? {
        ...parsed,
        dangerousCommands: base.policy.dangerousCommands,
        sensitiveFiles: base.policy.sensitiveFiles,
        decisionModel: base.decisionModel,
        scripts: base.scripts,
        redactOutputs: version!.switches.redactOutputs,
        redactPrompt: version!.switches.redactPrompt,
        redactWire: version!.switches.redactWire,
      }
    : parsed
  // A check turned off counts like a switch; a check turned back on by a `projects` section, or kept on over a project's
  // refused `false`, starts from the global side's settings, else from the defaults.
  const finalCheck = <T extends { explicit: boolean; custom: boolean }>(name: "outputCheck" | "promptCheck", requested: T | undefined, kept: T): T | undefined => {
    const on = version ? version.switches[name] : requested !== undefined || !keptOff(name)
    return on ? (requested ?? kept) : undefined
  }
  const [outputHeld, promptHeld] = [heldCheck("outputCheck", outputCheckOption, DEFAULT_OUTPUT_CHECK), heldCheck("promptCheck", promptCheckOption, DEFAULT_PROMPT_CHECK)]
  // Without layers: switched on by the system configuration when it declares the plugin, otherwise by the global file
  // (absent: on).
  const modelGrants = base ? base.modelGrants : modelUndeclared === undefined && (systemSwitch(loaded()) ?? modelSwitchedOn(entryOf(loaded(), "global") ?? {}))
  const modelWithheld = modelGrants
    ? undefined
    : (modelUndeclared ?? `the ${systemSwitch(loaded()) === false ? "system" : "global"} configuration turns it off (decisionModel or profile), and this project is not trusted`)

  return {
    config: {
      decision,
      thresholds,
      features,
      profile: version?.profile ?? profile,
      policy: base?.policy ?? rulePolicy({ ...features, localAsksByModel, selfProtectionByModel }, overrides, { exceptions: excepted, rememberMinutes }),
      redactPrompt: features.redactPrompt,
      debug: bool(options.debug, false, "debug", warnings),
      askAs: askAsOption(options.askAs, warnings),
      logFile: logFileOption(options.logFile, env, warnings),
      maxStateChars,
      cacheTtlMs: num(options.cacheTtlMs, 600_000, "cacheTtlMs", warnings, 0, MAX_CACHE_TTL_MS),
      cacheMax: num(options.cacheMax, 500, "cacheMax", warnings, 0, MAX_CACHE_ENTRIES),
      secretPatterns,
      disabledPatterns,
      allowlist,
      uploadAllowlist,
      rules,
      ...(unprotectedAgent === undefined ? {} : { unprotectedAgent }),
      ...(unprotectedExcept.length ? { unprotectedExcept } : {}),
      outputCheck: finalCheck("outputCheck", guardedCheck("outputCheck", outputCheckOption(options.outputCheck, warnings), outputHeld), outputHeld),
      promptCheck: finalCheck("promptCheck", guardedCheck("promptCheck", promptCheckOption(options.promptCheck, warnings), promptHeld), promptHeld),
      ...(layers ? { layers } : {}),
      ...(version ? { version } : {}),
      modelGrants,
      ...(modelWithheld === undefined ? {} : { modelWithheld }),
      decisionAddress: declaredDecision(options)?.baseURL,
    },
    warnings,
  }
}

// Settings by agent and by project (`guard.json`, `agents`, `projects`, `trustedProjects`). Two layers: the global one
// (global file < global guard.json < `projects` sections matching the session directory, then their sections of the
// main agent and of the subagent) and the project one (what the effective options change from the global file < the
// project guard.json files, then their sections), laid over it key by key: for a project that is not trusted, a key
// that would make any finding less severe is dropped with a warning, whatever its source in the project layer.

/** Policy settings: the only ones a guard.json file, an `agents` section or a `projects` section accepts. */
export const POLICY_KEYS = ["profile", "ruleOverrides", "localAsks", "selfProtectionByModel", "dangerousCommands", "sensitiveFiles", "scripts", "decisionModel"]
const POLICY_SWITCHES = ["dangerousCommands", "sensitiveFiles", "scripts", "decisionModel"] as const
type PolicySwitch = (typeof POLICY_SWITCHES)[number]
/** Read only from the global sources (global file, system file, global guard.json): a project cannot trust itself. */
const GLOBAL_ONLY_KEYS = ["trustedProjects", "projects"]
/** Built-in formats turned off, a key of the global guard.json only (`guard redaction off <format>` writes it). */
export const REDACTION_OFF = "redactionOff"

/** `redactionOff` (plugin options, global guard.json): built-in format names; the others are reported and ignored. */
export function redactionOffOption(value: unknown, label: string, warnings: string[]): string[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) {
    warnings.push(`${label ? `${label}: ` : ""}${REDACTION_OFF} must be an array of built-in format names, ignored`)
    return []
  }
  return value.flatMap((type, index) => {
    const where = `${label ? `${label}: ` : ""}${REDACTION_OFF}[${index}]`
    if (typeof type !== "string" || !type) warnings.push(`${where} ignored: a format name expected`)
    else if (OPENCODE_FORMAT_SUMMARIES.has(type)) warnings.push(`${where} ignored: the built-in format ${type} cannot be turned off`)
    else if (!FORMAT_SUMMARIES.has(type)) warnings.push(`${where} ignored: no built-in format named ${type}`)
    else return [type]
    return []
  })
}

/** Protections an `agents` section may switch off for that agent: the only keys of the plugin options it accepts. */
export const RELAX_SWITCHES = ["redactOutputs", "redactPrompt", "redactWire", "outputCheck", "promptCheck"] as const
export type RelaxSwitch = (typeof RELAX_SWITCHES)[number]
const CHECK_SWITCHES: readonly string[] = ["outputCheck", "promptCheck"]
/** Every switch resolved by layers: the policy ones differ by agent, the others hold for the whole project. */
type LayeredSwitch = PolicySwitch | RelaxSwitch
const LAYERED_SWITCHES: readonly LayeredSwitch[] = [...POLICY_SWITCHES, ...RELAX_SWITCHES]

/** A switch as a source reads: its value, or what its profile gives (checks: on unless turned off). */
function switchIn(source: Readonly<Record<string, unknown>>, name: string): boolean {
  if (CHECK_SWITCHES.includes(name)) return checkRequested(source[name])
  return flag(source[name]) ?? !(profileValue(source.profile) === "credentials-only" && CREDENTIALS_ONLY_OFF.has(name))
}

/** A switch as a section writes it; `undefined` not set, `null` invalid. A check takes only on or off here. */
function switchFlag(name: RelaxSwitch, value: unknown): boolean | undefined | null {
  if (!CHECK_SWITCHES.includes(name)) return flag(value)
  if (isEmpty(value)) return undefined
  return !checkRequested(value) ? false : explicitlyOn(value) ? true : null
}

type Refusal = (matches: (options: Readonly<Record<string, unknown>>) => boolean) => string | undefined

/** A path as one word of a command to copy: quoted unless all its characters are harmless to a shell. */
const shellWord = (path: string) => (/^[\w./+@%:=,-]+$/.test(path) ? path : `'${path.replaceAll("'", "'\\''")}'`)

/** The directory is part of the command: without it, `--project` means the terminal's own directory. */
const forProject = (project: string | undefined, command: string) => `; for this project: ${command} --project${project === undefined ? "" : ` ${shellWord(project)}`}`

/** Why a switch's value is not declared by the global or system configuration, with what to do about it. */
function switchRefusal(refusal: Refusal, name: string, value: boolean, project: string | undefined): string | undefined {
  const why = refusal((declaration) => switchIn(declaration, name) === value)
  return why && `${why}${forProject(project, `guard set ${name} ${value}`)}`
}
const RELAX_KEYS = ["guard", ...RELAX_SWITCHES, "models"]
/** Agents OpenCode runs by itself or that every session may reach: never relaxed. */
const BUILTIN_AGENTS = ["build", "plan", "general", "explore", "title", "compaction", "summary"]

/** What the global sources relax for one agent (`agents.<id>`), read per request by `scopes.ts`. */
export interface AgentRelaxation {
  /** `"guard": "off"`: nothing checked and nothing redacted, like `unprotectedAgent`. */
  readonly guardOff: boolean
  readonly off: ReadonlySet<RelaxSwitch>
  /** Provider/model the relaxation is limited to; absent: any model; empty (invalid list): none. */
  readonly models?: readonly string[]
  /** Source of each key, for `guard show`. */
  readonly origins: ReadonlyMap<string, string>
}

/** Settings of one call: rule policy, decision model, checks of scripts written then run. */
export interface Scope {
  readonly policy: ActiveRules
  readonly decisionModel: boolean
  readonly scripts: boolean
  /** The decision model may allow an ask (`GuardConfig.modelGrants`). */
  readonly modelGrants: boolean
}

/** A guard.json file present (`guard-file.ts`): its content, or why it is ignored as a whole. */
export interface GuardFile {
  readonly label: string
  readonly global: boolean
  /** Project file: the directory holding its `.opencode` (its own trust decides whether it may relax). */
  readonly dir?: string
  readonly data?: Readonly<Record<string, unknown>>
  readonly reason?: string
}

/** Inputs of `parseConfig` for these settings (`setupGuard`). */
export interface ScopeInputs {
  readonly files: readonly GuardFile[]
  /** Real path of the session directory, read once at startup; unknown: no `projects` section matches, not trusted. */
  readonly project?: string
  /** Real path of a listed directory or file; missing or unreadable: `undefined`. */
  readonly realPath: (path: string) => string | undefined
  /** A real path names a regular file (exceptions); absent: no exception can be checked. */
  readonly regularFile?: (real: string) => boolean
  /** Origin shown for the keys of the effective options (`guard show`); absent: plugin options. */
  readonly origin?: string
}

/** What a source or a section sets: `rule:<id>` (`none`: setting removed), `localAsks`, `selfProtectionByModel`, a switch. */
type Entries = ReadonlyMap<string, string | boolean>
interface Section {
  readonly entries: Entries
  readonly profile?: Profile
  /** Source and section, for `guard show`. */
  readonly label: string
  /** `agents.<id>` only: the keys of `RELAX_KEYS` it sets. */
  readonly relax?: ReadonlyMap<string, boolean | string | readonly string[]>
}
interface ProjectSection {
  readonly dir: string
  readonly label: string
  readonly top: Section
  readonly agents: ReadonlyMap<string, Section>
}
/** Global file, system file or guard.json: top level, `agents` sections, and for a global source `projects` and `trustedProjects`. */
interface Source {
  readonly label: string
  readonly top: Section
  readonly agents: ReadonlyMap<string, Section>
  readonly projects: readonly ProjectSection[]
  readonly trusted: readonly string[]
}

/**
 * One key of the project layer; `certify`: why a global source does not declare it (`undefined`: it does); `trusted`: its
 * source is in a trusted directory.
 */
interface Op {
  readonly key: string
  readonly value: string | boolean
  readonly text: string
  readonly label?: string
  readonly certify?: () => string | undefined
  readonly trusted?: boolean
}

/** What the effective options change from the global file; the profile and switches need the version's trust. */
interface EffectiveChanges {
  readonly profile: Profile
  readonly globalProfile: Profile
  readonly certifyProfile: () => string | undefined
  readonly switches: Partial<Record<LayeredSwitch, boolean>>
  readonly globalSwitches: Partial<Record<LayeredSwitch, boolean>>
  /** Loaded last, the system configuration keeps the last word on what it sets, whatever the global file repeats. */
  readonly systemSwitches: Partial<Record<LayeredSwitch, boolean>>
  /** Why a global source does not declare a switch's value. */
  readonly certifySwitch: (name: LayeredSwitch, value: boolean) => string | undefined
  readonly ops: readonly Op[]
  readonly agents: ReadonlyMap<string, readonly Op[]>
  /** The effective options' `agents` sections, as they were written. */
  readonly agentSections: ReadonlyMap<string, Section>
  /** Origin of their keys (`ScopeInputs.origin`). */
  readonly label?: string
}

/** Inputs of the layered resolution that stay the same while the plugin runs. */
export interface Layers {
  readonly rules: readonly CustomRule[]
  readonly globalFile: Source
  readonly systemFile: Source
  readonly effective: EffectiveChanges
  readonly project?: string
  readonly realPath: (path: string) => string | undefined
  readonly regularFile?: (real: string) => boolean
  /** `agents`, `projects` or `trustedProjects` in the effective options or the global or system file. */
  readonly keyed: boolean
  /** Why the effective decision model's address or model is not one a global source declares; absent: it is. */
  readonly modelUndeclared?: string
  /** The system configuration's switch of the model, when it declares the plugin: it decides over the global stack. */
  readonly systemModel?: boolean
}

/** Resolved settings of one version (startup, then each change of a guard.json file). */
export interface Version {
  readonly base: Scope
  /** Main agent and subagent whose sections count, agent of the call whose sections only harden (not the recorded one). */
  scope(main: string | undefined, sub: string | undefined, call: string | undefined): Scope
  /** Agents with a section in some source. */
  readonly agents: ReadonlySet<string>
  /** What the global sources relax, by agent; absent: nothing. */
  readonly relaxations?: ReadonlyMap<string, AgentRelaxation>
  /** Some scope checks scripts: the files written are tracked. */
  readonly tracking: boolean
  readonly profile: Profile
  readonly trusted: boolean
  readonly warnings: readonly string[]
  /** Logged at the error level: rules of the global guard.json read last and kept in force while it cannot be used. */
  readonly errors?: readonly string[]
  /** The user's rules in force: the plugin options', then the global guard.json's. */
  readonly rules: readonly CustomRule[]
  /** The global guard.json's (read now, or kept while it cannot be used); absent: none. */
  readonly guardRules?: readonly CustomRule[]
  /**
   * The global guard.json's entries discarded now, by identifier, none read under it ("all": its `rules` is not a list):
   * a running plugin may keep the rule it read last under each, which a version without `previous` cannot see.
   */
  readonly mayKeep?: readonly string[] | "all"
  /** Sources, sections and trust, for the log. */
  readonly summary: string
  /** Built-in formats turned off by the global guard.json (`redactionOff`), on top of `secretPatterns`; absent: none. */
  readonly redactionOff?: readonly string[]
  /** Redaction switches and checks for this project: the hooks read them at startup, a later change counts from the next start. */
  readonly switches: Readonly<Record<RelaxSwitch, boolean>>
  /** Checks a `projects` section turns on, over a global file that turns them off; absent: none. */
  readonly sectionChecks?: readonly RelaxSwitch[]
  /** Trusted directories listed by the global sources (real paths, or `*`); `resolveVersion` only. */
  readonly listed?: readonly string[]
  /**
   * Policy settings in force for a main agent (none: the top level), with the source and section that set each one; then
   * the delay of `rememberConfirmations` (`off`, or minutes) and each exception retained (`exceptions.<rule>`, real path).
   */
  settings?(main: string | undefined): ReadonlyArray<{ readonly key: string; readonly value: string | boolean; readonly origin: string }>
}

interface PolicyState {
  readonly switches: Readonly<Record<LayeredSwitch, boolean>>
  readonly overrides: ReadonlyMap<string, RuleOverride>
  readonly localAsksByModel: boolean
  readonly selfProtectionByModel: boolean
  /** Exceptions of every source and section retained (they add up), and the delay of the memory of confirmations. */
  readonly exceptions: ReadonlyMap<string, ReadonlySet<string>>
  readonly rememberMinutes: number
  /** Key → source and section that set its value (`guard show`); absent: default. */
  readonly origins: ReadonlyMap<string, string>
}
const DEFAULT_STATE: PolicyState = {
  switches: { dangerousCommands: true, sensitiveFiles: true, scripts: true, decisionModel: true, redactOutputs: true, redactPrompt: true, redactWire: true, outputCheck: true, promptCheck: true },
  overrides: new Map(),
  localAsksByModel: false,
  selfProtectionByModel: false,
  exceptions: new Map(),
  rememberMinutes: 0,
  origins: new Map(),
}
/** Origin of a key of the effective options (project layer). */
const PLUGIN_OPTIONS = "plugin options"
/** Scopes kept per version (main agent, subagent, agent of the call). */
const MAX_SCOPES = 256

/** Boolean read like `bool`, without a default: `undefined` not set, `null` invalid. */
function flag(value: unknown): boolean | undefined | null {
  if (isEmpty(value)) return undefined
  if (typeof value === "boolean") return value
  const raw = text(value).toLowerCase()
  return raw === "true" || raw === "1" ? true : raw === "false" || raw === "0" ? false : null
}

function applied(state: PolicyState, key: string, value: string | boolean, origin?: string): PolicyState {
  const origins = new Map(state.origins)
  if (origin === undefined || value === "none") origins.delete(key)
  else origins.set(key, origin)
  if (key.startsWith("rule:")) {
    const overrides = new Map(state.overrides)
    if (value === "none") overrides.delete(key.slice(5))
    else overrides.set(key.slice(5), value as RuleOverride)
    return { ...state, overrides, origins }
  }
  if (key === "localAsks") return { ...state, localAsksByModel: value === "model", origins }
  if (key === "selfProtectionByModel") return { ...state, selfProtectionByModel: value === true, origins }
  if (key.startsWith(EXCEPTION_KEY)) {
    const [rule, path] = key.slice(EXCEPTION_KEY.length).split("\u0000") as [string, string]
    const exceptions = new Map(state.exceptions)
    exceptions.set(rule, new Set([...(state.exceptions.get(rule) ?? []), path]))
    return { ...state, exceptions, origins }
  }
  if (key === "rememberConfirmations") return { ...state, rememberMinutes: Number(value), origins }
  return { ...state, switches: { ...state.switches, [key]: value === true }, origins }
}

const scopeOf = (state: PolicyState, modelGrants = false): Scope => ({
  policy: rulePolicy(
    { dangerousCommands: state.switches.dangerousCommands, sensitiveFiles: state.switches.sensitiveFiles, localAsksByModel: state.localAsksByModel, selfProtectionByModel: state.selfProtectionByModel },
    state.overrides,
    { exceptions: state.exceptions, rememberMinutes: state.rememberMinutes },
  ),
  decisionModel: state.switches.decisionModel,
  scripts: state.switches.scripts,
  modelGrants,
})

/**
 * Outcome of every finding a setting can change, from the real policy functions: an ask and a deny of each built-in
 * rule (3 deny, 2 ask, 1 left to the decision model, 0 nothing), a call no rule matches (1 judged by the model, 0
 * allowed), the scripts run (1 checked, 0 not), and each redaction switch and check (1 on, 0 off).
 */
function outcomes(state: PolicyState): number[] {
  const { policy, decisionModel, scripts } = scopeOf(state)
  const result: number[] = []
  for (const rule of RULE_FEATURES.keys())
    for (const verdict of ["ask", "deny"] as const) {
      if (!ruleEnabled(rule, policy)) {
        result.push(0)
        continue
      }
      const finding: Finding = overridden({ verdict, rule, reason: "" } as Finding, policy)
      result.push(finding.verdict === "deny" ? 3 : entrusted(finding, policy).modelDecides !== undefined && decisionModel ? 1 : 2)
    }
  result.push(decisionModel ? 1 : 0, scripts ? 1 : 0, ...RELAX_SWITCHES.map((name) => (state.switches[name] ? 1 : 0)))
  return result
}

/** Rules, then `localAsks` and `selfProtectionByModel`, then the switches, `decisionModel` last (it may hand asks to the model). */
const rank = (key: string) => (key.startsWith("rule:") ? 0 : key === "localAsks" ? 1 : key === "selfProtectionByModel" ? 2 : 3 + POLICY_SWITCHES.indexOf(key as PolicySwitch))

/** An exception, or a memory delay longer than the one in place: a relaxation `outcomes` does not see (neither paths nor delay). */
const waives = (op: Op, state: PolicyState) => op.key.startsWith(EXCEPTION_KEY) || (op.key === "rememberConfirmations" && Number(op.value) > state.rememberMinutes)

/** Project layer laid over `state`: its last value of each key; unless trusted or certified, a key that relaxes is dropped. */
function laid(state: PolicyState, ops: readonly Op[], warn?: (line: string) => void): PolicyState {
  const last = new Map<string, Op>()
  for (const op of ops) {
    last.delete(op.key)
    last.set(op.key, op)
  }
  let before = outcomes(state)
  for (const op of [...last.values()].sort((a, b) => rank(a.key) - rank(b.key))) {
    const candidate = applied(state, op.key, op.value, op.label ?? PLUGIN_OPTIONS)
    const after = outcomes(candidate)
    const why = op.trusted || (!waives(op, state) && after.every((value, index) => value >= before[index]!)) ? undefined : op.certify ? op.certify() : "project"
    if (why === undefined) {
      state = candidate
      before = after
    } else
      warn?.(
        why === "project"
          ? `${op.label}: ${op.text} ignored: its directory is not trusted, so its settings can only harden (trustedProjects, in the global configuration)`
          : `${op.text} ignored: ${why}`,
      )
  }
  return state
}

const stacked = (state: PolicyState, section: Section) => [...section.entries].reduce((acc, [key, value]) => applied(acc, key, value, section.label), state)

function described(key: string, value: string | boolean): string {
  if (key.startsWith("rule:")) return value === "none" ? `ruleOverrides.${key.slice(5)} unset` : `ruleOverrides.${key.slice(5)} "${value}"`
  if (key === "localAsks") return `localAsks "${value}"`
  if (key === "selfProtectionByModel") return value ? "selfProtectionByModel" : "selfProtectionByModel false"
  if (key.startsWith(EXCEPTION_KEY)) {
    const [rule, path] = key.slice(EXCEPTION_KEY.length).split("\u0000")
    return `exceptions.${rule} ${JSON.stringify(path)}`
  }
  return `${key} ${value}`
}

const opsOf = (section: Section | undefined, label: string, trusted = false): Op[] =>
  section ? [...section.entries].map(([key, value]) => ({ key, value, label, text: described(key, value), trusted })) : []

/** Policy settings of a source or a section; the profile sets the switches the same object leaves unset. */
function readSection(
  value: Readonly<Record<string, unknown>>,
  where: string,
  rules: readonly CustomRule[],
  warnings: string[],
  accepted: readonly string[],
  checks?: FileChecks,
  switches = false,
): Section {
  const local: string[] = []
  for (const key of Object.keys(value))
    if (accepted.includes(key)) continue
    else if (key === REDACTION_OFF) local.push(`${REDACTION_OFF} ignored: it counts only in the global configuration (global opencode.json, system configuration) and at the top level of the global guard.json`)
    else if (WAIVER_KEYS.includes(key)) local.push(`${key} ignored: an agents section does not accept it (only the top level or a projects section)`)
    else if (GLOBAL_ONLY_KEYS.includes(key)) local.push(`${key} ignored: it counts only in the global configuration (global opencode.json, system configuration, global guard.json)`)
    // A costly pattern in a repository would slow down every check.
    else if (key === "rules") local.push("rules ignored: your rules count only in the plugin options and at the top level of the global guard.json")
    else if ((RELAX_SWITCHES as readonly string[]).includes(key)) local.push(`${key} ignored: only the plugin options in opencode.json accept it, or a projects section of a global source`)
    else if (OPTION_KEYS.includes(key)) local.push(`${key} ignored: only the plugin options in opencode.json accept it`)
    else local.push(`unknown option ${key}, ignored`)
  const entries = new Map<string, string | boolean>()
  for (const [rule, setting] of ruleOverridesOption(value.ruleOverrides, rules, local)) entries.set(`rule:${rule}`, setting)
  const asks = localAsksValue(value.localAsks)
  if (asks === null) local.push(`invalid value for localAsks (${shown(value.localAsks)}), ignored`)
  else if (asks) entries.set("localAsks", asks)
  for (const name of ["selfProtectionByModel", ...POLICY_SWITCHES]) {
    const set = flag(value[name])
    if (set === null) local.push(`invalid value for ${name} (${shown(value[name])}), ignored`)
    else if (set !== undefined) entries.set(name, set)
  }
  if (switches)
    for (const name of RELAX_SWITCHES) {
      const set = switchFlag(name, value[name])
      if (set === null) local.push(`invalid value for ${name} (${shown(value[name])}), ignored`)
      else if (set !== undefined) entries.set(name, set)
      if (CHECK_SWITCHES.includes(name) && isRecord(value[name]) && Object.keys(value[name]).some((key) => key !== "enabled")) local.push(`${name}: its settings are ignored here, only on or off counts`)
    }
  const profile = profileValue(value.profile)
  if (profile === null) local.push(`invalid value for profile (${shown(value.profile)}), ignored`)
  else if (profile) for (const name of CREDENTIALS_ONLY_OFF) if (!entries.has(name)) entries.set(name, profile === "standard")
  if (accepted.includes("exceptions")) {
    for (const [rule, path] of exceptionsOption(value.exceptions, rules, checks, local)) entries.set(exceptionKey(rule, path), true)
    const minutes = rememberOption(value.rememberConfirmations, local)
    if (minutes !== undefined) entries.set("rememberConfirmations", String(minutes))
  }
  warnings.push(...local.map((line) => `${where}: ${line}`))
  return { entries, ...(profile ? { profile } : {}), label: where }
}

/** `agents` sections: agent name → policy settings. */
function readAgents(value: unknown, where: string, rules: readonly CustomRule[], warnings: string[]): Map<string, Section> {
  const agents = new Map<string, Section>()
  if (value === undefined) return agents
  if (!isRecord(value)) {
    warnings.push(`${where}: agents must be an object (agent name: settings), ignored`)
    return agents
  }
  for (const [name, section] of Object.entries(value))
    if (!isRecord(section)) warnings.push(`${where}: agents[${JSON.stringify(name)}] must be an object, ignored`)
    else {
      const place = `${where}, agents.${name}`
      const relax = relaxOption(section, place, warnings)
      agents.set(name, { ...readSection(section, place, rules, warnings, [...POLICY_KEYS, ...RELAX_KEYS]), ...(relax.size ? { relax } : {}) })
    }
  return agents
}

/** The keys of `RELAX_KEYS` of an `agents` section. An invalid `models` limits to no model: never wider than written. */
function relaxOption(section: Readonly<Record<string, unknown>>, where: string, warnings: string[]) {
  const relax = new Map<string, boolean | string | readonly string[]>()
  if (section.guard === "off" || section.guard === "on") relax.set("guard", section.guard)
  else if (section.guard !== undefined) warnings.push(`${where}: invalid value for guard (${shown(section.guard)}), "off" or "on" expected, ignored`)
  for (const name of RELAX_SWITCHES) {
    const set = flag(section[name])
    if (set === null) warnings.push(`${where}: invalid value for ${name} (${shown(section[name])}), ignored`)
    else if (set !== undefined) relax.set(name, set)
  }
  if (section.models !== undefined) {
    const valid = Array.isArray(section.models) && section.models.length > 0 && section.models.every((model) => typeof model === "string" && /^[^\s/]+\/\S+$/.test(model))
    if (!valid) warnings.push(`${where}: models must be a list of provider/model: this section relaxes for no model`)
    // `linagora/qwen3.8#high`, as an agent's model is written: the variant is not part of a request's model.
    relax.set("models", valid ? (section.models as string[]).map((model) => model.split("#")[0]!) : [])
  }
  return relax
}

/**
 * Relaxations by agent: the global sources key by key, then what a project guard.json hardens (it never relaxes, even
 * trusted: `guard: "on"` or a switch at `true` takes a relaxation back). A built-in agent is refused.
 */
function agentRelaxations(global: readonly Pick<Source, "agents" | "label">[], projects: readonly Pick<Source, "agents" | "label">[], warnings: string[]) {
  const states = new Map<string, Map<string, { value: boolean | string | readonly string[]; label: string }>>()
  for (const source of global)
    for (const [agent, section] of source.agents)
      for (const [key, value] of section.relax ?? []) {
        if (BUILTIN_AGENTS.includes(agent)) {
          warnings.push(`${section.label}: ${key} ignored: the built-in agent ${agent} cannot be relaxed`)
          continue
        }
        const state = states.get(agent) ?? new Map()
        state.set(key, { value, label: section.label })
        states.set(agent, state)
      }
  for (const source of projects)
    for (const [agent, section] of source.agents)
      for (const [key, value] of section.relax ?? []) {
        if (value === "on" || value === true) states.get(agent)?.delete(key)
        else warnings.push(`${section.label}: ${key} ignored: only the global configuration relaxes an agent`)
      }
  const relaxations = new Map<string, AgentRelaxation>()
  for (const [agent, state] of states) {
    const off = new Set(RELAX_SWITCHES.filter((name) => state.get(name)?.value === false))
    const guardOff = state.get("guard")?.value === "off"
    if (!guardOff && off.size === 0) continue
    const models = state.get("models")?.value as readonly string[] | undefined
    const origins = new Map([...state].filter(([key, item]) => key === "models" || item.value === false || item.value === "off").map(([key, item]) => [key, item.label]))
    relaxations.set(agent, { guardOff, off, ...(models ? { models } : {}), origins })
  }
  return relaxations
}

/** Global source or guard.json; `report`: warnings of the top level and `agents` (the global file's repeat the effective options'). */
function readSource(
  data: Readonly<Record<string, unknown>>,
  label: string,
  global: boolean,
  rules: readonly CustomRule[],
  checks: FileChecks,
  warnings: string[],
  report = true,
  options = false,
): Source {
  const local = report ? warnings : []
  // `rules` of the global guard.json: read by `resolveVersion` (those of a global opencode.json are the plugin options').
  // `options`: plugin options, which also hold the redaction switches and the checks.
  const top = readSection(data, label, rules, local, [...POLICY_KEYS, ...WAIVER_KEYS, "agents", ...(global ? [...GLOBAL_ONLY_KEYS, REDACTION_OFF, "rules"] : []), ...(options ? RELAX_SWITCHES : [])], checks, options)
  const agents = readAgents(data.agents, label, rules, local)
  const projects: ProjectSection[] = []
  const trusted: string[] = []
  if (global && data.projects !== undefined) {
    if (!isRecord(data.projects)) warnings.push(`${label}: projects must be an object (absolute directory: settings), ignored`)
    else
      for (const [dir, section] of Object.entries(data.projects)) {
        const where = `${label}, projects[${JSON.stringify(dir)}]`
        if (!dir.startsWith("/")) warnings.push(`${where} ignored: the directory must be an absolute path`)
        else if (!isRecord(section)) warnings.push(`${where} ignored: it must be an object`)
        else
          projects.push({
            dir,
            label: where,
            top: readSection(section, where, rules, warnings, [...POLICY_KEYS, ...WAIVER_KEYS, "agents", ...RELAX_SWITCHES], checks, true),
            agents: readAgents(section.agents, where, rules, warnings),
          })
      }
  }
  if (global && data.trustedProjects !== undefined) {
    const list = data.trustedProjects === "*" ? ["*"] : data.trustedProjects
    if (!Array.isArray(list)) warnings.push(`${label}: trustedProjects must be "*" or an array of absolute directories, ignored`)
    else
      list.forEach((entry, index) => {
        if (entry === "*" || (typeof entry === "string" && entry.startsWith("/"))) trusted.push(entry)
        else warnings.push(`${label}: trustedProjects[${index}] ignored: "*" or an absolute directory expected`)
      })
  }
  return { label, top, agents, projects, trusted }
}

/** Same directory or below (real paths). */
const within = (project: string, dir: string) => project === dir || project.startsWith(dir.endsWith("/") ? dir : `${dir}/`)

/** Static inputs: global and system files, what the effective options change from the global file (B rule kept for it). */
function scopeLayers(
  options: Options,
  parsed: {
    readonly rules: readonly CustomRule[]
    readonly overrides: ReadonlyMap<string, RuleOverride>
    readonly exceptions: ReadonlyArray<readonly [string, string]>
    readonly remember: number | undefined
    readonly profile: Profile
    readonly refusal: Refusal
    readonly declarations: readonly PluginDeclaration[] | string
    readonly modelUndeclared: string | undefined
  },
  inputs: ScopeInputs,
  warnings: string[],
): Layers {
  const { rules, refusal } = parsed
  const label = inputs.origin === undefined ? {} : { label: inputs.origin }
  const optionsOf = (label: string) => entryOf(parsed.declarations, label) ?? {}
  const [globalOptions, systemOptions] = [optionsOf("global"), optionsOf("system")]
  const globalFile = readSource(globalOptions, "global configuration", true, rules, inputs, warnings, false, true)
  const systemFile = readSource(systemOptions, "system configuration", true, rules, inputs, warnings, false, true)
  for (const key of GLOBAL_ONLY_KEYS)
    if (options[key] !== undefined && ![globalOptions, systemOptions].some((source) => JSON.stringify(source[key]) === JSON.stringify(options[key])))
      warnings.push(`${key} ignored: it counts only in the global configuration (global opencode.json, system configuration, global guard.json)`)
  // Top level: absent = default; a key set by the effective options but not by the global file changes it too.
  const ops: Op[] = []
  const globalRules = new Map([...globalFile.top.entries].filter(([key]) => key.startsWith("rule:")))
  const written = isRecord(options.ruleOverrides) ? options.ruleOverrides : {}
  for (const rule of new Set([...parsed.overrides.keys(), ...[...globalRules.keys()].map((key) => key.slice(5))])) {
    const value = parsed.overrides.get(rule) ?? "none"
    if (value === (globalRules.get(`rule:${rule}`) ?? "none")) continue
    const matches = (declaration: Readonly<Record<string, unknown>>) => ((isRecord(declaration.ruleOverrides) && overrideValue(declaration.ruleOverrides[rule])) || "none") === value
    ops.push({ key: `rule:${rule}`, value, text: value === "none" ? `ruleOverrides.${rule} unset` : `ruleOverrides.${rule} "${overrideValue(written[rule])}"`, certify: () => refusal(matches), ...label })
  }
  const asks = localAsksValue(options.localAsks) || "ask"
  if (asks !== (globalFile.top.entries.get("localAsks") ?? "ask") || (localAsksValue(options.localAsks) && !globalFile.top.entries.has("localAsks")))
    ops.push({ key: "localAsks", value: asks, text: `localAsks "${asks}"`, certify: () => refusal((declaration) => (localAsksValue(declaration.localAsks) || "ask") === asks), ...label })
  const byModel = flag(options.selfProtectionByModel) === true
  if (byModel !== (globalFile.top.entries.get("selfProtectionByModel") ?? false) || (typeof flag(options.selfProtectionByModel) === "boolean" && !globalFile.top.entries.has("selfProtectionByModel")))
    ops.push({ key: "selfProtectionByModel", value: byModel, text: described("selfProtectionByModel", byModel), certify: () => refusal((declaration) => (flag(declaration.selfProtectionByModel) === true) === byModel), ...label })
  // Exceptions and memory delay the global file does not set: an exception adds to the global sources' ones.
  for (const [rule, path] of parsed.exceptions) {
    const key = exceptionKey(rule, path)
    if (!globalFile.top.entries.has(key))
      ops.push({ key, value: true, text: described(key, true), certify: () => refusal((declaration) => declaresException(declaration, rules, inputs, rule, path)), ...label })
  }
  if (parsed.remember !== undefined && String(parsed.remember) !== globalFile.top.entries.get("rememberConfirmations"))
    ops.push({
      key: "rememberConfirmations",
      value: String(parsed.remember),
      text: `rememberConfirmations ${parsed.remember}`,
      certify: () => {
        const why = parsed.remember ? refusal(remembersAtLeast(parsed.remember)) : refusal((declaration) => rememberOption(declaration.rememberConfirmations, []) === parsed.remember)
        return why && `${why}${forProject(inputs.project, `guard set rememberConfirmations ${parsed.remember}`)}`
      },
      ...label,
    })
  const explicit = (source: Readonly<Record<string, unknown>>) =>
    Object.fromEntries(
      LAYERED_SWITCHES.flatMap((name) => {
        const set = (RELAX_SWITCHES as readonly string[]).includes(name) ? switchFlag(name as RelaxSwitch, source[name]) : flag(source[name])
        return typeof set === "boolean" ? [[name, set]] : []
      }),
    ) as Partial<Record<LayeredSwitch, boolean>>
  // `agents` sections: only what differs from the global file's (a section left out keeps the global file's).
  const effectiveAgents = readAgents(options.agents, "agents", rules, warnings)
  const agents = new Map<string, readonly Op[]>()
  for (const [name, section] of effectiveAgents) {
    const global = globalFile.agents.get(name)?.entries
    const changed = [...section.entries].filter(([key, value]) => global?.get(key) !== value)
    const declares = (declaration: Readonly<Record<string, unknown>>, key: string, value: string | boolean) =>
      readAgents(declaration.agents, "", rules, []).get(name)?.entries.get(key) === value
    if (changed.length)
      agents.set(
        name,
        changed.map(([key, value]) => ({ key, value, text: `agents.${name} ${described(key, value)}`, certify: () => refusal((declaration) => declares(declaration, key, value)), ...label })),
      )
  }
  return {
    rules,
    globalFile,
    systemFile,
    effective: {
      profile: parsed.profile,
      globalProfile: profileValue(globalOptions.profile) || "standard",
      certifyProfile: () => refusal((declaration) => profileValue(declaration.profile) === "credentials-only"),
      switches: explicit(options),
      globalSwitches: explicit(globalOptions),
      systemSwitches: explicit(systemOptions),
      certifySwitch: (name, value) => switchRefusal(refusal, name, value, inputs.project),
      ops,
      agents,
      agentSections: effectiveAgents,
      ...label,
    },
    ...(inputs.project ? { project: inputs.project } : {}),
    realPath: inputs.realPath,
    ...(inputs.regularFile ? { regularFile: inputs.regularFile } : {}),
    keyed: [options, globalOptions, systemOptions].some((source) => ["agents", ...GLOBAL_ONLY_KEYS].some((key) => source[key] !== undefined)),
    ...(parsed.modelUndeclared === undefined ? {} : { modelUndeclared: parsed.modelUndeclared }),
    ...(systemSwitch(parsed.declarations) === undefined ? {} : { systemModel: systemSwitch(parsed.declarations) }),
  }
}

/**
 * Resolves the settings for the guard.json files present: never throws on their content (each problem is a warning).
 * `previous`: the version in force, whose global guard.json rules stay while that file is present but ignored, or while
 * its `rules` is not a list; a rule whose entry is discarded stays under the same identifier.
 */
export function resolveVersion(layers: Layers, files: readonly GuardFile[], previous?: Version): Version {
  const warnings: string[] = []
  const errors: string[] = []
  // The user's rules of the global guard.json, read first: every source's settings are checked against all of them.
  const globalGuard = files.find((file) => file.global)
  let guardRules: readonly CustomRule[] = []
  const stay = (count: number) => (count === 1 ? "the rule read from it last stays" : `the ${count} rules read from it last stay`)
  let mayKeep: readonly string[] | "all" | undefined
  if (globalGuard?.data) {
    // A deny rule never lost to an edit either: `rules` no longer a list, or an entry discarded (pattern, verdict).
    const discarded: string[] = []
    const unusable = globalGuard.data.rules !== undefined && !Array.isArray(globalGuard.data.rules)
    guardRules = rulesOption(globalGuard.data.rules, warnings, GUARD_RULES, discarded)
    const read = guardRules
    const unread = [...new Set(discarded.filter((id) => !read.some((rule) => rule.id === id)))]
    if (unusable) mayKeep = "all"
    else if (unread.length) mayKeep = unread
    const kept = (previous?.guardRules ?? []).filter((rule) => unusable || (discarded.includes(rule.id) && !read.some((current) => current.id === rule.id)))
    if (kept.length) {
      guardRules = [...guardRules, ...kept]
      const what = unusable ? "rules is not a list" : `rules ${[...new Set(kept.map((rule) => JSON.stringify(rule.id)))].join(", ")} discarded`
      errors.push(`${globalGuard.label}: ${what}; ${stay(kept.length)} in force until it is valid again`)
    }
  } else if (globalGuard && previous?.guardRules?.length) {
    // A deny rule never lost to a broken file: kept until the file is valid again (removed with the file).
    guardRules = previous.guardRules
    errors.push(`${globalGuard.label} ignored: ${globalGuard.reason ?? "it cannot be read"}; ${stay(guardRules.length)} in force until it is valid again`)
  }
  for (const rule of guardRules)
    if (layers.rules.some((option) => option.id === rule.id))
      warnings.push(`${GUARD_RULES.label}: rules: "${rule.id}" is also the identifier of a rule of the plugin options: both rules apply`)
  const rules = [...layers.rules, ...guardRules]
  const globalGuards: Source[] = []
  const projectFiles: Array<GuardFile & { readonly data: Readonly<Record<string, unknown>> }> = []
  for (const file of files)
    if (!file.data) {
      if (!(file.global && errors.length)) warnings.push(`${file.label} ignored: ${file.reason ?? "it cannot be read"}`)
    } else if (file.global) globalGuards.push(readSource(file.data, file.label, true, rules, layers, warnings))
    else projectFiles.push({ ...file, data: file.data })
  const globalSources = [layers.globalFile, layers.systemFile, ...globalGuards]
  const { project, realPath } = layers
  const real = (dir: string, where: string) => {
    const path = realPath(dir)
    if (path === undefined) warnings.push(`${where}: ${JSON.stringify(dir)} does not exist, ignored`)
    return path
  }
  // Trusted directories (real paths): the session directory, and each project guard.json's own directory (a file in a
  // `.opencode` above the trusted directory, `/tmp` or the home directory for instance, only hardens).
  const listed = globalSources.flatMap((source) => source.trusted.flatMap((dir) => (dir === "*" ? [dir] : (real(dir, `${source.label}, trustedProjects`) ?? []))))
  const isTrusted = (path: string | undefined) => path !== undefined && listed.some((dir) => dir === "*" || within(path, dir))
  const trusted = isTrusted(project)
  // A project guard.json is read once its trust is known: not trusted, its relaxations do not count, and the paths it chose
  // are kept as written, not consulted.
  const projectGuards = projectFiles.map((file) => {
    const trusted = file.dir !== undefined && isTrusted(realPath(file.dir))
    return { ...readSource(file.data, file.label, false, rules, trusted ? layers : AS_WRITTEN, warnings), trusted }
  })
  // Matching `projects` sections, the outermost directory first (the closest one wins).
  const matched = globalSources
    .flatMap((source) => source.projects)
    .flatMap((section) => {
      const path = real(section.dir, section.label)
      return path !== undefined && project !== undefined && within(project, path) ? [{ section, depth: path.split("/").length }] : []
    })
    .sort((a, b) => a.depth - b.depth)
    .map((item) => item.section)
  const globalTops = [layers.globalFile.top, ...globalGuards.map((source) => source.top), ...matched.map((section) => section.top)]
  const withAgents = [layers.globalFile, ...globalGuards, ...matched]
  // The effective options' profile and switches: the profile is a relaxation counted like the others.
  const { effective } = layers
  let profile = effective.profile
  if (profile === "credentials-only" && effective.globalProfile !== profile && !trusted) {
    const why = effective.certifyProfile()
    if (why) {
      warnings.push(`profile "credentials-only" ignored: ${why}`)
      profile = "standard"
    }
  }
  const switchOf = (explicit: Partial<Record<LayeredSwitch, boolean>>, of: Profile, name: LayeredSwitch) =>
    explicit[name] ?? !(of === "credentials-only" && CREDENTIALS_ONLY_OFF.has(name))
  // Switches of the effective options: `true` always counts (`decisionModel` may also hand asks to the model), and `false`
  // is a relaxation. The policy switches take the session directory's trust, like every policy setting; the others are
  // never relaxed by a project, even a trusted one.
  const switchOps: Op[] = LAYERED_SWITCHES.flatMap((name) => {
    const value = switchOf(effective.switches, profile, name)
    const written = name in effective.switches && (!(name in effective.globalSwitches) || name in effective.systemSwitches)
    const changed = written || value !== switchOf(effective.globalSwitches, effective.globalProfile, name)
    const byTrust = value || ((POLICY_SWITCHES as readonly string[]).includes(name) && trusted)
    return changed
      ? [{ key: name, value, text: `${name} ${value}`, certify: () => effective.certifySwitch(name, value), trusted: byTrust, ...(effective.label === undefined ? {} : { label: effective.label }) }]
      : []
  })
  // The effective options' keys take the session directory's trust (their `.opencode` cannot be told apart).
  const topOps = [
    ...switchOps,
    ...effective.ops.map((op) => ({ ...op, trusted })),
    ...projectGuards.flatMap((source) => opsOf(source.top, source.label, source.trusted)),
  ]
  const projectSectionOps = (agent: string) => [
    ...(effective.agents.get(agent) ?? []).map((op) => ({ ...op, trusted })),
    ...projectGuards.flatMap((source) => opsOf(source.agents.get(agent), `${source.label}, agents.${agent}`, source.trusted)),
  ]
  const globalSections = (agent: string | undefined) => (agent === undefined ? [] : withAgents.flatMap((source) => source.agents.get(agent) ?? []))
  const globalState = (main: string | undefined, sub: string | undefined) => [...globalTops, ...globalSections(main), ...globalSections(sub)].reduce(stacked, DEFAULT_STATE)
  // The model allows an ask with the global sources' configuration (declared by one of them, switched on by the system
  // configuration when it declares the plugin, loaded last, otherwise by the global stack), or in a trusted project.
  const grants = (main: string | undefined, sub: string | undefined) =>
    trusted || (layers.modelUndeclared === undefined && (layers.systemModel ?? globalState(main, sub).switches.decisionModel))
  const stateFor = (main: string | undefined, sub: string | undefined, call: string | undefined, warn?: (line: string) => void) => {
    let state = globalState(main, sub)
    const ops = [...topOps, ...(main === undefined ? [] : projectSectionOps(main)), ...(sub === undefined ? [] : projectSectionOps(sub))]
    state = laid(state, ops, warn)
    // Agent of the call that is not the recorded one: every source's sections, hardenings only.
    if (call !== undefined)
      state = laid(
        state,
        [...withAgents.flatMap((source) => opsOf(source.agents.get(call), source.label)), ...projectSectionOps(call)].map(({ key, value, text, label }) => ({ key, value, text, ...(label ? { label } : {}) })),
      )
    // Like the top level of the options: "model" on an always-active rule needs selfProtectionByModel.
    for (const [rule, setting] of state.overrides)
      if (setting === "model" && RULE_FEATURES.get(rule) === "always" && !state.selfProtectionByModel) {
        warn?.(`ruleOverrides.${rule} "model" ignored: this rule is always active ("model" needs selfProtectionByModel)`)
        state = applied(state, `rule:${rule}`, "none")
      }
    // A setting read before a rule of the global guard.json took its identifier (plugin options, global and system files):
    // ignored as for the options' rules.
    for (const rule of state.overrides.keys())
      if (rules.some((custom) => custom.id === rule)) {
        warn?.(`ruleOverrides.${rule} ignored: it names one of your rules (set its verdict in rules)`)
        state = applied(state, `rule:${rule}`, "none")
      }
    for (const rule of state.exceptions.keys())
      if (rules.some((custom) => custom.id === rule)) {
        warn?.(`exceptions.${rule} ignored: it names one of your rules (only ${[...TARGETED_RULES].join(", ")} accepts exceptions)`)
        const exceptions = new Map(state.exceptions)
        exceptions.delete(rule)
        state = { ...state, exceptions, origins: new Map([...state.origins].filter(([key]) => !key.startsWith(exceptionKey(rule, "")))) }
      }
    return state
  }
  const top = stateFor(undefined, undefined, undefined, (line) => warnings.push(line))
  const base = scopeOf(top, grants(undefined, undefined))
  const sectionChecks = RELAX_SWITCHES.filter((name) => CHECK_SWITCHES.includes(name) && top.switches[name] && matched.some((section) => section.top.entries.get(name) === true))
  const agents = new Set([
    ...withAgents.flatMap((source) => [...source.agents.keys()]),
    ...effective.agents.keys(),
    ...projectGuards.flatMap((source) => [...source.agents.keys()]),
  ])
  const scopes = new Map<string, Scope>()
  const scope = (main: string | undefined, sub: string | undefined, call: string | undefined, warn?: (line: string) => void): Scope => {
    if (agents.size === 0) return base
    const key = JSON.stringify([main, sub, call])
    let found = scopes.get(key)
    if (!found) {
      found = scopeOf(stateFor(main, sub, call, warn), grants(main, sub))
      if (scopes.size >= MAX_SCOPES) scopes.delete(scopes.keys().next().value!)
      scopes.set(key, found)
    }
    return found
  }
  // Each agent's section as the main agent, once: its dropped relaxations are reported with the version.
  for (const agent of agents) scope(agent, undefined, undefined, (line) => warnings.push(line))
  const sections = [...withAgents, ...projectGuards].flatMap((source) => [...source.agents.values()])
  // Profile shown in the start line: the last one that counts at the top level.
  let shownProfile: Profile = globalTops.reduce<Profile>((last, section) => section.profile ?? last, "standard")
  if (profile !== effective.globalProfile) shownProfile = profile
  for (const source of projectGuards) if (source.top.profile === "standard" || (source.top.profile && source.trusted)) shownProfile = source.top.profile
  const read = files.filter((file) => file.data).map((file) => file.label)
  // Formats turned off by the global guard.json: its top level only (a project's file or section is reported by `readSection`).
  const relaxing = [layers.globalFile, ...globalGuards, ...matched, layers.systemFile]
  const relaxations = agentRelaxations(relaxing, projectGuards, warnings)
  // What relaxes an agent is read from the global sources only: the effective options' keys never count, and say so.
  for (const [name, section] of effective.agentSections)
    for (const [key, value] of section.relax ?? [])
      if ((value === "off" || value === false) && !relaxing.some((source) => source.agents.get(name)?.relax?.get(key) === value))
        warnings.push(`agents.${name}: ${key} ignored: only the global configuration relaxes an agent`)
  const redactionOff = [...new Set(files.filter((file) => file.global && file.data).flatMap((file) => redactionOffOption(file.data?.[REDACTION_OFF], file.label, warnings)))]
  return {
    base,
    scope: (main, sub, call) => scope(main, sub, call),
    agents,
    ...(relaxations.size ? { relaxations } : {}),
    tracking: base.scripts || [...effective.agents.values()].flat().some((op) => op.key === "scripts" && op.value === true) || sections.some((section) => section.entries.get("scripts") === true),
    profile: shownProfile,
    trusted,
    warnings: [...new Set(warnings)],
    ...(errors.length ? { errors } : {}),
    rules,
    ...(guardRules.length ? { guardRules } : {}),
    ...(mayKeep ? { mayKeep } : {}),
    listed,
    settings(main) {
      const state = stateFor(main, undefined, undefined)
      const value = (key: string, current: string | boolean) => ({ key: key.startsWith("rule:") ? `ruleOverrides.${key.slice(5)}` : key, value: current, origin: state.origins.get(key) ?? "default" })
      return [
        ...LAYERED_SWITCHES.map((name) => value(name, state.switches[name])),
        value("localAsks", state.localAsksByModel ? "model" : "ask"),
        value("selfProtectionByModel", state.selfProtectionByModel),
        ...[...RULE_FEATURES.keys()].flatMap((rule) => (state.overrides.has(rule) ? [value(`rule:${rule}`, state.overrides.get(rule)!)] : [])),
        value("rememberConfirmations", state.rememberMinutes > 0 ? `${state.rememberMinutes} min` : "off"),
        ...[...state.exceptions].flatMap(([rule, paths]) =>
          [...paths].sort().map((path) => ({ key: `exceptions.${rule}`, value: path, origin: state.origins.get(exceptionKey(rule, path)) ?? "default" })),
        ),
      ]
    },
    ...(redactionOff.length ? { redactionOff } : {}),
    switches: Object.fromEntries(RELAX_SWITCHES.map((name) => [name, top.switches[name]])) as Record<RelaxSwitch, boolean>,
    ...(sectionChecks.length ? { sectionChecks } : {}),
    summary: `guard.json: ${read.length ? read.join(", ") : "none"}${redactionOff.length ? `; redaction formats off: ${redactionOff.join(", ")}` : ""}; agent sections: ${agents.size ? [...agents].join(", ") : "none"}; project sections: ${matched.length ? matched.map((section) => section.dir).join(", ") : "none"}; this project: ${trusted ? "trusted" : "not trusted"}`,
  }
}
