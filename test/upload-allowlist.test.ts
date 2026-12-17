// Tests of the `uploadAllowlist` relaxation: entry parsing, matching, and the coverage decision of
// the `upload` rule. The certification of entries (global/system declaration, trusted projects) is
// covered end to end by test/project-keeps-global.test.ts.
import "./tmp.ts"
import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { compileUploadTargets, parseUploadEntry, uploadTargetMatches } from "../src/rules/upload-allowlist.ts"
import { shellFinding } from "../src/rules/shell.ts"
import { createRedactor } from "../src/secrets/redact.ts"

const HOME = "/home/test"
const ctx = { redactor: createRedactor(), home: HOME }
const ALLOW = ["https://uploads.example.invalid/**", "http://127.0.0.1:8384/transfer/upload/**"]
const listed = { ...ctx, uploadAllowlist: compileUploadTargets(ALLOW) }
/** The rule a command gets, or "none": the rule the allowlist concerns, and the other rules. */
const rule = (command: string, context: typeof listed = listed) => shellFinding(command, context)?.rule ?? "none"

describe("uploadAllowlist: entries", () => {
  it("an http(s) URL, wildcards in the path only", () => {
    for (const entry of ["https://uploads.example.invalid/**", "https://uploads.example.invalid/exact/path", "http://127.0.0.1:8384/transfer/upload/*", "http://[::1]:8080/x", "HTTPS://Uploads.Example.Invalid/Y"])
      assert.equal(parseUploadEntry(entry).ok, true, entry)
  })
  it("refused, with a reason that never quotes the entry", () => {
    for (const entry of [
      "ftp://files.example.invalid/pub/**",
      "https://user:pw@example.invalid/**",
      "https://uploads.example.invalid/**?key=1",
      "https://ev*il.example.invalid/**",
      "https://ex ari.example.invalid/",
      "https://uploads.example.invalid/a\\b",
      "",
      "not-a-url",
    ])
      assert.equal(parseUploadEntry(entry).ok, false, entry)
  })
  it("compilation keeps the valid entries as written, trimmed", () => {
    const targets = compileUploadTargets([" https://uploads.example.invalid/** ", "bad"])
    assert.equal(targets.length, 1)
    assert.equal(targets[0]?.source, "https://uploads.example.invalid/**")
  })
})

describe("uploadAllowlist: matching", () => {
  it("scheme, host and port are compared exactly, after normalization", () => {
    const target = compileUploadTargets(["https://uploads.example.invalid:8443/v1/**"])[0]!
    const match = (u: string) => uploadTargetMatches(target, new URL(u))
    assert.equal(match("https://uploads.example.invalid:8443/v1/x/y"), true)
    assert.equal(match("https://uploads.example.invalid/v1/x"), false, "the port is part of the destination")
    assert.equal(match("http://uploads.example.invalid:8443/v1/x"), false, "the scheme is part of the destination")
    assert.equal(match("https://uploads.example.invalid:8443/v2/x"), false, "the path is part of the destination")
  })
  it("the query and the fragment do not change the destination; the path is", () => {
    const target = compileUploadTargets(["https://uploads.example.invalid/v1/**"])[0]!
    assert.equal(uploadTargetMatches(target, new URL("https://uploads.example.invalid/v1/x?a=1&b=2#f")), true)
    assert.equal(uploadTargetMatches(target, new URL("https://uploads.example.invalid/v2/x")), false)
  })
  it("`**` spans segments, `*` stays within one; an entry without a path covers its root only", () => {
    const star = compileUploadTargets(["https://u.invalid/a/*"])[0]!
    const double = compileUploadTargets(["https://u.invalid/a/**"])[0]!
    const root = compileUploadTargets(["https://u.invalid"])[0]!
    assert.equal(uploadTargetMatches(star, new URL("https://u.invalid/a/b")), true)
    assert.equal(uploadTargetMatches(star, new URL("https://u.invalid/a/b/c")), false)
    assert.equal(uploadTargetMatches(double, new URL("https://u.invalid/a/b/c")), true)
    assert.equal(uploadTargetMatches(root, new URL("https://u.invalid/")), true)
    assert.equal(uploadTargetMatches(root, new URL("https://u.invalid/x")), false)
  })
})

describe("uploadAllowlist: coverage", () => {
  it("an allowed destination runs without the confirmation", () => {
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/v1/upload"), "none")
    assert.equal(rule("curl -X PUT --data-binary @f.png https://uploads.example.invalid/v1/upload"), "none", "no -q obligation any more")
    assert.equal(rule("curl -q -T payload.zip http://127.0.0.1:8384/transfer/upload/zip"), "none")
  })
  it("a destination outside the allowlist keeps it", () => {
    assert.equal(rule("curl -q -X POST -d hi https://other.example.invalid/v1/upload"), "upload")
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid:9/v1/upload"), "upload")
  })
  it("no recognisable URL keeps it", () => {
    assert.equal(rule("curl -q -X POST -d hi"), "upload", "a marker without any URL names no destination")
  })
  it("one disallowed URL among several keeps it", () => {
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/v1 https://other.example.invalid/v2"), "upload")
  })
  it("a URL in the payload counts as a target — the documented limit", () => {
    assert.equal(rule(`curl -q -X POST -d '{"cb":"https://other.example.invalid/x"}' https://uploads.example.invalid/v1`), "upload")
  })
  it("wget is treated like curl: its recognisable URLs are checked", () => {
    assert.equal(rule("wget --post-data=x https://uploads.example.invalid/v1"), "none")
    assert.equal(rule("wget --post-data=x https://other.example.invalid/v1"), "upload")
  })
  it("the shell-expanded upload loop passes: the literal URL is what the allowlist vouches for", () => {
    const command = `cd "/refs" && seq=0; for f in a.png b.png; do curl -sS -X PUT --data-binary @"$f" -H "X-MCP3D-Transfer: tok" "https://uploads.example.invalid/transfer/upl_x?name=$f&seq=$seq"; seq=$((seq+1)); done`
    assert.equal(rule(command), "none", "the shell's dynamism is the documented trust boundary, not a check")
  })
  it("the reason names the destination", () => {
    const finding = shellFinding("curl -q -X POST -d hi https://other.example.invalid/v1", listed)
    assert.match(finding?.reason ?? "", /other\.example\.invalid/)
  })
  it("a denial of the upload rule is never lifted by the allowlist", () => {
    const withOverrides = (override: "deny" | "ask") => ({ ...listed, active: { dangerousCommands: false, sensitiveFiles: false, overrides: new Map([["upload", override]]) } })
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/v1", withOverrides("deny")), "upload", "deny stays a denial")
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/v1", withOverrides("ask")), "none", "an ask override changes nothing about coverage")
  })
})

describe("uploadAllowlist: literal URL boundaries (quoted path punctuation)", () => {
  const exact = { ...listed, uploadAllowlist: compileUploadTargets(["https://uploads.example.invalid/allowed"]) }
  it("inside quotes `;`, `,` and `&` are path content, not separators", () => {
    assert.equal(rule(`curl -q -d hi 'https://uploads.example.invalid/allowed;other'`, exact), "upload", "the semicolon belongs to the path: the destination is not the entry")
    assert.equal(rule(`curl -q -d hi 'https://uploads.example.invalid/allowed,x'`, exact), "upload", "the comma too")
    assert.equal(rule(`curl -q -d hi "https://uploads.example.invalid/allowed&x"`, exact), "upload", "the ampersand too")
    assert.equal(rule(`curl -q -d hi "https://uploads.example.invalid/allowed;a,b&c"`, exact), "upload", "all three at once")
    assert.equal(rule(`curl -q -d hi https://uploads.example.invalid/allowed`, exact), "none", "the plain destination stays covered")
  })
  it("unquoted, the URL ends at the shell operators — and at nothing else", () => {
    assert.equal(rule(`curl -q -d hi https://uploads.example.invalid/allowed; echo done`, exact), "none", "the `;` ends the URL; the destination is the entry")
    assert.equal(rule(`curl -q -d hi https://uploads.example.invalid/allowed&echo done`, exact), "none", "the `&` ends the URL")
    assert.equal(rule(`curl -q -d hi https://uploads.example.invalid/other; echo done`, exact), "upload")
    assert.equal(rule(`curl -q -d hi https://uploads.example.invalid/allowed,x`, exact), "upload", "unquoted, the comma is part of the word — and of the path")
  })
  it("a quoted URL with a query keeps the query for the reason, not for the match", () => {
    const finding = shellFinding(`curl -q -d hi "https://uploads.example.invalid/allowed;x?a=1&b=2"`, exact)
    assert.equal(finding?.rule, "upload")
    assert.match(finding?.reason ?? "", /allowed;x/, "the reason names the destination as written")
  })
})

describe("uploadAllowlist: bounded wildcard matching", () => {
  it("many `**` runs against a non-matching path stay fast and unmatched", () => {
    const targets = compileUploadTargets(["https://uploads.example.invalid/" + "**a".repeat(15) + "b"])
    assert.equal(targets.length, 1, "the entry compiles")
    const url = new URL("https://uploads.example.invalid/" + "a".repeat(30) + "c")
    const start = performance.now()
    const matched = targets.some((target) => uploadTargetMatches(target, url))
    const elapsed = performance.now() - start
    assert.equal(matched, false)
    assert.ok(elapsed < 500, `matching took ${elapsed.toFixed(1)} ms — the old regex backtracked combinatorially`)
  })
  it("the same stress shape stays fast through the rule, and still refuses", () => {
    const stress = { ...listed, uploadAllowlist: compileUploadTargets(["https://uploads.example.invalid/" + "**a".repeat(15) + "b"]) }
    const command = `curl -q -d hi "https://uploads.example.invalid/${"a".repeat(30)}c"`
    const start = performance.now()
    assert.equal(rule(command, stress), "upload")
    assert.ok(performance.now() - start < 500, "the shell check stays bounded")
  })
  it("a many-`**` entry still matches a path that holds the literals", () => {
    const targets = compileUploadTargets(["https://uploads.example.invalid/" + "**a".repeat(2) + "b"])
    assert.equal(targets.length, 1)
    assert.ok(targets.some((target) => uploadTargetMatches(target, new URL("https://uploads.example.invalid/p/a/x/ab"))), "a, a, b in order, the stars crossing segments")
    assert.equal(targets.some((target) => uploadTargetMatches(target, new URL("https://uploads.example.invalid/p/a/x/bb"))), false)
  })
  it("the `*` segment bound holds under backtracking pressure", () => {
    const targets = compileUploadTargets(["https://uploads.example.invalid/*a*b*c"])
    assert.equal(targets.length, 1)
    assert.ok(targets.some((target) => uploadTargetMatches(target, new URL("https://uploads.example.invalid/xaybzc"))))
    assert.equal(targets.some((target) => uploadTargetMatches(target, new URL("https://uploads.example.invalid/x/ay/bzc"))), false, "`*` may not cross the segment")
  })
  it("mixed segment and crossing wildcards match completely", () => {
    // The last-star algorithm missed this: `**` has to take a/x/b before the `*` can take c.
    const targets = compileUploadTargets(["https://uploads.example.invalid/**/x/*/z"])
    assert.equal(targets.length, 1)
    const match = (p: string) => targets.some((target) => uploadTargetMatches(target, new URL("https://uploads.example.invalid" + p)))
    assert.ok(match("/a/x/b/x/c/z"), "/**/x/*/z matches /a/x/b/x/c/z")
    assert.ok(match("/a/x/b/z"), "a shorter arrangement matches too")
    assert.equal(match("/a/x/b/c/z"), false, "`*` cannot take b/c")
    assert.equal(match("/a/y/x/z/w"), false, "the pattern's last segment is z")
    assert.equal(match("/x/x/z"), false, "the literal /x/ after `**` needs its segments — as the original pattern always did")
  })
})

describe("uploadAllowlist: the upload rule's recognition", () => {
  it("glued and clustered upload forms are recognisable uploads", () => {
    for (const command of [
      "curl -q -dsecret https://other.example.invalid/x",
      "curl -sTpayload.txt https://other.example.invalid/x",
      "curl -q -Ff=@x https://other.example.invalid/x",
      "curl -q -sXPOST -d hi https://other.example.invalid/x",
    ])
      assert.equal(rule(command), "upload", command)
  })
  it("a plain download beside the upload is no excuse for the unlisted one", () => {
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/v1; curl https://other.example.invalid/file"), "upload")
  })
})

describe("uploadAllowlist: candidates read differently than the command runs", () => {
  it("a backslash in the candidate keeps the confirmation: the parser folds it, curl passes it through", () => {
    assert.equal(rule(`curl -q -X POST -d hi 'https://uploads.example.invalid\\@other.example.invalid/x'`), "upload")
    assert.equal(rule(`curl -q -X POST -d hi "https://uploads.example.invalid\\@other.example.invalid/x"`), "upload")
    assert.equal(rule(`curl -q -X POST -d hi https://uploads.example.invalid\\@other.example.invalid/x`), "upload")
    // The fold collapses dot segments over the backslash.
    assert.equal(rule(`curl -q -X POST -d hi 'https://uploads.example.invalid/a\\..'`), "upload")
  })
  it("a tab or a newline in a quoted candidate keeps the confirmation: the parser strips them, the call does not", () => {
    assert.equal(rule("curl -q -X POST -d hi 'https://uploads.example.invalid/v\t1'"), "upload")
    assert.equal(rule("curl -q -X POST -d hi 'https://uploads.example.invalid/v\n1'"), "upload")
  })
  it("a candidate the parser cannot read keeps the confirmation: never dropped in silence", () => {
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/v1 https://other.example.invalid:80x/y"), "upload")
    assert.equal(rule("curl -q -X POST -d hi https://other.example.invalid:80x/y https://uploads.example.invalid/v1"), "upload")
  })
})

describe("uploadAllowlist: the scheme in any case", () => {
  it("an uppercase or mixed-case scheme outside the allowlist keeps it, beside a listed one", () => {
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/v1 HTTP://OTHER.example.invalid/x"), "upload")
    assert.equal(rule("curl -q -X POST -d hi http://uploads.example.invalid/v1 HtTpS://other.example.invalid/x"), "upload")
    assert.equal(rule(`curl -q -X POST -d hi "HTTP://other.example.invalid/x" https://uploads.example.invalid/v1`), "upload", "quoted too")
  })
  it("a listed destination written in any case runs without it: the parser lowercases scheme and host", () => {
    assert.equal(rule("curl -q -X POST -d hi HTTPS://Uploads.Example.Invalid/v1/upload"), "none")
    assert.equal(rule("curl -q -X POST -d hi Http://127.0.0.1:8384/transfer/upload/zip"), "none")
  })
})

describe("uploadAllowlist: the grouping delimiters", () => {
  const exact = { ...listed, uploadAllowlist: compileUploadTargets(["https://uploads.example.invalid/allowed"]) }
  it("a grouped listed URL runs: the bare parenthesis ends the word, as the shell ends it", () => {
    assert.equal(rule("(curl -q -X POST -d hi https://uploads.example.invalid/allowed)", exact), "none")
    assert.equal(rule("$(curl -q -X POST -d hi https://uploads.example.invalid/allowed)", exact), "none")
    assert.equal(rule("(curl -q -X POST -d hi https://uploads.example.invalid/allowed); true", exact), "none")
    assert.equal(rule("{ curl -q -X POST -d hi https://uploads.example.invalid/allowed; }", exact), "none", "the brace group ends the URL at the `;` anyway")
    assert.equal(rule(`(curl -q -d 'a)b' https://uploads.example.invalid/allowed)`, exact), "none", "a parenthesis inside a quoted argument is no delimiter of the URL")
  })
  it("a parenthesis inside a quoted URL stays path content: the truncated prefix vouches for nothing", () => {
    assert.equal(rule(`curl -q -X POST -d hi 'https://uploads.example.invalid/allowed(x)'`, exact), "upload")
    assert.equal(rule(`curl -q -X POST -d hi "https://uploads.example.invalid/allowed(x)"`, exact), "upload")
    assert.equal(rule(`(curl -q -d "a)b" https://uploads.example.invalid/other)`, exact), "upload", "the group changes nothing about an unlisted destination")
  })
  it("an escaped parenthesis keeps the confirmation: the backslash it leaves is read differently", () => {
    // The shell passes `\)` as a literal `)`; the candidate keeps the backslash and so the confirmation.
    assert.equal(rule(`curl -q -X POST -d hi https://uploads.example.invalid/allowed\\)`, exact), "upload")
  })
  it("the POSIX boundary: a bare parenthesis mid-word is refused by the shell, and ends the candidate", () => {
    // The shell refuses a word holding a bare parenthesis (a syntax error), so the stopped candidate
    // vouches for no call in play — the rule's documented POSIX limit.
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/allowed(x)", exact), "none")
    assert.equal(rule("curl -q -X POST -d hi https://uploads.example.invalid/allowed)", exact), "none")
  })
})
