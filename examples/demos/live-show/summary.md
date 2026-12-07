# Pelican Live Show: summary (run 2026-12-07)

One sandboxed desktop (`stage`): the real Claude Code TUI (Sonnet 5.5) on the left edits the "Stable Hearts" app; an operator agent (`claude -p`, `op` tool only) drives Firefox on the right through a real VNC pointer (wayvnc RFB, `vncptr.py`); a Codex judge (`gpt-6.2-sol`) scores screenshots and its fixes are typed back into the TUI. Credentials never enter the sandbox: a host gateway (unix socket, logs only method/path/status) injects them. Token grep over the stage instance and images found 0 hits; in-stage `env | grep -c sk-ant` = 0 [observed, L2].

## Rounds

| Round | Judge | Tests | Claude Code changed (from its own report) | Operator |
|---|---|---|---|---|
| 1 | 6/10 | 21/21 | `public/style.css`: 640px-and-under CSS polish for swipe card and match screen. Said chat flow was correct by review. | 6 steps. Mouse clicks had no effect (this was before the VNC pointer fix took hold); only arrow keys and Return worked. |
| 2 | 8/10 | 21/21 | `public/app.js`, `public/style.css`: "Keep swiping"/Escape return focus to the next top card; chat timestamps .8rem bold, full contrast. | 7 steps (start, 3 swipes, match, chat-open, hi-sent). No focus ring seen after clicking "Keep swiping". |
| 3 | 7/10 | 21/21 | `public/app.js`, `public/style.css`: class-based focus-cue outline on the top card (shows after mouse clicks too), fully opaque match backdrop (#3b1e14), one-tap greeting built from the horse's favourite treat in an empty chat. | 7 steps. Saw ring only after clicking Keep swiping; chat kept the earlier "hi" after F5, so the new greeting button was never exercised; second reply read like a first greeting; Matches badge jumped 1 to 2. |

Final score 7/10 after 3 rounds; target of 9 was not reached. Best was 8 (round 2). Round 3 dropped because the judge saw new problems (focus cue absent after arrow-key swipe, reply ignores history, badge timing), not because the round-2 fixes regressed [reported by judge].

Cumulative stage-workspace diff (git, base commit vs working tree; there are no per-round commits): `public/app.js` and `public/style.css`, 59 insertions, 6 deletions. Patch: `recordings/stage-diff.patch`.

## Judge fixes fed back

- After R1: make heart/pass advance the deck; "Say hello" opens chat, "Keep swiping" dismisses overlay; bigger chat timestamps.
- After R2: visible focus outline on the active card after Keep swiping/Escape; opaque match backdrop; one-tap greeting in empty chat.
- After R3 (not applied, run ended): focus + outline after arrow-key swipe; replies that use saved conversation history; update Matches badge when the match is created.

## Operator actions

All clicks were real pointer events through the RFB client. Operator cost per round: 31, 32, 29 turns, $0.14 / $0.11 / $0.11 (about $0.36 total). Round 1 initially reported "clicks don't work" because earlier swaymsg clicks never reached Firefox; `vncptr.py` replaced them.

## Tokens and limits

- Claude Code TUI (Sonnet, subscription account, all 3 rounds): 31 messages, 70 input, 13,521 output, 988,786 cache-read, 75,820 cache-write tokens.
- Operator (`claude -p` sonnet): see above; judge (Codex): usage line only ("tokens used"), no count recorded.
- The Claude account showed 86% of its weekly limit used at the start; no extra Claude Code rounds were run beyond the planned 3.
- The earlier stale scores [1,5] came from an L1 showrunner running concurrently; fixed in L2. No L1 process was running at wrap-up [observed].

## Firefox "security sandbox is disabled" bar

Firefox runs with `MOZ_DISABLE_CONTENT_SANDBOX=1` etc. inside the pelican sandbox, so Firefox's own sandbox is genuinely off and it shows its yellow bar (`sandbox-content-disabled`). That bar has no preference. Setting `security.sandbox.warn_unprivileged_namespaces=false` does not remove it (tried, bar stayed; that pref covers a different warning). `vendor/bin/ff` now enables `toolkit.legacyUserProfileCustomizations.stylesheets` and writes a `userChrome.css` that hides the notification. Verified on a fresh frame after relaunch [observed]. This is cosmetic: Firefox's own sandbox is still off, and pelican is the sandbox. The three saved stills and the GIF were captured before the fix and still show the bar.

## Wrap-up

`tuishow.py stop` ended gateway, live loop and vncptr, killed relay.js and the grim loop in stage, and (new in this run) removes `gw/gw.sock`. Verified: gateway process gone, socket removed [observed]. `tuishow.py stop` previously left the socket and the in-stage grim `sh` loop; the first was fixed in code, the loop was killed by hand. `tuishow.py ffrestart` is new (syncs `ff` and relaunches Firefox). Firefox is currently running in stage with the new bar-hiding profile; the stage itself was left up (not part of the stop script).

## Artifacts

- GIF: `recordings/show.gif` (about 3.1 MB, every 4th saved frame, static frames dropped, 720px wide)
- Stills: `shots/still-1-match-cursor-on-keep-swiping.png`, `shots/still-2-claude-diff-and-chat.png`, `shots/still-3-opaque-match-overlay.png`
- Judge texts: `recordings/round-N-judge.txt`; history `recordings/tui-history.json`; usage `recordings/tui-usage.json`
- [untested] A different-model visual judge of the GIF/stills was not run; the GIF was never opened (per instructions).
