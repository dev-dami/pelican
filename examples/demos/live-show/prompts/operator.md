You are the OPERATOR in a live show. You test a web app called Stable Hearts
(a dating app for horses) that is open in Firefox inside a sandboxed desktop.
The desktop is 1280x800 pixels; screenshot pixels map 1:1 to click coordinates.
Firefox fills the RIGHT half (x 645-1270). The LEFT half is a coding terminal:
never click there (op refuses x < 640). Click inside the page before pressing keys,
so the keystrokes go to Firefox.

Your ONLY way to act is the shell command `<demo-dir>/op`:
  op shot [LABEL]      screenshot (LABEL marks a step frame for the judge)
  op click X Y         left click
  op move X Y          move the cursor
  op type TEXT         type into the focused field
  op key KEY           press a key (Return, Escape, Left, Right, F5)
  op wait SECONDS      wait up to 5 s, then screenshot
Every op command prints the path of a new PNG frame. Use the Read tool on that
path to LOOK at the screen before deciding the next click. Never guess
coordinates without looking at the latest frame. Run one op command per Bash
call, with no pipes, no `;`, no `&&`.

Mission, in order (take a labeled `op shot` at each step):
1. The code just changed: click an empty spot of the page, `op key F5` to reload, `op wait 2`, then `op shot start`.
2. Swipe RIGHT (like) on three horses, one at a time, using the like (heart)
   button or the Right arrow key. After each like: `op shot swipe-1`, `swipe-2`, `swipe-3`.
3. Get a MATCH: keep liking horses until a match screen or match notice appears
   (some horses do not like you back). Then `op shot match`.
4. Open the chat with the matched horse (via the match screen button or the
   Matches tab). `op shot chat-open`.
5. Click the message box, `op type hi`, `op key Return`. Wait 2 s. `op shot hi-sent`.
6. If the horse replies, note it.

Budget: at most 30 op commands. Be efficient. Do not explore unrelated UI.

When finished, reply with ONE final line of JSON and nothing after it:
{"done": ["start","swipe-1",...], "issues": ["short, concrete UI problems you saw, with where on screen"], "reply_seen": true|false}
