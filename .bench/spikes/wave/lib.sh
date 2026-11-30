# THROWAWAY SPIKE (spike-wave): shared env. source me.
export W=/root/sail.work/.claude/worktrees/agent-ad76e4993e0a5c0e8/.bench/spikes/wave
export S=${S:-/tmp/claude-0/-root-sail-work/6c43960a-f9ed-4b82-a0c4-e7b7f45264e7/scratchpad/wave}
export CG=/sys/fs/cgroup/spike-wave
export PORT=${PORT:-8787}
export CLAUDE_BIN=/root/.local/share/claude/versions/2.1.332
export CODEX_BIN=/root/.local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex
cg_setup() {
  mkdir -p $CG
  echo 1536M > $CG/memory.max; echo 4G > $CG/memory.swap.max; echo "200000 100000" > $CG/cpu.max
  echo "+memory +cpu +pids" > $CG/cgroup.subtree_control
  for c in mock agents park; do mkdir -p $CG/$c; done
}
# per-agent isolated home; never the real ~/.claude or ~/.codex
agent_home() { # $1=id -> prints dir, makes workspace git repo
  local h=$S/h/$1
  if [ ! -d $h/ws ]; then
    mkdir -p $h/ws $h/.claude $h/.codex
    (cd $h/ws && git init -q && echo "agent $1" > README.md && git add . && git -c user.email=s@x -c user.name=s commit -qm init)
    cat > $h/.codex/config.toml <<T
model = "gpt-mock"
model_provider = "mock"
[model_providers.mock]
name = "mock"
base_url = "http://127.0.0.1:$PORT/v1"
env_key = "MOCK_OPENAI_KEY"
wire_api = "responses"
request_max_retries = 1
stream_max_retries = 1
[features]
plugins = false
apps = false
T
  fi
  echo $h
}
agent_env() { # $1=home
  echo env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$1 USER=agent TERM=dumb \
    XDG_CONFIG_HOME=$1/.config XDG_CACHE_HOME=$1/.cache XDG_DATA_HOME=$1/.local/share XDG_STATE_HOME=$1/.local/state \
    CLAUDE_CONFIG_DIR=$1/.claude ANTHROPIC_BASE_URL=http://127.0.0.1:$PORT ANTHROPIC_API_KEY=sk-ant-mock-not-real \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 \
    CODEX_HOME=$1/.codex MOCK_OPENAI_KEY=sk-mock-not-real
}
# one turn. $1=kind(claude|codex) $2=home $3=resume(0/1)
turn_cmd() {
  local k=$1 h=$2 r=$3 E; E=$(agent_env $h)
  if [ $k = claude ]; then
    if [ $r = 1 ] && [ -s $h/sid ]; then echo "cd $h/ws && $E $CLAUDE_BIN -p --resume $(cat $h/sid) --allowedTools Bash --output-format json continue"
    else echo "cd $h/ws && $E $CLAUDE_BIN -p --allowedTools Bash --output-format json 'look around the repo'"; fi
  else
    if [ $r = 1 ]; then echo "cd $h/ws && $E $CODEX_BIN exec resume --last --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check continue"
    else echo "cd $h/ws && $E $CODEX_BIN exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check 'look around the repo'"; fi
  fi
}
pss_of() { awk '/^Pss:/{p=$2}/^Rss:/{r=$2}/^Swap:/{s=$2}END{print r, p, s}' /proc/$1/smaps_rollup 2>/dev/null; }
