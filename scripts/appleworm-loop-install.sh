#!/usr/bin/env bash
# Install the runtime host's MLX continuous-loop LaunchAgents. Mirrors the launchd model
# (RunAtLoad/KeepAlive):
#   - com.appleworm.mlx-hunt     : KeepAlive hunter, continuous GLM hunt cycles (re-preflights server each restart)
#   - com.appleworm.mlx-overseer : hourly MLX self-improvement pass (installed DISABLED until verified)
# Idempotent: re-run to update the plists. Enable the overseer explicitly once its pass is verified.
set -euo pipefail
ROOT="$HOME/appleworm"
LA="$HOME/Library/LaunchAgents"
UID_N="$(id -u)"
USER_N="$(id -un)"
mkdir -p "$LA" "$ROOT/data/learning/mlx-hunt"

# Hunter: finite CYCLES per process (re-preflights the peer MLX server + re-derives the served model id
# on each KeepAlive restart — important when the peer swaps GLM↔DeepSeek), KeepAlive for continuity,
# ThrottleInterval so a down server can't cause a tight restart loop.
cat > "$LA/com.appleworm.mlx-hunt.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.appleworm.mlx-hunt</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>$ROOT/scripts/appleworm-mlx-only.sh</string>
  </array>
  <key>WorkingDirectory</key><string>$ROOT</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>APPLEWORM_CYCLES</key><string>15</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>60</integer>
  <key>StandardOutPath</key><string>$ROOT/data/learning/mlx-hunt/launchd.out.log</string>
  <key>StandardErrorPath</key><string>$ROOT/data/learning/mlx-hunt/launchd.err.log</string>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
PLIST

# Overseer: one self-improvement pass per fire, hourly. RunAtLoad false + installed DISABLED so it does not
# edit source autonomously until a clean pass is confirmed; enable with the two launchctl lines printed below.
cat > "$LA/com.appleworm.mlx-overseer.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.appleworm.mlx-overseer</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>$ROOT/scripts/appleworm-mlx-overseer.sh</string>
  </array>
  <key>WorkingDirectory</key><string>$ROOT</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>RunAtLoad</key><false/>
  <key>StartInterval</key><integer>3600</integer>
  <key>StandardOutPath</key><string>$ROOT/data/learning/mlx-hunt/overseer.out.log</string>
  <key>StandardErrorPath</key><string>$ROOT/data/learning/mlx-hunt/overseer.err.log</string>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
PLIST

# Hunter: bootstrap + enable + kickstart (start now).
launchctl bootout "gui/$UID_N/com.appleworm.mlx-hunt" 2>/dev/null || true
launchctl bootstrap "gui/$UID_N" "$LA/com.appleworm.mlx-hunt.plist"
launchctl enable "gui/$UID_N/com.appleworm.mlx-hunt"
launchctl kickstart -k "gui/$UID_N/com.appleworm.mlx-hunt"
echo "[loop-install] com.appleworm.mlx-hunt installed + started (continuous, KeepAlive)."

# Overseer: bootstrap but DISABLE (loaded, won't run) until its pass is verified.
launchctl bootout "gui/$UID_N/com.appleworm.mlx-overseer" 2>/dev/null || true
launchctl bootstrap "gui/$UID_N" "$LA/com.appleworm.mlx-overseer.plist"
launchctl disable "gui/$UID_N/com.appleworm.mlx-overseer"
echo "[loop-install] com.appleworm.mlx-overseer installed but DISABLED."
echo "[loop-install] after a clean overseer pass, enable it with:"
echo "    launchctl enable gui/$UID_N/com.appleworm.mlx-overseer && launchctl kickstart gui/$UID_N/com.appleworm.mlx-overseer"

# Self-audit: periodic one-shot LaunchAgent (25 min) refreshing data/self_audit_summary.json.
# Without it the doctor's self-audit-summary-fresh check fails on the runtime host.
cat > "$LA/com.appleworm.selfaudit.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.appleworm.selfaudit</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>$ROOT/scripts/self_audit.py</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>$HOME</string>
    <key>APPLEWORM_ROOT</key><string>$ROOT</string>
    <key>APPLEWORM_SELF_AUDIT_SLACK</key><string>0</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>1500</integer>
  <key>StandardOutPath</key><string>$ROOT/logs/self-audit.out</string>
  <key>StandardErrorPath</key><string>$ROOT/logs/self-audit.err</string>
  <key>WorkingDirectory</key><string>$ROOT</string>
</dict>
</plist>
PLIST
launchctl bootout "gui/$UID_N/com.appleworm.selfaudit" 2>/dev/null || true
launchctl bootstrap "gui/$UID_N" "$LA/com.appleworm.selfaudit.plist"
launchctl enable "gui/$UID_N/com.appleworm.selfaudit"
launchctl kickstart -k "gui/$UID_N/com.appleworm.selfaudit"
echo "[loop-install] com.appleworm.selfaudit installed + started (25m interval)."

# Host reaper: persistent reclaim loop (orphans, work dirs, caches, cores, IPSW temp).
# gui/501 agent form (no sudo on the SIP-on runtime host) -- loses only root-orphan SIGKILL vs the
# com.appleworm.host-reaper LaunchDaemon in scripts/; installed here so a fresh enablement bootstraps it.
cat > "$LA/com.appleworm.host-reaper.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.appleworm.host-reaper</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>$ROOT/scripts/host_reaper.py</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>$HOME</string>
    <key>APPLEWORM_ROOT</key><string>$ROOT</string>
    <key>APPLEWORM_LAB_RESOURCES_CONFIG</key><string>$ROOT/config/lab-resources.yaml</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardOutPath</key><string>$ROOT/logs/host-reaper.launchd.log</string>
  <key>StandardErrorPath</key><string>$ROOT/logs/host-reaper.launchd.log</string>
  <key>WorkingDirectory</key><string>$ROOT</string>
</dict>
</plist>
PLIST
launchctl bootout "gui/$UID_N/com.appleworm.host-reaper" 2>/dev/null || true
launchctl bootstrap "gui/$UID_N" "$LA/com.appleworm.host-reaper.plist"
launchctl enable "gui/$UID_N/com.appleworm.host-reaper"
launchctl kickstart -k "gui/$UID_N/com.appleworm.host-reaper"
echo "[loop-install] com.appleworm.host-reaper installed + started (reclaim loop)."

# Tart base refresh: rebuilds the SIP-on Tart base when the host-exact one is absent (--if-base-absent).
# Hourly; NO RunAtLoad (a heavy build must not fire at install). The disk floor is NOT pinned here: the
# runtime adaptive layer manages APPLEWORM_TART_BASE_REFRESH_MIN_FREE_GB (it lowers the floor under disk
# pressure to unblock the build); scripts/tart-base-refresh.sh's default 100 is only the fallback.
cat > "$LA/com.appleworm.tart-base-refresh.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.appleworm.tart-base-refresh</string>
  <key>ProgramArguments</key>
  <array>
    <string>$ROOT/bin/appleworm-mem</string>
    <string>tart-base-refresh</string>
    <string>--force</string>
    <string>--if-base-absent</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>$HOME</string>
    <key>USER</key><string>$USER_N</string>
    <key>PATH</key><string>$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>StartInterval</key><integer>3600</integer>
  <key>StandardOutPath</key><string>$ROOT/logs/tart-base-refresh.launchd.out</string>
  <key>StandardErrorPath</key><string>$ROOT/logs/tart-base-refresh.launchd.err</string>
  <key>WorkingDirectory</key><string>$ROOT</string>
</dict>
</plist>
PLIST
launchctl bootout "gui/$UID_N/com.appleworm.tart-base-refresh" 2>/dev/null || true
launchctl bootstrap "gui/$UID_N" "$LA/com.appleworm.tart-base-refresh.plist"
launchctl enable "gui/$UID_N/com.appleworm.tart-base-refresh"
echo "[loop-install] com.appleworm.tart-base-refresh installed (hourly --if-base-absent; not kickstarted)."

# Hunt-events rotation: bounds data/hunt_events.jsonl so agentd AppendBatchChecked's readAllLocked()
# stays fast (atomic-rename rotation at CAP_MB; gzip-archives the full segment, intel-safe). It only
# lived in the retired sudo-model deploy-launchd.sh, so a gui-domain enablement never bootstrapped it
# -> unbounded hunt_events.jsonl -> the append-ETIMEDOUT bloat class (the 2026-12-17 6.5GB regression).
cat > "$LA/com.appleworm.hunt-events-rotate.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.appleworm.hunt-events-rotate</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>$ROOT/scripts/hunt-events-rotate.sh</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>$HOME</string>
    <key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin</string>
    <key>APPLEWORM_ROOT</key><string>$ROOT</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>1800</integer>
  <key>StandardOutPath</key><string>$ROOT/logs/hunt-events-rotate.launchd.log</string>
  <key>StandardErrorPath</key><string>$ROOT/logs/hunt-events-rotate.launchd.log</string>
  <key>WorkingDirectory</key><string>$ROOT</string>
</dict>
</plist>
PLIST
launchctl bootout "gui/$UID_N/com.appleworm.hunt-events-rotate" 2>/dev/null || true
launchctl bootstrap "gui/$UID_N" "$LA/com.appleworm.hunt-events-rotate.plist"
launchctl enable "gui/$UID_N/com.appleworm.hunt-events-rotate"
launchctl kickstart -k "gui/$UID_N/com.appleworm.hunt-events-rotate"
echo "[loop-install] com.appleworm.hunt-events-rotate installed + started (30m interval; under-cap no-op)."

echo "--- loaded appleworm jobs ---"
launchctl list | grep -i appleworm || true
