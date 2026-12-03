#!/usr/bin/env bash
# EasyPot without Docker.
#
#   ./install.sh                          Install Node if needed, build, and rebuild automatically on every `git pull`.
#   sudo ./install.sh --service beside    Also run it as a service beside your nginx or load balancer: decoys only.
#        --listen 10.0.1.30               ...on this private address (default 127.0.0.1, for nginx on this server).
#        --trust-proxy 2                  ...when a CDN sits in front of that proxy (default 1).
#   sudo ./install.sh --service protect   Also run it as a service in front of your app (settings: deploy/protect/.env).
#        --no-caddy                       ...without Caddy, when nginx, a load balancer or your own Caddy already does HTTPS.
#   ./install.sh --update                 What `git pull` runs: rebuild if anything changed, re-apply .env, restart.
#   ./install.sh --status                 Is it running and healthy?
#   sudo ./install.sh --uninstall         Stop and remove the services. Keeps the data in /var/lib/easypot.
#
# 'protect' reads the same .env as deploy/protect's Docker Compose file, so you can switch between the two.
# Your own decoys go in easypot.config.json in this directory.
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NODE_MIN=20.6.0
NODE_LINE=latest-v22.x
ETC=/etc/easypot
STATE=$ETC/install.conf
DATA=/var/lib/easypot
UNITS=/etc/systemd/system
SVC_USER=easypot

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mok\033[0m    %s\n' "$*"; }
note() { printf '  \033[33mnote\033[0m  %s\n' "$*"; }
die()  { printf '  \033[31mstop\033[0m  %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'; exit "${1:-0}"; }

# ---------------------------------------------------------------------------------------------- node

version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }

node_ok() { # path
  [ -x "$1" ] || return 1
  local v; v=$("$1" -p 'process.versions.node' 2>/dev/null) || return 1
  version_ge "$v" "$NODE_MIN"
}

sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

install_node() {
  local os arch
  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) die "no Node.js $NODE_MIN+ found; install it from https://nodejs.org and run this again" ;; esac
  case "$(uname -m)" in x86_64|amd64) arch=x64 ;; aarch64|arm64) arch=arm64 ;; *) die "no Node.js build for $(uname -m); install Node.js $NODE_MIN+ yourself and run this again" ;; esac
  command -v curl >/dev/null || die "curl is needed to download Node.js"
  local base="https://nodejs.org/dist/$NODE_LINE" tmp file sum
  tmp=$(mktemp -d)
  curl -fsSL "$base/SHASUMS256.txt" -o "$tmp/SHASUMS256.txt" || die "couldn't reach nodejs.org"
  file=$(grep -oE "node-v[0-9.]+-$os-$arch\.tar\.gz" "$tmp/SHASUMS256.txt" | head -1)
  [ -n "$file" ] || die "nodejs.org has no $os-$arch build in $NODE_LINE"
  sum=$(grep " $file\$" "$tmp/SHASUMS256.txt" | cut -d' ' -f1)
  echo "  downloading $file"
  curl -fsSL "$base/$file" -o "$tmp/$file"
  [ "$(sha256_of "$tmp/$file")" = "$sum" ] || { rm -rf "$tmp"; die "checksum mismatch for $file; not installing it"; }
  rm -rf "$REPO/.node"; mkdir -p "$REPO/.node"
  tar -xzf "$tmp/$file" -C "$REPO/.node" --strip-components=1
  rm -rf "$tmp"
  ok "Node.js $("$REPO/.node/bin/node" -v) installed in .node/ (only EasyPot uses it)"
}

find_node() {
  if node_ok "$REPO/.node/bin/node"; then NODE="$REPO/.node/bin/node"
  elif command -v node >/dev/null && node_ok "$(command -v node)"; then NODE=$(command -v node)
  else
    if command -v node >/dev/null; then note "system Node.js is $(node -v); EasyPot needs $NODE_MIN or newer"; fi
    install_node; NODE="$REPO/.node/bin/node"
  fi
  # npm scripts call `node`, so put the chosen one first.
  PATH="$(dirname "$NODE"):$PATH"; export PATH
  NPM="$(dirname "$NODE")/npm"; [ -x "$NPM" ] || NPM=$(command -v npm) || die "npm not found next to $NODE"
}

# --------------------------------------------------------------------------------------------- build

repo_owner() { stat -c %U "$REPO" 2>/dev/null || stat -f %Su "$REPO"; }

build() {
  if [ -n "${SKIP_BUILD:-}" ]; then find_node; return; fi
  # When run with sudo on a checkout someone else owns, build as them, so their next `git pull` can rebuild.
  if [ "$(id -u)" = 0 ] && [ "$(repo_owner)" != root ] && [ -z "${EASYPOT_AS_OWNER:-}" ]; then
    sudo -u "$(repo_owner)" -H EASYPOT_AS_OWNER=1 "$REPO/install.sh" --build-only
    find_node; return
  fi
  find_node
  cd "$REPO"
  local stamp="node_modules/.easypot-installed" want
  want="$(sha256_of package-lock.json) $("$NODE" -v)"
  if [ ! -f "$stamp" ] || [ "$(cat "$stamp")" != "$want" ]; then
    echo "  installing dependencies"
    "$NPM" ci --include=dev --no-audit --no-fund --no-update-notifier --loglevel=error >/dev/null
    echo "$want" > "$stamp"
  fi
  echo "  building"
  "$NPM" run --silent build
  ok "built with Node.js $("$NODE" -v)"
}

as_owner() { if [ "$(id -u)" = 0 ] && [ "$(repo_owner)" != root ]; then sudo -u "$(repo_owner)" -H "$@"; else "$@"; fi; }

enable_hooks() {
  [ -d "$REPO/.git" ] && command -v git >/dev/null || return 0
  if [ "$(as_owner git -C "$REPO" config --get core.hooksPath || true)" != ".githooks" ]; then
    as_owner git -C "$REPO" config core.hooksPath .githooks
  fi
  ok "git pull now rebuilds EasyPot (and restarts it if it runs as a service)"
}

# ------------------------------------------------------------------------------------------- service

need_root() { [ "$(id -u)" = 0 ] || die "this step installs system services: run it with sudo"; }
need_systemd() { command -v systemctl >/dev/null && [ -d /run/systemd/system ] || die "systemd isn't running here. Use 'npm start' under your own process manager, or Docker."; }

declare -A E=()
read_env() { # file: KEY=value lines, read the way Docker Compose reads them (no shell evaluation)
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    [[ "$line" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
    local k="${BASH_REMATCH[1]}" v="${BASH_REMATCH[2]}"
    v="${v%"${v##*[![:space:]]}"}"
    if [[ "$v" =~ ^\"(.*)\"$ || "$v" =~ ^\'(.*)\'$ ]]; then v="${BASH_REMATCH[1]}"; fi
    E[$k]="$v"
  done < "$1"
}
env_get() { printf '%s' "${E[$1]:-${2:-}}"; }
require() { local k; for k in "$@"; do [ -n "${E[$k]:-}" ] || die "set $k in $ENV_FILE"; done; }
hostlist() { # comma separated host names only; anything else could change the Caddyfile
  local v="$1" name="$2"
  [[ "$v" =~ ^[A-Za-z0-9.,:[:space:]-]*$ ]] || die "$name may only hold host names separated by commas"
  echo "$v" | tr -s ' ' | sed 's/^ //; s/ $//'
}
q() { local v="$1"; v=${v//\\/\\\\}; v=${v//\"/\\\"}; printf '"%s"' "$v"; } # systemd EnvironmentFile quoting

write_env() {
  local out=$ETC/easypot.env tmp
  tmp=$(mktemp)
  {
    echo "# Written by install.sh. To change: sudo ./install.sh --service $KIT (with your options), or edit deploy/protect/.env and run --update"
    echo "NODE_ENV=production"
    echo "EASYPOT_LOG_PATH=$DATA/easypot-hits.jsonl"
    echo "EASYPOT_HOST=$(q "$LISTEN_HOST")"
    echo "EASYPOT_HEALTH_HOST=$(q "$LISTEN_HOST")"
    echo "EASYPOT_TRUST_PROXY=$(q "$TRUST")"
    if [ "$KIT" = beside ]; then
      echo "EASYPOT_DECOYS_ONLY=true"
    else
      local up; up=$(env_get UPSTREAM)
      up=${up//host.docker.internal/127.0.0.1}   # the Docker name for "this server"
      echo "EASYPOT_UPSTREAM=$(q "$up")"
    fi
  } > "$tmp"
  install -m 600 -o root -g root "$tmp" "$out"; rm -f "$tmp"
}

write_caddyfile() {
  local tmp; tmp=$(mktemp)
  {
    echo "# Written by install.sh from $ENV_FILE. Edit that file, then run: sudo ./install.sh --update"
    echo "{"
    [ -n "$(env_get ACME_EMAIL)" ] && printf '\temail %s\n' "$(env_get ACME_EMAIL)"
    printf '\tadmin off\n}\n\n'
    printf '%s {\n\treverse_proxy 127.0.0.1:8080\n}\n' "$DOMAINS"
  } > "$tmp"
  install -m 644 -o root -g root "$tmp" "$ETC/Caddyfile"; rm -f "$tmp"
}

hardening() {
  cat <<'EOF'
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictNamespaces=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
StateDirectory=easypot
StateDirectoryMode=0750
EOF
}

write_units() {
  cat > "$UNITS/easypot.service" <<EOF
# Written by $REPO/install.sh
[Unit]
Description=EasyPot ($KIT)
Wants=network-online.target
After=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_USER
WorkingDirectory=$REPO
EnvironmentFile=$ETC/easypot.env
ExecStart=$NODE $REPO/dist/index.js
Restart=always
RestartSec=3
LimitNOFILE=65536
CapabilityBoundingSet=
$(hardening)

[Install]
WantedBy=multi-user.target
EOF
  if [ "$CADDY" = yes ]; then
    cat > "$UNITS/easypot-caddy.service" <<EOF
# Written by $REPO/install.sh
[Unit]
Description=Caddy for EasyPot (automatic HTTPS)
Wants=network-online.target
After=network-online.target easypot.service

[Service]
User=$SVC_USER
Group=$SVC_USER
Environment=XDG_DATA_HOME=$DATA/caddy XDG_CONFIG_HOME=$DATA/caddy-config
ExecStart=$CADDY_BIN run --config $ETC/Caddyfile --adapter caddyfile
Restart=always
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
$(hardening)

[Install]
WantedBy=multi-user.target
EOF
  fi
}

get_caddy() {
  CADDY_BIN=$(command -v caddy || true)
  if [ -n "$CADDY_BIN" ]; then
    if systemctl is-active --quiet caddy 2>/dev/null; then
      die "Caddy already runs here (caddy.service) and holds ports 80/443. Run this with --no-caddy instead, and add to your Caddyfile: <your domains> { reverse_proxy 127.0.0.1:8080 }"
    fi
    return
  fi
  echo "  installing Caddy"
  if command -v apt-get >/dev/null; then
    # Caddy's own package repository (https://caddyserver.com/docs/install)
    apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https curl gnupg >/dev/null
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq >/dev/null && apt-get install -y -qq caddy >/dev/null
    systemctl disable --now caddy >/dev/null 2>&1 || true   # the package's own service; EasyPot runs its own
    CADDY_BIN=$(command -v caddy)
  else
    # Any other Linux: the signed-off release binary, checked against its published SHA-512.
    local arch tag v tmp
    case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) die "install Caddy yourself, then run this again" ;; esac
    tag=$(curl -fsSL https://api.github.com/repos/caddyserver/caddy/releases/latest | grep -oE '"tag_name": *"v[0-9.]+"' | grep -oE 'v[0-9.]+')
    [ -n "$tag" ] || die "couldn't find the latest Caddy release; install Caddy yourself and run this again"
    v=${tag#v}; tmp=$(mktemp -d)
    local u="https://github.com/caddyserver/caddy/releases/download/$tag"
    curl -fsSL "$u/caddy_${v}_linux_${arch}.tar.gz" -o "$tmp/caddy.tar.gz"
    curl -fsSL "$u/caddy_${v}_checksums.txt" -o "$tmp/sums"
    [ "$(sha512sum "$tmp/caddy.tar.gz" | cut -d' ' -f1)" = "$(grep " caddy_${v}_linux_${arch}.tar.gz\$" "$tmp/sums" | cut -d' ' -f1)" ] || die "Caddy checksum mismatch; not installing it"
    tar -xzf "$tmp/caddy.tar.gz" -C "$tmp" caddy
    install -m 755 "$tmp/caddy" /usr/local/bin/caddy; rm -rf "$tmp"
    CADDY_BIN=/usr/local/bin/caddy
  fi
  ok "Caddy $("$CADDY_BIN" version | cut -d' ' -f1) installed"
}

wait_healthy() {
  local port
  port=8081
  for _ in $(seq 1 40); do
    if curl -fsS --max-time 2 "http://$LISTEN_HOST:$port/" >/dev/null 2>&1; then ok "EasyPot is up (health check ok)"; return 0; fi
    sleep 1
  done
  journalctl -u easypot -n 20 --no-pager 2>/dev/null || true
  die "EasyPot didn't come up; the log is above (journalctl -u easypot)"
}

install_service() {
  need_root; need_systemd
  E=(); ENV_FILE=""
  case "$KIT" in
    beside)
      CADDY=no
      [[ "$LISTEN_HOST" =~ ^[0-9A-Fa-f.:]+$ ]] || die "--listen takes an IP address, e.g. 10.0.1.30"
      ;;
    protect)
      ENV_FILE="$REPO/deploy/protect/.env"
      [ -f "$ENV_FILE" ] || die "first: cp deploy/protect/.env.example deploy/protect/.env and fill it in, then run this again"
      read_env "$ENV_FILE"
      require UPSTREAM
      TRUST=$(env_get TRUST_PROXY "$TRUST")
      [ "$CADDY" = no ] || { require DOMAINS; DOMAINS=$(hostlist "$(env_get DOMAINS)" DOMAINS); }
      # With Caddy in front, nothing else may reach EasyPot directly: a client could forge X-Forwarded-For.
      [ "$CADDY" = yes ] && LISTEN_HOST=127.0.0.1
      ;;
    *) die "--service takes 'beside' or 'protect'" ;;
  esac
  [[ "$TRUST" =~ ^[0-9]+$ ]] || die "the trust-proxy setting must be a number of proxies, e.g. 1"

  build
  id "$SVC_USER" >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --no-create-home --shell "$(command -v nologin || echo /bin/false)" "$SVC_USER"
  sudo -u "$SVC_USER" test -r "$REPO/dist/index.js" || die "the $SVC_USER user can't read $REPO. Clone EasyPot somewhere readable, like /opt/easypot."
  install -d -m 755 "$ETC"
  write_env
  if [ "$CADDY" = yes ]; then get_caddy; write_caddyfile
    "$CADDY_BIN" validate --config "$ETC/Caddyfile" --adapter caddyfile >/dev/null 2>&1 || die "the generated $ETC/Caddyfile doesn't validate: check the host names in $ENV_FILE"
  fi
  write_units
  printf 'REPO=%s\nKIT=%s\nCADDY=%s\nLISTEN_HOST=%s\nTRUST=%s\n' "$REPO" "$KIT" "$CADDY" "$LISTEN_HOST" "$TRUST" > "$STATE"

  systemctl daemon-reload
  systemctl enable --quiet easypot
  systemctl restart easypot
  wait_healthy
  if [ "$CADDY" = yes ]; then
    systemctl enable --quiet easypot-caddy; systemctl restart easypot-caddy; sleep 2
    systemctl is-active --quiet easypot-caddy || { journalctl -u easypot-caddy -n 20 --no-pager; die "Caddy didn't start; the log is above (is something else on ports 80/443?)"; }
    ok "Caddy is running; each certificate arrives as soon as its DNS points here"
  else systemctl disable --now --quiet easypot-caddy 2>/dev/null || true; rm -f "$UNITS/easypot-caddy.service"; fi

  echo
  bold "EasyPot runs as a service ($KIT). It starts at boot and restarts if it stops."
  echo "  logs        journalctl -u easypot -f     hits: $DATA/easypot-hits.jsonl"
  echo "  update      git pull   (rebuilds and restarts by itself)"
  echo "  own decoys  $REPO/easypot.config.json, then: sudo systemctl restart easypot"
  if [ "$KIT" = beside ]; then
    echo "  traffic     decoys on $LISTEN_HOST:8080, health check on $LISTEN_HOST:8081. Add deploy/nginx/easypot-decoys.conf to your nginx."
    [ "$LISTEN_HOST" = 127.0.0.1 ] || note "keep $LISTEN_HOST:8080 private (firewall it to your proxy): EASYPOT_TRUST_PROXY=$TRUST trusts X-Forwarded-For"
  elif [ "$CADDY" = no ]; then
    echo "  traffic     EasyPot listens on 127.0.0.1:8080. Point your proxy at it."
  else
    echo "  settings    edit $ENV_FILE, then: sudo ./install.sh --update"
  fi
}

update() {
  local saved_repo="" saved_kit="" saved_caddy="" saved_listen="" saved_trust=""
  if [ -f "$STATE" ]; then
    saved_repo=$(sed -n 's/^REPO=//p' "$STATE"); saved_kit=$(sed -n 's/^KIT=//p' "$STATE"); saved_caddy=$(sed -n 's/^CADDY=//p' "$STATE")
    saved_listen=$(sed -n 's/^LISTEN_HOST=//p' "$STATE"); saved_trust=$(sed -n 's/^TRUST=//p' "$STATE")
  fi
  if [ "$saved_repo" != "$REPO" ]; then build; return; fi   # not installed as a service from this checkout
  if [ "$(id -u)" != 0 ]; then
    build
    if sudo -n true 2>/dev/null; then exec sudo "$REPO/install.sh" --update --skip-build; fi
    note "built. To restart the service with it: sudo ./install.sh --update"
    return
  fi
  KIT=$saved_kit; CADDY=$saved_caddy; LISTEN_HOST=${saved_listen:-127.0.0.1}; TRUST=${saved_trust:-1}
  install_service
}

status() {
  if [ -f "$STATE" ] && command -v systemctl >/dev/null; then
    systemctl --no-pager --lines=0 status easypot easypot-caddy 2>/dev/null | grep -E '●|Active:' || true
  fi
  local h=127.0.0.1; [ -f "$STATE" ] && h=$(sed -n 's/^LISTEN_HOST=//p' "$STATE")
  if curl -fsS --max-time 2 "http://${h:-127.0.0.1}:8081/" >/dev/null 2>&1; then ok "health check ok"; else note "nothing answers on ${h:-127.0.0.1}:8081"; fi
}

uninstall() {
  need_root
  systemctl disable --now --quiet easypot easypot-caddy 2>/dev/null || true
  rm -f "$UNITS/easypot.service" "$UNITS/easypot-caddy.service" "$ETC/easypot.env" "$ETC/Caddyfile" "$STATE"
  systemctl daemon-reload 2>/dev/null || true
  ok "services removed. Data is still in $DATA; delete it yourself if you want it gone."
}

# ---------------------------------------------------------------------------------------------- main

ACTION=setup KIT="" CADDY=yes SKIP_BUILD="" LISTEN_HOST=127.0.0.1 TRUST=1
while [ $# -gt 0 ]; do
  case "$1" in
    --service) ACTION=service; KIT="${2:-}"; shift ;;
    --no-caddy) CADDY=no ;;
    --listen) LISTEN_HOST="${2:-}"; shift ;;
    --trust-proxy) TRUST="${2:-}"; shift ;;
    --update) ACTION=update ;;
    --build-only) ACTION=build ;;
    --skip-build) SKIP_BUILD=1 ;;
    --status) ACTION=status ;;
    --uninstall) ACTION=uninstall ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1"; usage 1 ;;
  esac
  shift
done

case "$ACTION" in
  build) build ;;
  setup)
    bold "EasyPot setup"
    build; enable_hooks
    echo
    n="node"; [ "$NODE" = "$REPO/.node/bin/node" ] && n=".node/bin/node"
    echo "  try it      EASYPOT_DECOYS_ONLY=true $n dist/index.js   then: curl http://127.0.0.1:8080/.env"
    echo "  run it      sudo ./install.sh --service beside   (or protect; see the top of this file)"
    ;;
  service) bold "EasyPot service setup"; enable_hooks; install_service ;;
  update) bold "EasyPot update"; update ;;
  status) status ;;
  uninstall) uninstall ;;
esac
