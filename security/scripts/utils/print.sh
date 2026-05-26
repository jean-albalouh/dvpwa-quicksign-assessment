#!/usr/bin/env bash
# print.sh — helpers d'affichage colorés pour scripts security/
# Usage:
#   source "$(dirname "$0")/utils/print.sh"
#   info "scan en cours..."
#   ok "done"
#   warning "valeur manquante"
#   error "outil introuvable"
#   debug "trace"
#   step 2 6 "deploy check"
#   hr

# Désactive couleurs si stdout != tty ou NO_COLOR défini.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
else
  C_RESET=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""
fi

# Préfixe par défaut = nom du script appelant (sans .sh)
_print_tag() {
  local tag="${TAG:-${0##*/}}"
  printf "[%s]" "${tag%.sh}"
}

info()    { printf "%s %s%s%s\n" "$(_print_tag)" "$C_BLUE"   "$*" "$C_RESET"; }
ok()      { printf "%s %s%s%s\n" "$(_print_tag)" "$C_GREEN"  "$*" "$C_RESET"; }
warning() { printf "%s %s%s%s\n" "$(_print_tag)" "$C_YELLOW" "$*" "$C_RESET" >&2; }
error()   { printf "%s %s%s%s\n" "$(_print_tag)" "$C_RED"    "$*" "$C_RESET" >&2; }
debug()   { [ -n "${DEBUG:-}" ] && printf "%s %s%s%s\n" "$(_print_tag)" "$C_BLUE" "$*" "$C_RESET" >&2; return 0; }

# step <n> <total> <message>
step() {
  local n="$1" total="$2"; shift 2
  printf "%s %s(%s/%s)%s %s\n" \
    "$(_print_tag)" "$C_BLUE" "$n" "$total" "$C_RESET" "$*"
}

# section header
section() {
  printf "\n%s== %s ==%s\n" "$C_BLUE" "$*" "$C_RESET"
}

# horizontal rule
hr() {
  local cols="${COLUMNS:-60}"
  printf '%.0s-' $(seq 1 "$cols")
  printf "\n"
}

# require <cmd> — exit si binaire absent
require() {
  if ! command -v "$1" >/dev/null 2>&1; then
    error "binaire requis introuvable: $1"
    exit 127
  fi
}
