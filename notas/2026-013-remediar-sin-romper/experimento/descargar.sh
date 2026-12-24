#!/usr/bin/env bash
# Descarga las tres fuentes públicas en commits fijados, solo las rutas que se usan.
set -euo pipefail
D="$1"; mkdir -p "$D"
clonar() {   # url commit destino rutas...
  local url=$1 commit=$2 dst=$3; shift 3
  [ -d "$D/$dst/.git" ] && return 0
  git init -q "$D/$dst"
  git -C "$D/$dst" remote add origin "$url"
  git -C "$D/$dst" sparse-checkout set --no-cone "$@"
  git -C "$D/$dst" fetch -q --depth 1 --filter=blob:none origin "$commit"
  git -C "$D/$dst" checkout -q FETCH_HEAD
}
# Avisos de seguridad de Debian (DSA y DLA), equipo de seguridad de Debian
clonar https://salsa.debian.org/security-tracker-team/security-tracker.git \
  3ff14e77c0214506b4d59f611cbe5f76775a6d3b debian '/data/DSA/list' '/data/DLA/list'
# Avisos ICS de CISA en CSAF, TLP:WHITE
clonar https://github.com/cisagov/CSAF.git \
  e3f8515adfc82c60adce58569b7b040abf3411a7 csaf '/csaf_files/OT/white/*/*.json'
# Remediaciones de configuración de ComplianceAsCode (SCAP Security Guide)
clonar https://github.com/ComplianceAsCode/content.git \
  d03edcc05eb4fb81034d358a657045283486d40d cac '/linux_os/**/rule.yml' '/linux_os/**/ansible/*.yml' \
  '/linux_os/**/bash/*.sh' '/shared/templates/**'
