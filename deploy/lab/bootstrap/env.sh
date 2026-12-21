#!/usr/bin/env bash
# Creates deploy/lab/.env.lab from .env.lab.example with fresh random values (only if it is missing).
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env.lab ] && exit 0
chars() { (set +o pipefail; LC_ALL=C tr -dc "$1" </dev/urandom | head -c "$2"); }  # tr ends with SIGPIPE
rnd() { chars 'A-Za-z0-9' "$1"; }
while IFS= read -r line; do
  while [[ $line != \#* && $line == *@*@* ]]; do
    ph=${line#*@}; ph=${ph%%@*}
    case $ph in
      random*) v=$(rnd "${ph#random}") ;;
      password) v="Lab-$(rnd 16)!" ;;              # tine's policy: letters, digits, special char
      pin) v=$(chars '0-9' 6) ;;
      fernet) v=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_') ;;
      base32) v=$(head -c 20 /dev/urandom | base32) ;;
      *) echo "unknown placeholder @$ph@" >&2; exit 1 ;;
    esac
    line=${line/@$ph@/$v}
  done
  printf '%s\n' "$line"
done < .env.lab.example > .env.lab.tmp
chmod 600 .env.lab.tmp && mv .env.lab.tmp .env.lab
echo "deploy/lab/.env.lab created with random values"
