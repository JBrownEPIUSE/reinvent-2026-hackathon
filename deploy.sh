#!/usr/bin/env bash
# Usage: AWS_PROFILE=SB-US OWNER=jbrown ./deploy.sh [bootstrap|app|url|destroy]
#   bootstrap : ONE-TIME, run with an admin profile -> creates the scoped ergo-roaster-deployer role
#   app       : deploy/update the roaster AS the deployer role (no admin needed)
#   url       : print the HTTPS URL (contains the access token -> treat as a secret)
set -euo pipefail
cd "$(dirname "$0")/infra"
: "${OWNER:?set OWNER (tag value)}"
case "${1:-app}" in
  bootstrap)
    (cd bootstrap && tofu init -input=false >/dev/null && tofu apply -var "owner=$OWNER" "${@:2}")
    ;;
  app)
    ROLE="$(cd bootstrap && tofu output -raw deployer_role_arn 2>/dev/null || true)"
    [ -n "$ROLE" ] || { echo "No deployer role found; run './deploy.sh bootstrap' first (admin, once)." >&2; exit 1; }
    tofu init -input=false >/dev/null
    tofu apply -var "owner=$OWNER" -var "deployer_role_arn=$ROLE" "${@:2}"
    echo; echo "Open: $(tofu output -raw ergo_url)"
    ;;
  url) tofu output -raw ergo_url; echo ;;
  destroy)
    ROLE="$(cd bootstrap && tofu output -raw deployer_role_arn)"
    tofu destroy -var "owner=$OWNER" -var "deployer_role_arn=$ROLE" "${@:2}"
    ;;
  *) echo "usage: $0 [bootstrap|app|url|destroy]" >&2; exit 2 ;;
esac
