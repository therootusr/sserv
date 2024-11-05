#!/bin/bash

## Support form-factors:
##   - docker container
## Example:

set -o nounset
set -o pipefail
set -o errexit

function f_parse_cli_args() {
  shopt -s nocasematch

  while [[ $# -gt 0 ]]; do
  key="$1"
    case $key in
      --type)
        BUILD_TYPE="$2"
        shift # past argument
        shift # past value
      ;;
      *)    # unknown option
        echo "FATAL: Unknown option: $1" 1>&2
        exit 1
      ;;
    esac
  done
  shopt -u nocasematch
}

function f_docker_compose() {
  BUILD_TYPE="$1"
  shift # docker compose CMD post shift
  PROJECT_ROOT="$(git rev-parse --show-toplevel)"
  COMPOSE_ROOT="${PROJECT_ROOT}/deployment/docker"
  docker compose -f "${COMPOSE_ROOT}/compose.${BUILD_TYPE}.yaml" --env-file "${COMPOSE_ROOT}/env.${BUILD_TYPE}" "$@"
}

function f_build_dev() {
  f_docker_compose "dev" up -d
}

function f_build_test() {
  # The same image should be used in a release cycle: qa, staging, prod
  f_docker_compose "prod" up -d
}

function is_pwd_inside_git_repo() {
    git rev-parse --is-inside-work-tree >/dev/null 2>&1
}

function f_build_allclean() {
  # Can run jq on docker inspect for containers to figure out if
  # any containers belong to an owned compose project.
  # We'll just cleanup everything as `docker down` seems to be idempotent.
  f_docker_compose "dev" down -v --rmi all
  f_docker_compose "prod" down -v --rmi all
  echo "cleanup successful!"
}

f_parse_cli_args "$@"

case $BUILD_TYPE in
  dev)
    f_build_dev
  ;;
  test)
    f_build_test
  ;;
  allclean)
    f_build_allclean
  ;;
  *)    # unknown option
    echo "FATAL: Unknown BUILD_TYPE: $BUILD_TYPE" 1>&2
    exit 1
  ;;
esac
