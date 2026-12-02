#!/bin/bash

# Used to prepare data for production env.
#
# Example:
# $ scripts/prepare_data.sh --content_dir builds/content_dir \
#                           --url_dirname_root web_uri_root \
#                           --out_dir builds/out_dir \
#                           --verbose
#
# To populate a docker volume using the generated data:
#   $ docker container run --rm -v sserv-assets-vol:/tgt/ \
#                               -v ./sserv-assets.tar.gz:/src \
#                               busybox tar xzvf /src -C /tgt/
#
# Unrelated to what this script does but documenting here for locality. To
# populate the sserv-config-vol:
#   $ docker container run --rm -v sserv-config-vol:/tgt/ \
#                               -v ./conf/.:/src busybox cp -vr /src/. /tgt/
#
#     '/src/./server.key' -> '/tgt/server.key'
#     '/src/./server.cert' -> '/tgt/server.cert'
#     '/src/./master.key' -> '/tgt/master.key'
#     '/src/.' -> '/tgt/'
#
# master.key is only needed if the server is run with --log_encrypted_creds.

set -o nounset
set -o pipefail
set -o errexit

VERBOSE=false
# Keep in sync with configure_tool's --min_pass_length default.
MIN_PASS_LEN=32

function f_parse_cli_args() {
  shopt -s nocasematch

  while [[ $# -gt 0 ]]; do
  key="$1"
    case $key in
      --content_dir)
        CONTENT_DIR="$2"
        shift # past argument
        shift # past value
      ;;
      --url_dirname_root)
        URL_DIRNAME_ROOT="$2"
        shift # past argument
        shift # past value
      ;;
      --out_dir)
        OUT_DIR="$2"
        shift # past argument
        shift # past value
      ;;
      -v | --verbose)
        VERBOSE="true"
        shift # past argument
      ;;
      *)    # unknown option
        echo "FATAL: Unknown option: $1" 1>&2
        exit 1
      ;;
    esac
  done
  shopt -u nocasematch
}

function f_get_password() {
  IFS= read -r -sp "Enter password: " PASSWORD
  echo
  if [ "${#PASSWORD}" -lt "${MIN_PASS_LEN}" ]; then
    echo "FATAL: password must have at least ${MIN_PASS_LEN} characters" 1>&2
    exit 1
  fi

  IFS= read -r -sp "retype password: " RETYPED_PASS

  if [ "${PASSWORD}" != "${RETYPED_PASS}" ]; then
    echo "FATAL: passwords do NOT match!!" 1>&2
    exit 1
  fi
}

function f_is_dir_empty() {
  local dir="$1"
  if [ -z "$( ls -A "${dir}" )" ]; then
     return 0
  fi

  return 1
}

function f_validate {
  # All files within $CONTENT_DIR are expected to start with
  # $URL_DIRNAME_ROOT ('configure_tool' asserts it).
  # It might be possible to relax this check and obtain the required
  # dir structure via bind mounts; bind mounts require superuser privs though.
  echo "INFO: content_dir: ${CONTENT_DIR}"
  while IFS= read -r -d '' file; do
    # impact to app when $URL_DIRNAME_ROOT contains globbing, wildcards, etc.?
    if [[ "${file}" =~ ^.*${URL_DIRNAME_ROOT}.* ]]; then
      continue
    fi
    echo "FATAL: --content_dir has files that don't start with the --url_dirname_root ${URL_DIRNAME_ROOT} vs ${file}" 1>&2
    exit 1
  done < <(find "${CONTENT_DIR:?}" -mindepth 1 -maxdepth 1 -print0)

  echo "INFO: out_dir: ${OUT_DIR}"
  if ! f_is_dir_empty "${OUT_DIR}"; then
    echo "FATAL: ${OUT_DIR} is NOT empty"
    exit 1
  fi
}

f_parse_cli_args "$@"
f_validate
mkdir -vp "${OUT_DIR}"
f_get_password

IMAGE_NAME="sserv/prod-data-tmp-image:$(git rev-parse --short HEAD)"
docker build --build-context content-dir="${CONTENT_DIR}" \
             --build-arg URL_DIRNAME_ROOT="${URL_DIRNAME_ROOT}" \
             --secret id=default-pass-file,src=<(echo -n "${PASSWORD}") \
             -f "$(git rev-parse --show-toplevel)/deployment/docker/Dockerfile" \
             --target prepare-data-stage\
             --tag "${IMAGE_NAME}" \
             "$(git rev-parse --show-toplevel)"

CONTAINER_ID=$(docker create "${IMAGE_NAME}")
docker cp "${CONTAINER_ID}":data/out_dir "${OUT_DIR}"
docker container rm -fv "${CONTAINER_ID}"
tar cvzf "${OUT_DIR}"/sserv-assets.tar.gz --remove-files -C "${OUT_DIR}/out_dir" .

if [ "$VERBOSE" == "true" ]; then
  printf "\n\n====================> tool output <=====================\n\n"
  docker container run --rm "${IMAGE_NAME}" cat /tmp/configure_tool.INFO
  printf "\n========================================================\n\n"
fi

docker image rm "${IMAGE_NAME}"
echo "Done."
