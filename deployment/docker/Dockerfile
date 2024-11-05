# syntax=docker.io/docker/dockerfile:1.11.0

# Some general notes:
# 1. Deployment options:
#    1.1. Single-container + volumes:
#         Named volumes for config, data, logs (prod compose).
#    2.2. Multi-container + volumes:
#         Data container for static assets, using "volumes_from" (dev compose).
#    3.3. Single-container:
#         Package all in one; requires more thought and prod changes for creds
#         update API to drop persistence (e.g., use external store for creds).
# dev and prod compose differ architecturally which may be unsound; just
# wanted to experiment with data-containers.
#
# 2. .dockerignore helps control what gets mounted/copied.
#    Though, might wanna use `git clean` before building.
#
# 3. COPY sources instead of bind-mounting and then build? Why exactly?
#      3.1. could impact intermediate build layers that get cached?
#      3.2. What's the exact impact?
#      3.3. RUN with bind mounts also lead to cache invalidation:
#        3.3.1 https://docs.docker.com/build/cache/invalidation/
#
# 4. bind mounts:
#      4.1. read-only (default):
#        4.1.1. Any writes to a file under bind mount fails build
#        4.1.2. running 'rm'/etc. on existing files goes through though has NO
#               effect.
#      4.2 readwrite/rw:
#        4.2.1 Any writes to a file under bind mount goes through
#  Regardless of read-only/readwrite attr, 'any' kind of
#  modification to files under bind mount seems to have NO effect.
#
# 5. gosu is employed to run sserv as non-root
#    The limtation at hand is that the app needs to use docker volumes
#    which are often created with superuser and at the same time we wanna run
#    the prod-app with a restricted user (ideally have a 'USER' instruction
#    in the 'prod-app' stage.
#      5.1. entypoint.sh sets perms for the file dependencies before
#           invoking gosu. The file deps reside on external docker vols.
#           Docker vols can be created with required uid/guid for vol drivers
#           that have driver-opts to support that. If the external vols have
#           the right uid/gid, gosu can be dropped, though this would
#           complicate and limit the volume setup options.
#      5.2. Named volumes complicate using something like
#           https://tinyurl.com/lizrice-non-root-scratch-dock. If the Go app
#           drops persistence, scratch images should work since shell utils
#           for setting volume perms won’t be needed.
#      5.3. Alternatively, separate service in compose could set volume perms,
#           allowing use of scratch images and dropping gosu.
#
# 6. Changes to files (file changed/added, NOT removed), under named ctxs leads
#    to build cache invalidation (tested manually; dunno what the doc says).

#------------------------------------------------------------------------------
# build-env
#------------------------------------------------------------------------------

# Build the required binaries statically
FROM golang:1.23.2 AS build-env
WORKDIR /build
COPY go/go.mod go/go.sum ./
RUN go mod download

#------------------------------------------------------------------------------
# build-tool-stage
#------------------------------------------------------------------------------

FROM build-env AS build-tool-stage
RUN --mount=type=bind,source=go/,target=build/ cd build/ && CGO_ENABLED=0 GOOS=linux go build -o /app/configure_tool sserv/cmd/tools

#------------------------------------------------------------------------------
# prepare-data-stage
#------------------------------------------------------------------------------

# Prepare the content to be served.
FROM build-env AS prepare-data-stage
ARG URL_DIRNAME_ROOT
COPY --from=build-tool-stage /app/configure_tool /app/
# 'content-dir' is a named context representing a local dir.
# Changes to files (file changed/added, NOT removed), under 'content-dir'
# leads to build cache invalidation (tested manually).
RUN --mount=type=bind,target=/data/in_dir,from=content-dir \
    --mount=type=secret,id=default-pass-file,required=true \
    /app/configure_tool \
        --log_dir=/tmp \
        --op="configure" \
        --in_dir=/data/in_dir \
        --out_dir=/data/out_dir \
        --pass_file=/run/secrets/default-pass-file \
        --url_dirname_root=$URL_DIRNAME_ROOT

# Instead just package with the prod-app stage? key-file's mutable though?
COPY static /data/out_dir

#------------------------------------------------------------------------------
# data-container
#------------------------------------------------------------------------------
# Only used for dev; prod uses docker volumes
# Not using scratch as base because compose complains if "command" is
# unspecifed/fails (use some dummy static bin for cmd instead?).

FROM busybox AS data-container
COPY --from=prepare-data-stage /data/out_dir /app/static

#------------------------------------------------------------------------------
# build-app-stage
#------------------------------------------------------------------------------

FROM build-env AS build-app-stage
COPY go /build/
WORKDIR /build/go
RUN CGO_ENABLED=0 GOOS=linux go build -o /app/sserv sserv/cmd

#------------------------------------------------------------------------------
# prod-app
#------------------------------------------------------------------------------

# Unable to use scratch: Refer point 5. in the file header comment.
FROM busybox AS prod-app
ARG SERVER_POST_LOGIN_LANDING_PATH
# COPY --from=... /etc/passwd /etc/group /etc/ ## not enough
COPY --from=tianon/gosu /gosu /tmp/

RUN addgroup -S -g 54321 sserv
RUN adduser -u 54321 -HDS -G sserv sserv

WORKDIR /app
COPY static static
COPY --from=build-app-stage /app/sserv .
EXPOSE 443
COPY ./deployment/docker/entrypoint.sh /tmp/entrypoint.sh

ENTRYPOINT ["/bin/sh", "/tmp/entrypoint.sh"]
CMD ["--server_post_login_landing_path=$SERVER_POST_LOGIN_LANDING_PATH"]
