# Building KeePass Berry for BlackBerry 10

The build runs entirely in the BB10 toolchain container from
[XIAZY/blackberry10-toolchain](https://github.com/XIAZY/blackberry10-toolchain).
The host does not need the BB10 SDK, a QNX compiler, or a signing key.

## Prerequisites

- Docker with a running daemon, or rootless Podman
- Network access for the first image pull

The examples below assume the toolchain repository is checked out next to this
one:

```text
tools/
├── blackberry10-toolchain/
└── keepass-berry/
```

## Compile and package

Using Docker:

```sh
docker run --rm --user "$(id -u):$(id -g)" \
    -e HOME=/tmp/bb10-home \
    -v "$PWD":/src \
    ghcr.io/xiazy/blackberry10-toolchain:latest \
    bb10-build /src
```

Using rootless Podman:

```sh
podman run --rm \
    -e HOME=/tmp/bb10-home \
    -v "$PWD":/src:z \
    ghcr.io/xiazy/blackberry10-toolchain:latest \
    bb10-build /src
```

Podman maps the container's root user to your host user, so no `--user`
argument is needed; build outputs stay owned by you. The `:z` suffix relabels
the bind mount for SELinux hosts. On a host without SELinux it is harmless.

Add `--compile-only` before `/src` to build without packaging.

The output is:

```text
build/cmake/arm/o.le-v7-g/keepass-berry
build/es.jaumesingla.keepass.bar
```

## Using a locally built toolchain image

If you do not want to use the published image, build it from the toolchain
checkout:

```sh
cd ../blackberry10-toolchain
docker buildx bake bb10-builder
```

Then use `bb10-builder:latest` in place of
`ghcr.io/xiazy/blackberry10-toolchain:latest`.

## Install on a device

The generated BAR is an unsigned development package. Install it with
`blackberry-deploy` in Development Mode, or with the rooted-device installer
described in the toolchain README.
