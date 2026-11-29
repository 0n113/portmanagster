#!/usr/bin/env bash
# Builds the context of the container image (static binaries for amd64 and
# arm64, root file system) and, unless --context-only is given, the image for
# the local architecture with podman or docker.
# Usage: packaging/server/build-image.sh [--context-only] [--tag NAME] [--out DIR] [--version V]
# DIR (default: a new temporary directory) must not exist or be empty.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
tag="portmanagster-server:dev"
out=""
version="$(git -C "$repo" describe --tags --always 2>/dev/null || echo dev)"
build=1
while (($#)); do
	case "$1" in
	--context-only) build=0 ;;
	--tag) tag="$2"; shift ;;
	--out) out="$2"; shift ;;
	--version) version="$2"; shift ;;
	*) echo "unknown argument $1" >&2; exit 2 ;;
	esac
	shift
done
if [[ -z "$out" ]]; then
	out="$(mktemp -d)"
elif [[ -e "$out" && -n "$(ls -A "$out")" ]]; then
	echo "$out is not empty" >&2
	exit 1
fi
mkdir -p "$out"

for arch in amd64 arm64; do
	(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-s -w" \
		-o "$out/portmanagster-server-$arch" ./cmds/portmanagster-server)
	chmod 0755 "$out/portmanagster-server-$arch"
done

# The CA bundle of this system (Debian/Ubuntu or Fedora/RHEL path).
ca=""
for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
	[[ -f "$f" ]] && { ca="$f"; break; }
done
[[ -n "$ca" ]] || { echo "no CA bundle found" >&2; exit 1; }

# Root file system with exact owners and modes.
ca_bundle="$ca" python3 -I - "$out/rootfs.tar" <<'PY'
import io, os, sys, tarfile

def add(tar, name, mode, uid=0, data=None):
    info = tarfile.TarInfo(name)
    info.mode, info.uid, info.gid, info.mtime = mode, uid, uid, 0
    if data is None:
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
    else:
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

with tarfile.open(sys.argv[1], "w", format=tarfile.PAX_FORMAT) as tar:
    for d in ("etc", "etc/ssl", "etc/ssl/certs", "var", "var/lib"):
        add(tar, d, 0o755)
    add(tar, "etc/ssl/certs/ca-certificates.crt", 0o644, data=open(os.environ["ca_bundle"], "rb").read())
    add(tar, "etc/passwd", 0o644, data=b"root:x:0:0:root:/:/sbin/nologin\n"
        b"portmanagster:x:65532:65532:portmanagster:/var/lib/portmanagster:/sbin/nologin\n")
    add(tar, "etc/group", 0o644, data=b"root:x:0:\nportmanagster:x:65532:\n")
    add(tar, "tmp", 0o1777)
    add(tar, "var/lib/portmanagster", 0o700, uid=65532)
PY
cp "$here/Containerfile" "$out/Containerfile"
echo "context: $out"

if ((build)); then
	engine="$(command -v podman || command -v docker)"
	arch="$(go env GOARCH)"
	"$engine" build --platform "linux/$arch" --build-arg "VERSION=$version" -f "$out/Containerfile" -t "$tag" "$out"
	echo "image: $tag ($arch, $version)"
fi
