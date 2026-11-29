#!/usr/bin/env bash
# Builds the .deb and .rpm packages of portmanagster-server.
#
#   packaging/server/build-packages.sh VERSION [GOARCH...]
#
# VERSION like 2.1.0 or 2.1.0-rc1 (a leading v is dropped). GOARCH defaults
# to amd64. Needs go, dpkg-deb and rpmbuild; writes dist/server/.
set -euo pipefail

version="${1:?usage: build-packages.sh VERSION [GOARCH...]}"
shift
arches=("${@:-amd64}")
version="${version#v}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
	echo "invalid version: $version" >&2
	exit 1
fi
base="${version%%-*}"
pre=""
[[ "$version" == *-* ]] && pre="${version#*-}"
# Pre-releases sort before the release: 2.1.0~rc1 (deb), 2.1.0-0.rc1 (rpm).
deb_version="$base${pre:+~$pre}-1"
rpm_release="${pre:+0.$pre}"
rpm_release="${rpm_release:-1}"

repo="$(cd "$(dirname "$0")/../.." && pwd)"
here="$repo/packaging/server"
out="$repo/dist/server"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

for goarch in "${arches[@]}"; do
	case "$goarch" in
	amd64) deb_arch=amd64 rpm_arch=x86_64 ;;
	arm64) deb_arch=arm64 rpm_arch=aarch64 ;;
	*) echo "unsupported GOARCH: $goarch" >&2; exit 1 ;;
	esac

	root="$work/root-$goarch"
	install -d "$root/usr/bin" "$root/usr/lib/systemd/system" "$root/etc/default" \
		"$root/usr/share/doc/portmanagster-server"
	(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -ldflags "-s -w" \
		-o "$root/usr/bin/portmanagster-server" ./cmds/portmanagster-server)
	install -m 0644 "$here/portmanagster-server.service" "$here/portmanagster-server-backup.service" \
		"$here/portmanagster-server-backup.timer" "$root/usr/lib/systemd/system/"
	install -m 0644 "$here/portmanagster-server.default" "$root/etc/default/portmanagster-server"
	install -m 0644 "$here/portmanagster-server-backup.default" "$root/etc/default/portmanagster-server-backup"
	install -m 0644 "$repo/docs/management-server.md" "$repo/LICENSE" "$root/usr/share/doc/portmanagster-server/"

	# .deb
	deb="$work/deb-$goarch"
	cp -a "$root" "$deb"
	install -d "$deb/DEBIAN"
	cat >"$deb/DEBIAN/control" <<CONTROL
Package: portmanagster-server
Version: $deb_version
Architecture: $deb_arch
Maintainer: portmanagster <noreply@github.com>
Section: net
Priority: optional
Depends: systemd
Homepage: https://github.com/0n113/portmanagster
Description: Management server for portmanagster (Portmaster) computers
 Self-hosted server that enrolls Portmaster computers, sends them signed
 policies, collects their reports and raises alerts.
CONTROL
	printf '%s\n' /etc/default/portmanagster-server /etc/default/portmanagster-server-backup >"$deb/DEBIAN/conffiles"
	install -m 0755 "$here/postinst" "$deb/DEBIAN/postinst"
	install -m 0755 "$here/prerm" "$deb/DEBIAN/prerm"
	install -m 0755 "$here/postrm" "$deb/DEBIAN/postrm"
	dpkg-deb --root-owner-group --build "$deb" "$out/portmanagster-server_${deb_version}_${deb_arch}.deb" >/dev/null

	# .rpm
	top="$work/rpm-$goarch"
	install -d "$top"/{BUILD,RPMS,SPECS,SRPMS,SOURCES}
	cat >"$top/SPECS/portmanagster-server.spec" <<SPEC
Name: portmanagster-server
Version: $base
Release: $rpm_release
Summary: Management server for portmanagster (Portmaster) computers
License: GPL-3.0-only
URL: https://github.com/0n113/portmanagster
Requires: systemd
%global debug_package %{nil}
%global __strip /bin/true

%description
Self-hosted server that enrolls Portmaster computers, sends them signed
policies, collects their reports and raises alerts.

%install
cp -a $root/. %{buildroot}/

%post
$(sed -n '/^# BEGIN SHARED/,/^# END SHARED/p' "$here/postinst")
if [ "\$1" -gt 1 ]; then post_upgrade; else post_install; fi

%preun
if [ "\$1" -eq 0 ]; then
	systemctl disable --now portmanagster-server-backup.timer portmanagster-server.service >/dev/null 2>&1 || :
fi

%postun
systemctl daemon-reload >/dev/null 2>&1 || :

%files
/usr/bin/portmanagster-server
/usr/lib/systemd/system/portmanagster-server.service
/usr/lib/systemd/system/portmanagster-server-backup.service
/usr/lib/systemd/system/portmanagster-server-backup.timer
%config(noreplace) /etc/default/portmanagster-server
%config(noreplace) /etc/default/portmanagster-server-backup
%doc /usr/share/doc/portmanagster-server
SPEC
	rpmbuild --quiet --define "_topdir $top" --target "$rpm_arch" -bb "$top/SPECS/portmanagster-server.spec" >/dev/null
	cp "$top/RPMS/$rpm_arch/"*.rpm "$out/"
done
ls -l "$out"
