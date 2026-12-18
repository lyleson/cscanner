# CScanner Linux agent RPM (DEVELOPMENT.md section 4, increment 13).
#
# build-rpm.sh builds the binary and passes agent_version, payload and _topdir, so this
# spec packages a payload instead of compiling: no source archive and no build
# dependencies.
#
# Service lifecycle macros come from systemd-rpm-macros
# and enable the unit on install and stop it on removal. Like the .deb, the
# package enables the unit but does not start it: the endpoint is unconfigured and
# unenrolled until the operator follows DEPLOYMENT.md section 4.

%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_strip_lto %{nil}
%global __brp_strip_static_archive %{nil}
# The Go linker already strips the agent, and the release binary is also covered
# by SHA256SUMS. Fedora's strip BRP scripts rewrite the ELF file, so disable only
# those scripts to keep the packaged agent byte-for-byte equal to the release one.

Name:           cscanner-agent
Version:        %{agent_version}
Release:        1%{?dist}
Summary:        CScanner endpoint agent

License:        MIT
URL:            https://github.com/lyleson/cscanner

Requires:       systemd
AutoReqProv:    no

%{!?_unitdir:%define _unitdir /usr/lib/systemd/system}

%description
Collects inventory and patch state on this endpoint, keeps the results in a durable
local queue while the server is unreachable, and syncs them to a CScanner management
server over mutual TLS. Installs the cscanner-agent systemd unit and its default
configuration at /etc/cscanner/agent.conf.

%prep
# No source archive: build-rpm.sh compiles the agent before rpmbuild runs.

%build
# Nothing to build here.

%install
install -d -m 0755 %{buildroot}/usr/libexec/cscanner
install -d -m 0755 %{buildroot}%{_unitdir}
install -d -m 0755 %{buildroot}/etc/cscanner
install -m 0755 %{payload}/cscanner-agent %{buildroot}/usr/libexec/cscanner/cscanner-agent
install -m 0644 %{payload}/cscanner-agent.service %{buildroot}%{_unitdir}/cscanner-agent.service
install -m 0600 %{payload}/agent.conf %{buildroot}/etc/cscanner/agent.conf
install -D -m 0644 %{payload}/LICENSE %{buildroot}/usr/share/licenses/cscanner-agent/LICENSE

%post
%systemd_post cscanner-agent.service

%preun
%systemd_preun cscanner-agent.service

%postun
%systemd_postun_with_restart cscanner-agent.service

%files
%attr(0755,root,root) /usr/libexec/cscanner/cscanner-agent
%attr(0644,root,root) %{_unitdir}/cscanner-agent.service
%config(noreplace) %attr(0600,root,root) /etc/cscanner/agent.conf
%license /usr/share/licenses/cscanner-agent/LICENSE

# /var/lib/cscanner-agent is created by the unit's StateDirectory= and holds the device
# identity and the durable queue, so the package does not own or remove it.
