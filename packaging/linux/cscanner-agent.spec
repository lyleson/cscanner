# CScanner Linux agent RPM (DEVELOPMENT.md section 4, increment 13).
#
# build-rpm.sh builds the binary and passes agent_version, payload and _topdir, so this
# spec packages a payload instead of compiling: no source archive and no build
# dependencies.
#
# %systemd_post/%systemd_preun/%systemd_postun_with_restart come from systemd-rpm-macros
# and are what enable the unit on install and stop it on removal. Like the .deb, the
# package enables the unit but does not start it: the endpoint is unconfigured and
# unenrolled until the operator follows DEPLOYMENT.md section 4.

Name:           cscanner-agent
Version:        %{agent_version}
Release:        1%{?dist}
Summary:        CScanner endpoint agent

# CScanner has no LICENSE file yet (README.md section 7), so the packages may not claim
# a licence. Replace with the owner's choice before a public release.
License:        Unlicensed
URL:            https://github.com/cscanner/cscanner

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

# /var/lib/cscanner-agent is created by the unit's StateDirectory= and holds the device
# identity and the durable queue, so the package does not own or remove it.
