# Troubleshooting log

Real problems hit while building the lab, and how each was solved.

| # | Problem | Cause | Fix |
|---|---|---|---|
| 1 | `nmcli con up soc-lab` failed: *No suitable device found… device is strictly unmanaged* | NetworkManager was not allowed to control the host-only adapter `enp0s8` | `sudo nmcli device set enp0s8 managed yes`, then `sudo nmcli con up soc-lab` |
| 2 | Cloned VM conflicted with the original | A full clone copies the hostname, static IP, machine-id and SSH host keys | Changed hostname and IP, regenerated `/etc/machine-id` (`systemd-machine-id-setup`) and SSH host keys (`dpkg-reconfigure openssh-server`) |
| 3 | `grep` on `/var/log/auth.log` printed *binary file matches* | Stray non-text bytes in the log (typical after a hard power-off) | `grep -a` to treat the file as text |
| 4 | Splunk search returned 0 results right after testing | The search ran ~3 minutes before the test activity happened | Re-ran the search; checked event times vs. search time |
| 5 | Every SSH failure appeared twice | Agent collected both `/var/log/auth.log` and `journald` | Planned: disable the `auth.log` `<localfile>` block (see Project 1 write-up) |
| 6 | `splunk version` said *Please run 'splunk ftr' as boot-start user* | Splunk CLI must run as the `splunk` service user | `sudo -u splunk /opt/splunk/bin/splunk version` or `cat /opt/splunk/etc/splunk.version` |
| 7 | Rule 5763 panel empty | 7 failures spread over time never reached 8 in 120 s from one IP | Expected behaviour; added a Splunk correlation search with a lower early-warning threshold |
| 8 | Hundreds of rule rows per endpoint | Wazuh Security Configuration Assessment (CIS benchmark) results | Filter with `NOT rule.groups{}="sca"` |
| 9 | dev.splunk.com login showed *Forbidden* at `/saml/acs` | Stale single-sign-on session | Closed the tab and logged in again from a fresh `dev.splunk.com` page |
