# Changelog of portmanagster.portmaster

## 0.2.0

- Enrollment at a portmanagster management server: `portmaster_manage_server`,
  `portmaster_manage_token` (in the environment, `no_log`), `portmaster_manage_server_fp`,
  `portmaster_manage_policy_key_fp`, `portmaster_manage_offline_key_fp`; skipped when the host
  is enrolled, fails when it is enrolled at another server
  (`portmaster_manage_fail_on_other_server`). Result fact `portmaster_manage_status`.
  Needs a Portmaster that reads `PORTMASTER_ENROLL_TOKEN`.

## 0.1.0

First release as a collection: the role `portmanagster.portmaster.portmaster` (install,
SSH access, settings, app profiles, app rules for backup agents, backup, health check), as in
`integrations/ansible/roles/portmaster` of the repository.
