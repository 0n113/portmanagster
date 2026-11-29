# Ansible collection: portmanagster.portmaster

Installs, configures, backs up and checks [Portmaster](https://github.com/0n113/portmanagster/blob/development/docs/central-management.md) on
Linux hosts through `portmaster-core` (settings and profile import/export, `backup`, `status`).
Needs ansible-core 2.15 or newer and no other collections. Hosts with Python 3.15 (e.g. Fedora
45) need ansible-core 2.22 or newer; older versions fail there in every module with
`module 'dataclasses' has no attribute '_is_type'`.

## Content

| Name | Type | Description |
| --- | --- | --- |
| `portmanagster.portmaster.portmaster` | role | Install the package, allow SSH, apply settings and app profiles, back up, health check. See [roles/portmaster/README.md](roles/portmaster/README.md). |

## Install

From Galaxy:

```sh
ansible-galaxy collection install portmanagster.portmaster
```

From this repository, without Galaxy:

```sh
cd integrations/ansible
ansible-galaxy collection build
ansible-galaxy collection install portmanagster-portmaster-*.tar.gz
```

Or in `requirements.yml`:

```yaml
collections:
  - name: portmanagster.portmaster
    version: ">=0.1.0"
```

## Use

```yaml
- hosts: portmaster
  become: true
  roles:
    - role: portmanagster.portmaster.portmaster
      vars:
        portmaster_settings:
          filter: {askTimeout: 33, lists: [TRAC, MAL]}
```

See [example-playbook.yml](example-playbook.yml) and the variables in the
[role README](roles/portmaster/README.md). Playbooks that use the role from
`integrations/ansible/roles/` (`role: portmaster`, with `roles_path`) keep working.

## Releases

The version is in `galaxy.yml`. A tag `ansible-vX.Y.Z` with the same version builds the
collection in CI and publishes it to Galaxy when the repository has the secret
`GALAXY_API_KEY` (an API key of an account that owns the namespace `portmanagster`); without
the secret, the workflow only builds it and keeps the archive as an artifact.

## License

GPL-3.0-or-later
