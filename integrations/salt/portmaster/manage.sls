{#- Enroll at a portmanagster management server when the minion is not
    enrolled yet. Pillar (from `portmanagster-server token create`; a token
    with --uses N enrolls a group of minions):
      portmaster:
        manage:
          server: https://pm.example.lan:8443
          token: <token>               # keep it in an encrypted pillar
          server_fp: sha256:...
          policy_key_fp: sha256:...
          offline_key_fp: sha256:...   # only with offline signing
    The token is passed in the environment, not on the command line.
-#}
{%- set pm = salt['pillar.get']('portmaster', {}) %}
{%- set core = pm.get('core_path', '/usr/lib/portmaster/portmaster-core') %}
{%- set m = pm.get('manage', {}) %}
{%- if m.get('server') %}
portmaster-manage-enroll:
  cmd.run:
    - name: >-
        {{ core }} manage enroll --server {{ m['server'] | quote }}
        --server-fp {{ m['server_fp'] | quote }} --policy-key-fp {{ m['policy_key_fp'] | quote }}
{%- if m.get('offline_key_fp') %}
        --offline-key-fp {{ m['offline_key_fp'] | quote }}
{%- endif %}
    - env:
      - PORTMASTER_ENROLL_TOKEN: {{ m['token'] | yaml_dquote }}
    - output_loglevel: quiet
    - hide_output: True
    - unless: >-
        {{ core }} manage status | grep -q '"enrolled": *true'
    - require:
      - cmd: portmaster-ready

portmaster-manage-server:
  cmd.run:
    - name: |
        echo "enrolled at another server than {{ m['server'] }}: run 'portmaster-core manage leave' first"
        exit 1
    - unless: >-
        {{ core }} manage status | grep -qF '"server": "{{ m['server'] }}"'
    - require:
      - cmd: portmaster-manage-enroll
{%- endif %}
