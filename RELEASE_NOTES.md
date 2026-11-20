# azfilesauth 1.0-14

- Use a per-identity Kerberos credential cache (`krb5cc_<cache_uid>`) when the
  caller supplies a non-zero cache uid, so multiple identities can mount the same
  storage account on one node, each with its own credential cache.
- `azfilesauthmanager set`/`list` accept `--cache-uid <uid>`, backed by the new
  `extern_smb_set_credential_oauth_token_for_uid` and
  `extern_smb_list_credential_for_uid`. Existing functions are unchanged.
- Per-identity caches are owned by the cache uid with mode `0600`, and an inert
  passwd entry is added for the uid when missing (new `PASSWD_FILE` key).
- `azfilesrefresh` renews managed-identity caches per endpoint and `cruid`, and
  now also renews mounts that use a private endpoint.

**Downgrade note:** older versions only use and renew `krb5cc_0`. Restage
volumes mounted with a non-zero `cruid` after downgrading.

# azfilesauth 1.0-13

- Validate Kerberos FILE credential-cache ownership, permissions, and file type
  before use.
- Create missing credential-cache files exclusively with mode `0600`.
- Add native credential-cache regression tests.

**Upgrade note:** Existing FILE caches must be regular files owned by the
configured user with mode `0600`; otherwise, `set` and `clear` refuse them.

# azfilesauth 1.0-12

- Use the Azure Identity SDK for managed and workload identity authentication.
- Support Azure Identity environment settings through YAML configuration.
- Expand unit, package, and managed-identity lifecycle tests.

**Upgrade note:** Requires Python 3.8+, `azure-identity`, `azure-core`, PyYAML,
and libyaml.
