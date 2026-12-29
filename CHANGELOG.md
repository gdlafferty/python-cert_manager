# Changelog

## 5.0.0 (unreleased)

This is the first version of a fork, which starts from version 4.0.0 of
[the original project](https://github.com/broadinstitute/python-cert_manager).

**Breaking changes:**

The default for `api_version` is now the version that Sectigo documents. This is
no longer `v1`, except for `Organization`. If you need more time to change your
code, use `api_version="v1"`. Only the last two items apply to every version.

Sectigo does not document most of `v1` any more, so its results can differ in
more ways than are listed here. Look up the fields that your code uses in the
[API reference](https://scm.devx.sectigo.com/reference/).

- `SMIME.collect` and `SMIME.revoke` expect the `id` that `SMIME.enroll` and
  `SMIME.list` return. Do not use a stored `orderNumber`, because it can be the
  `id` of another certificate, which you would then revoke. If you have the
  `backendCertId`, use `collect_by_backend_id` and `revoke_by_backend_id`
- `SMIME.enroll` returns `id` instead of `orderNumber`
- `Domain`, `DomainControlValidation`, `Person`, `SMIME`, and `SSL` list results
  by `page` instead of `position`, and have one `filter` instead of a parameter
  for each field. For example, `ssl.list(status="Issued")` is now
  `ssl.list(filter="status=Issued")`
- The methods of `Report` return an iterator over rows instead of a dictionary,
  and the filters have other names, such as `orgs` instead of `organizationIds`,
  and `dates` instead of `from` and `to`
- `SSL.replace` requires a `reason` that is not blank
- `ACMEAccount.create` has `validation_id` instead of `ev_details`, and
  `ACMEAccount.find` does not have `status`
- `SSL.collect` only raises a `PendingError` if the failure could be about the
  certificate. Authentication, rate limit, and server errors are now an
  `HTTPError`, which stops a loop that only handles `PendingError`
- Unknown arguments raise a `ValueError` instead of being ignored by
  `ACMEAccount.find`, `Person.create`, `Person.update`, and by `enroll` and
  `replace` of `SMIME` and `SSL`. One of these is `middleName`, which was
  documented by mistake. Use `middle_name`

**Implemented enhancements:**

- Support everything that Sectigo documents for the parts of the API that this
  library has classes for:
  - Add the classes `OrganizationValidation`, `SSLAutoInstall`, and
    `UniversalACMEAccount`
  - `ACMEAccount`: add `list_clients`, `deactivate_client`, `list_domains`, and
    `list_servers`
  - `Admin`: add `find`, `get_roles`, `get_privileges`, `get_password_state`,
    `change_password`, `send_email_confirmation`, `confirm_email`, and
    `unlink_from_template`
  - `Domain`: add `delegate_many` and `update_monitoring`
  - `DomainControlValidation`: add methods for HTTP, HTTPS, email, DNS TXT, and
    persistent DNS TXT, and `clear_validation`, `delete_validation`, and
    `sync_validation`
  - `Organization`: add `get`, `create`, `update`, `delete`, `find_by_role`, and
    `find_by_cert_type`
  - `Person`: add `import_key`, `list_invitation_endpoints`,
    `list_invitation_accounts`, and `send_invitation`
  - `Report`: add `download`, and methods for the reports of code signing
    certificates, mark certificates, deleted certificates, administrators,
    notifications, and private keys
  - `SMIME`: add `get`, `list_by_person`, `update`, `get_p12`,
    `collect_by_backend_id`, `revoke_by_backend_id`, and `revoke_by_serial`
  - `SSL`: add `enroll_with_keygen`, `get_keystore_link`, `approve`, `decline`,
    `update`, `renew_by_renew_id`, `mark_renewed`, `get_renewal_history`,
    `get_dcv`, `recheck_dcv`, and `revoke_by_serial`
  - `SMIME` and `SSL`: add `import_certs`, `mark_revoked`, `delete`,
    `delete_many`, `exempt_from_deletion`, `remove_deletion_exemption`, and
    methods for the locations of a certificate
- Add the documented arguments that were missing, such as `comments` in
  `enroll`, the DCV method in `SSL.replace` and `SSL.renew`, the format in
  `SMIME.collect`, and CRL reason codes in all methods that revoke certificates
- Compare every request with Sectigo's own definition of the API in the tests,
  and check every week if that has changed
- Recommend the hosts that Sectigo added for client certificate authentication
- Add a `timeout` parameter to `Client`; requests previously had no timeout
- Add `patch` and `set_password` to `Client`, and a `params` argument to its
  `post`, `put`, and `delete`
- Export `CreationResponseError`, `CustomFieldsError`, and `RevokedError`

**Fixed bugs:**

- Replace OAuth2 tokens before they expire after 300 seconds
- Raise an `HTTPError` if OAuth2 credentials are rejected
- Use the provided `session`, and keep the default headers, with OAuth2
- Raise an `HTTPError` from `SMIME.collect` if the response to a failure is not
  JSON, instead of an exception about decoding it
- Return bytes from `collect` for the `bin` format instead of failing to decode
- Accept a revocation reason of exactly 512 characters
- Mask passwords and secrets in debug logs
- Raise a `ValueError` for parameters that a list does not have in the version
  of the API in use, such as `status` in `v3` of the SSL API, because ignoring
  them would return every certificate
- Return every result from `Admin.all`, `Domain.all`, and `Domain.find` for
  `v2`, and `DomainControlValidation.search` for `v3`, instead of the first 20
- Stop `Person.list` and `SMIME.list` from requesting the same page forever for
  `v3`
- Send the email address in `Person.update`, which used it as the name of a
  field
- Return the accounts of the requested organization from `ACMEAccount.all`,
  instead of those of the first organization that was requested
- Use the documented URL in `ACMEAccount.remove_domains` for `v2`, and apply the
  timeout and OAuth2 token replacement to it
- Use the documented URL in `Admin.get_idps` and `Domain.count` for `v2`, and in
  `SMIME.collect`, `SMIME.list_by_email`, and `SMIME.revoke` for `v3`

## [2.4.0](https://github.com/broadinstitute/python-cert_manager/tree/2.4.0) (2024-01-29)

[Full Changelog](https://github.com/broadinstitute/python-cert_manager/compare/2.3.1...2.4.0)

**Implemented enhancements:**

- feat: migrate Python linting to Ruff
  [\#201](https://github.com/broadinstitute/python-cert_manager/pull/201)
  ([coreone](https://github.com/coreone))
- Implementation of the Person API
  [\#194](https://github.com/broadinstitute/python-cert_manager/pull/194)
  ([joachimBurket](https://github.com/joachimBurket))

**Fixed bugs:**

- fix: default encoding to ascii if not set
  [\#212](https://github.com/broadinstitute/python-cert_manager/pull/212)
  ([coreone](https://github.com/coreone))

## [2.3.1](https://github.com/broadinstitute/python-cert_manager/tree/2.3.1) (2023-06-05)

[Full Changelog](https://github.com/broadinstitute/python-cert_manager/compare/2.3.0...2.3.1)

**Implemented enhancements:**

- Release 2.3.1
  [\#181](https://github.com/broadinstitute/python-cert_manager/pull/181)
  ([coreone](https://github.com/coreone))
- Fix linting and unit test bugs
  [\#156](https://github.com/broadinstitute/python-cert_manager/pull/156)
  ([coreone](https://github.com/coreone))

**Fixed bugs:**

- Fix pagination for ACMEAccount.find\(\)
  [\#173](https://github.com/broadinstitute/python-cert_manager/pull/173)
  ([jzmp](https://github.com/jzmp))

**Closed issues:**

- New release to support pagination
  [\#178](https://github.com/broadinstitute/python-cert_manager/issues/178)
- Version Bump needed
  [\#105](https://github.com/broadinstitute/python-cert_manager/issues/105)

## [2.3.0](https://github.com/broadinstitute/python-cert_manager/tree/2.3.0) (2022-09-12)

[Full Changelog](https://github.com/broadinstitute/python-cert_manager/compare/2.2.0...2.3.0)

**Implemented enhancements:**

- Ssl count
  [\#128](https://github.com/broadinstitute/python-cert_manager/pull/128)
  ([MoIn4096](https://github.com/MoIn4096))
- Add renew method to SMIME
  [\#104](https://github.com/broadinstitute/python-cert_manager/pull/104)
  ([coreone](https://github.com/coreone))
- Added the Report module to support the Sectigo /report endpoint
  [\#95](https://github.com/broadinstitute/python-cert_manager/pull/95)
  ([NateWerner](https://github.com/NateWerner))
- Add support for domains endpoint
  [\#93](https://github.com/broadinstitute/python-cert_manager/pull/93)
  ([FISHMANPET](https://github.com/FISHMANPET))

**Fixed bugs:**

- Fix certificate SANs
  [\#94](https://github.com/broadinstitute/python-cert_manager/pull/94)
  ([coreone](https://github.com/coreone))

**Closed issues:**

- SAN not being included in the cert
  [\#89](https://github.com/broadinstitute/python-cert_manager/issues/89)
- Getting error 400 with sample from README
  [\#28](https://github.com/broadinstitute/python-cert_manager/issues/28)

## [2.2.0](https://github.com/broadinstitute/python-cert_manager/tree/2.2.0) (2022-03-01)

[Full Changelog](https://github.com/broadinstitute/python-cert_manager/compare/2.1.0...2.2.0)

**Implemented enhancements:**

- Add functionality to work with Admin endpoint
  [\#87](https://github.com/broadinstitute/python-cert_manager/pull/87)
  ([FISHMANPET](https://github.com/FISHMANPET))

## [2.1.0](https://github.com/broadinstitute/python-cert_manager/tree/2.1.0) (2021-12-06)

[Full Changelog](https://github.com/broadinstitute/python-cert_manager/compare/2.0.0...2.1.0)

**Implemented enhancements:**

- Move to f-strings
  [\#56](https://github.com/broadinstitute/python-cert_manager/pull/56)
  ([coreone](https://github.com/coreone))
- First implementation of smime calls
  [\#39](https://github.com/broadinstitute/python-cert_manager/pull/39)
  ([joachimBurket](https://github.com/joachimBurket))

**Closed issues:**

- New release
  [\#61](https://github.com/broadinstitute/python-cert_manager/issues/61)
- PyPi outdated version?
  [\#30](https://github.com/broadinstitute/python-cert_manager/issues/30)

## [2.0.0](https://github.com/broadinstitute/python-cert_manager/tree/2.0.0) (2021-05-26)

[Full Changelog](https://github.com/broadinstitute/python-cert_manager/compare/1.0.0...2.0.0)

**Breaking changes:**

- Remove Python 2 support
  [\#17](https://github.com/broadinstitute/python-cert_manager/pull/17)
  ([coreone](https://github.com/coreone))
- CircleCI update and remove support for Python 3.4
  [\#11](https://github.com/broadinstitute/python-cert_manager/pull/11)
  ([coreone](https://github.com/coreone))

**Implemented enhancements:**

- Add extra format types
  [\#29](https://github.com/broadinstitute/python-cert_manager/pull/29)
  ([matejzero](https://github.com/matejzero))
- Add custom_fields handling to Certificates.enroll method
  [\#25](https://github.com/broadinstitute/python-cert_manager/pull/25)
  ([alextremblay](https://github.com/alextremblay))
- Style cleanup, reduce to one paginate method, Python 3.9 testing
  [\#23](https://github.com/broadinstitute/python-cert_manager/pull/23)
  ([coreone](https://github.com/coreone))
- Migrate to Poetry and GitHub Actions
  [\#21](https://github.com/broadinstitute/python-cert_manager/pull/21)
  ([coreone](https://github.com/coreone))
- feat: Add external requester field
  [\#19](https://github.com/broadinstitute/python-cert_manager/pull/19)
  ([ravanapel](https://github.com/ravanapel))
- Add support for ACME endpoint\(s\)
  [\#16](https://github.com/broadinstitute/python-cert_manager/pull/16)
  ([zmousm](https://github.com/zmousm))
- Adding more features support in SSL certificates
  [\#15](https://github.com/broadinstitute/python-cert_manager/pull/15)
  ([trolldbois](https://github.com/trolldbois))
- Start using CircleCI orb, disable TravisCI
  [\#10](https://github.com/broadinstitute/python-cert_manager/pull/10)
  ([coreone](https://github.com/coreone))

**Fixed bugs:**

- Remove custom HttpError exception
  [\#6](https://github.com/broadinstitute/python-cert_manager/issues/6)
- Fix \#26, JSONDecodeError when receiving HTTP 204 empty response from API
  [\#27](https://github.com/broadinstitute/python-cert_manager/pull/27)
  ([alextremblay](https://github.com/alextremblay))

**Closed issues:**

- JSONDecodeError when using the SSL.revoke method
  [\#26](https://github.com/broadinstitute/python-cert_manager/issues/26)
- Add support for custom fields to Certificates.enroll
  [\#24](https://github.com/broadinstitute/python-cert_manager/issues/24)
- Unable to specify External Requester
  [\#18](https://github.com/broadinstitute/python-cert_manager/issues/18)

## [1.0.0](https://github.com/broadinstitute/python-cert_manager/tree/1.0.0) (2019-04-04)

[Full Changelog](https://github.com/broadinstitute/python-cert_manager/compare/d2c8e5d7000efe2afdd8fcec69d2ef4033ebdd3f...1.0.0)

**Implemented enhancements:**

- Fix versioning of the package
  [\#2](https://github.com/broadinstitute/python-cert_manager/issues/2)
- Convert to 2.1 CircleCI config
  [\#8](https://github.com/broadinstitute/python-cert_manager/pull/8)
  ([coreone](https://github.com/coreone))
- Replace custom exception
  [\#7](https://github.com/broadinstitute/python-cert_manager/pull/7)
  ([coreone](https://github.com/coreone))
- Fix install and versioning, add user-agent
  [\#5](https://github.com/broadinstitute/python-cert_manager/pull/5)
  ([coreone](https://github.com/coreone))

**Fixed bugs:**

- Bugfixes [\#4](https://github.com/broadinstitute/python-cert_manager/pull/4)
  ([coreone](https://github.com/coreone))

\* _This Changelog was automatically generated by
[github_changelog_generator](https://github.com/github-changelog-generator/github-changelog-generator)_
