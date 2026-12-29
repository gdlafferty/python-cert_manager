# python-cert_manager

This library provides a [Python][1] interface to the [Sectigo][2] Certificate
Manager REST API. python-cert_manager is open sourced under the
[BSD 3-Clause license](../LICENSE.txt).

![checks](https://github.com/broadinstitute/python-cert_manager/workflows/checks/badge.svg?branch=main)

## Basics

`cert_manager` runs on [Python][1] >= 3.11

## Features

This library supports the parts of Certificate Manager in the table below,
including everything that Sectigo documents for them as of SCM 26.12. Other
parts, such as device certificates, code signing certificates, and discovery,
are not supported.

| Class                     | Used for                                         | Default version |
| ------------------------- | ------------------------------------------------ | --------------- |
| `ACMEAccount`             | Public ACME accounts, their domains, and clients | `v2`            |
| `Admin`                   | Administrators                                   | `v2`            |
| `Domain`                  | Domains and their delegations                    | `v2`            |
| `DomainControlValidation` | Domain Control Validation (DCV)                  | `v3`            |
| `Organization`            | Organizations and departments                    | `v1`            |
| `OrganizationValidation`  | Validations of organizations                     | `v2`            |
| `Person`                  | Persons, their keys, and invitations             | `v3`            |
| `Report`                  | Reports                                          | `v2`            |
| `SMIME`                   | Client certificates                              | `v3`            |
| `SSL`                     | SSL certificates                                 | `v3`            |
| `SSLAutoInstall`          | Automatic installation of SSL certificates       | `v3`            |
| `UniversalACMEAccount`    | Universal ACME accounts and their clients        | `v1`            |

Use `help()` in Python to see what a class can do, for example `help(SSL)`. The
last column is explained in [API versions](#api-versions).

## Installing

This is a fork of [python-cert_manager][9] by the Broad Institute. The
`cert_manager` package on PyPI is the original, which does not have everything
that is described here. To install this version, clone this repository and use
pip in the root of it:

```shell
pip install .
```

Both have the same name, so installing one of them replaces the other.

## Authentication

Originally, Certificate Manager only allowed username and password, or client
certificate and key as methods of authenticating to the REST API. However,
OAuth2 is now supported via a completely different URL structure. This new model
can be used by setting the `client_id` and `client_secret` parameters to the
`Client` constructor. The Client ID and Client Secret are created via the UI in
[Sectigo][2]. Information on how to create the Client ID and Client Secret can
be found on
[How Do You Implement OAuth 2.0 for SCM](https://www.sectigo.com/knowledge-base/detail/implement-oauth-2-0-for-scm)
page.

`Client` uses `https://admin.enterprise.sectigo.com/api` for OAuth2, which is
the URL for `cert-manager.com`. If you normally use `hard.cert-manager.com` or
`eu.cert-manager.com`, set `base_url` to `https://admin.hard.sectigo.com/api` or
`https://admin.eu.sectigo.com/api`. See [Examples](#examples) for the same code
using either type of authentication.

If you use a client certificate, `base_url` should be
`https://certauth.cert-manager.com/private/api`, or for example
`https://certauth.eu.cert-manager.com/private/api` if you normally use
`eu.cert-manager.com`. Sectigo added these hosts in SCM 26.12, and will stop
accepting client certificates on the original ones in a future release.

### Tokens, sessions, and timeouts

OAuth2 tokens from Sectigo are valid for 300 seconds. `Client` requests a new
one shortly before that, so a single object can be used for as long as needed.

Pass a `requests.Session` as `session` to set a proxy or CA bundle. It is used
for authentication as well as API calls. Every request has a timeout, which can
be changed with the `timeout` parameter; the default is `(10, 300)`.

## API versions

Each part of the API has a version of its own. The default for a class is the
version that Sectigo documents in its
[API reference](https://scm.devx.sectigo.com/reference/). If a request only
exists in another version, its method uses that one automatically.

If your code depends on an older version, select it with `api_version`:

```python
ssl = SSL(client=client, api_version="v1")
```

This only applies to the methods that already existed when this library did not
support the newer version yet. The description of each class lists them. All
other methods always use the version that Sectigo documents.

### Lists and filters

The lists of `Admin`, `Domain`, `DomainControlValidation`, `Person`, `SMIME`,
and `SSL` accept a `filter`, which is an expression, or several of them that all
have to match:

```python
ssl = SSL(client=client)

# Issued certificates that expire in the next 30 days
for cert in ssl.list(filter=["status=Issued", "expires>30d"], sort="expires,asc"):
    print(cert["commonName"], cert["expires"])
```

Note that `>30d` means the next 30 days, and `<30d` means the last 30 days. See
[Filtering and sorting](https://scm.devx.sectigo.com/docs/filtering-and-sorting)
for the other expressions, and the API reference for the fields of each list.

You always get every result. The library requests them 200 at a time, which you
can change with `size`.

The lists of ACME accounts have a parameter for each field instead, for example
`find(org_id=5, name="example")`.

Any other parameter raises a `ValueError`, because the API might ignore it and
return everything.

## Reports

`Report` has a method for each type of report. These return an iterator over the
rows, each of which is a dictionary of strings. Sectigo does not document the
names of the columns, so print a row to see them:

```python
report = Report(client=client)

# Certificates that were issued in the last 30 days
for row in report.get_ssl_certs(certificateStatus="ISSUED", dates={"type": "LAST", "days": 30}):
    print(row)
```

`download` saves any type of report as a CSV file instead. The types and their
filters are in `Report.FILTERS`, and `dates` can also be a range:

```python
january = {"type": "RANGE", "from": "2026-01-01", "to": "2026-01-31"}
report.download("ACTIVITY_LOG", "activity.csv", dates=january)
```

Neither of these keeps the whole report in memory. Sectigo limits how many
reports an administrator can request. After that, these methods raise an
`HTTPError` with status 429, and its response says when to try again.

## Upgrading from version 4

Version 5 uses the documented version of the API by default, instead of `v1` for
every class. This changes the arguments and results of some methods, which are
listed in the [changelog](../CHANGELOG.md). You can upgrade one class at a time
by using `api_version="v1"` for the others.

**NOTE** `SMIME.collect` and `SMIME.revoke` now identify a certificate by
another number. If you stored the numbers of certificates, read the changelog
before you use these methods, because the same number can belong to a different
certificate.

## Examples

This is a simple example that just shows initializing the `Client` object to use
username and password authentication and then using it to query the
`Organization` and `SSL` endpoints:

```python
from cert_manager import Organization
from cert_manager import Client
from cert_manager import SSL

client = Client(
    base_url="https://cert-manager.com/api",
    login_uri="SomeOrg",
    username="your_username",
    password="your_password",
)

org = Organization(client=client)
ssl = SSL(client=client)

print(ssl.types)
print(org.all())
```

The same basic code can be used with OAuth2 authentication parameters.

```python
from cert_manager import Organization
from cert_manager import Client
from cert_manager import SSL

client = Client(
  client_id="client-id-from-sectigo",
  client_secret="client-secret-from-sectigo",
)

org = Organization(client=client)
ssl = SSL(client=client)

print(ssl.types)
print(org.all())
```

The most common process you would do, however, is enroll and then collect a
certificate you want to order from the Certificate Manager. This example uses
the parameters to authenticate using certificate (client) authentication:

```python
from time import sleep

from cert_manager import Organization
from cert_manager import Client
from cert_manager import PendingError
from cert_manager import SSL

client = Client(
    base_url="https://certauth.cert-manager.com/private/api",
    login_uri="SomeOrg",
    username="your_username",
    cert_auth=True,
    user_crt_file="/path/to/client.crt",
    user_key_file="/path/to/client.key",
)

# We need to enroll the certificate under an organization, so we will need to query the API for that
org = Organization(client=client)
# We need the SSL module to enroll the certificate
ssl = SSL(client=client)

cert_org = org.find(dept_name="MyDept")
with open("host.csr", "r") as filep:
    csr = filep.read()

# Public certificates are limited to shorter and shorter terms, so use the longest one that is available
cert_type = "InCommon SSL (SHA-2)"
term = max(ssl.types[cert_type]["terms"])

result = ssl.enroll(cert_type_name=cert_type, csr=csr, term=term, org_id=cert_org[0]["id"])

# This is just for demonstration purposes.
# Doing a wait loop like this to poll for the certificate is not the best way to go about this.
while True:
    # Collect the certificate from Sectigo. Any other exception means that waiting for it does not help
    try:
        cert_pem = ssl.collect(cert_id=result["sslId"], cert_format="x509CO")
        print(cert_pem)
        break
    except PendingError:
        print("Certificate is still pending...sleeping for 60s")
        sleep(60)
```

## Contributing

Pull requests to add functionality and fix bugs are always welcome. Please check
the CONTRIBUTING.md for specifics on contributions.

### Testing

We try to have a high level of test coverage on the code. Therefore, when adding
anything to the repo, tests should be written to test a new feature or to test a
bug fix so that there won't be a regression. This library is setup to be pretty
simple to build a working development environment using [Docker][4],
[Podman][7], or [Mise][8]. Therefore, it is suggested that you have [Docker][4]
[Podman][7], or [Mise][8] installed where you clone this repository to make
development easier.

To start a containerized development environment, you should be able to just run
the `dev.bash` script. This script will use the `Containerfile` in this
repository to build a container image with all the dependencies for development
installed using [Poetry][3].

```shell
./dev.bash
```

The first time you run the script, it should build the container image and then
drop you into the container's shell. The directory where you cloned this
repository should be volume mounted in to `/working`, which should also be the
current working directory. From there, you can make changes as you see fit.
Tests can be run from the `/working` directory by simply typing `pytest` as
[pytest][5] has been setup to with the correct parameters.

If you want to use [Mise][8], you should be able to set up the environment
simply with:

```shell
mise install
```

#### Comparing with Sectigo's definition of the API

The tests check every request that this library can send against Sectigo's own
definition of the API. `tests/sectigo_api.json` is a copy of the parts of it
that matter for this. If you add a method, also add an example of its arguments
to `SAMPLES` in `tests/test_api_definition.py`.

To find out if Sectigo changed something, update the copy and run the test:

```shell
python scripts/update_api_definition.py
pytest tests/test_api_definition.py
```

If the test fails, its message says what Sectigo changed. Commit the new copy
together with the change to the library. The `api_definition` workflow runs the
same commands every week, but does not commit anything.

## Changelog

The [CHANGELOG.md](../CHANGELOG.md) file in this repository has the changes in
version 5.0.0, and in the versions before 3.0.0. Those in between are in the
[GitHub releases](https://github.com/broadinstitute/python-cert_manager/releases)
of the original project.

## Releases

Version updates to the codebase are typically done using the [bump2version][6]
tool. This tool takes care of updating the version in all necessary files and
updating its own configuration. To bump the version a patch level, one would run
the command:

```shell
bump2version --verbose --no-commit --no-tag patch
```

Releases are now done through the GitHub
[Release](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases)
system. The easiest way to create a new release draft is using the GitHub CLI
(`gh`). For example, to create a new draft release for version `3.0.0` with
autogenerated notes:

```shell
gh release create 3.0.0 --draft --generate-notes --title 3.0.0
```

[1]: https://www.python.org/ "Python"
[2]: https://sectigo.com/ "Sectigo"
[3]: https://python-poetry.org/ "Poetry"
[4]: https://www.docker.com/ "Docker"
[5]: https://docs.pytest.org/en/stable/ "pytest"
[6]: https://pypi.org/project/bump2version/ "bump2version"
[7]: https://podman.io/ "Podman"
[8]: https://mise.jdx.dev/ "Mise"
[9]: https://github.com/broadinstitute/python-cert_manager "python-cert_manager"
