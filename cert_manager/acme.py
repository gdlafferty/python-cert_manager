"""Define the cert_manager.acme.ACMEAccount and cert_manager.acme.UniversalACMEAccount classes."""

import logging

from ._endpoint import Endpoint
from ._helpers import CreationResponseError, reject_unknown

LOGGER = logging.getLogger(__name__)


class ACMEAccountCreationResponseError(CreationResponseError):
    """An error (other than HTTPError) occurred while processing ACME Account Creation API response."""


class _Accounts(Endpoint):
    """Act as a superclass for both types of ACME accounts."""

    # The version of the API that Sectigo documents, and where to find the accounts in it
    DOCUMENTED_VERSION = None
    PATH = ()

    # The arguments that select accounts and their clients, and the names that these have in the API
    _find_params_to_api = {}
    _client_params_to_api = {
        "user_agent": "userAgent",
        "ip_address": "ipAddress",
        "status": "status",
        "last_activity_within_prev_days": "lastActivityWithinPrevDays",
        "size": "size",
        "position": "position",
    }

    def __init__(self, client, api_version):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use
        """
        super().__init__(client=client, endpoint="/acme", api_version=api_version)
        self._api_url = self._url(*self.PATH)
        self._acme_accounts = {}

    def _account_url(self, acme_id, *args):
        """Build a URL below an account for the documented version of the API."""
        return self._version_url(self.DOCUMENTED_VERSION, *self.PATH, acme_id, *args)

    def _search(self, url, names, params):
        """Return an iterator over every result of a list that has a parameter for each field.

        Args:
            url: The URL of the list
            names: A dictionary that maps the arguments to the names that these have in the API
            params: The arguments that were provided
        """
        reject_unknown(params, names)

        return self._list_by_position(url, **{names[name]: value for name, value in params.items()})

    def all(self, org_id, force=False):
        """Return a list of acme accounts from Sectigo.

        Args:
            force: If set to True, force refreshing the data from the API
            org_id: The ID of the organization for which to fetch data, or None for every organization

        Returns:
            A list of dictionaries representing the acme accounts
        """
        if force or not self._acme_accounts.get(org_id):
            self._acme_accounts[org_id] = list(self.find(org_id))

        return self._acme_accounts[org_id]

    def find(self, org_id, **kwargs):
        """Return an iterator over the acme accounts matching the parameters.

        Args:
            org_id: The ID of the organization for which to search, or None for every organization
            kwargs: Any other field to search for, and *size*, which is how many accounts to request at a time (at most
                200), and *position*, which is the first one to return.
                The fields of public accounts are name, acme_server, and cert_validation_type ("v1" also has status).
                The fields of universal accounts are name and acme_server

        Returns:
            An iterator over the dictionaries representing the matched acme accounts
        """
        # Older versions are not documented, so there is no way to know what their limit is
        if self._api_version == self.DOCUMENTED_VERSION:
            self._check_size(kwargs.get("size", self.MAX_PAGE_SIZE))

        return self._search(self._api_url, self._find_params_to_api, {"org_id": org_id, **kwargs})

    def get(self, acme_id):
        """Return a dictionary of acme account information.

        Args:
            acme_id: The ID of the acme account to query

        Returns:
            A dictionary representing the acme account
        """
        url = self._url(str(acme_id))
        result = self._client.get(url)

        return result.json()

    def update(self, acme_id, name):
        """Update an acme account.

        Args:
            acme_id: The ID of the acme account to update
            name: The account name

        Returns:
            Boolean indicating update success or failure
        """
        data = {"name": name}
        url = self._url(str(acme_id))
        result = self._client.put(url, data=data)

        return result.ok

    def delete(self, acme_id):
        """Delete an acme account.

        Args:
            acme_id: The ID of the acme account to delete

        Returns:
            Boolean indicating deletion success or failure
        """
        url = self._url(str(acme_id))
        result = self._client.delete(url)

        return result.ok

    def list_clients(self, acme_id, **kwargs):
        """Return an iterator over the clients that use an acme account.

        Args:
            acme_id: The ID of the acme account to query
            kwargs: The fields to search for, which are user_agent, ip_address, status, and
                last_activity_within_prev_days. Public accounts also have contacts. These find any client that contains
                the value, except for *status*, which has to be equal and can be a list. *size* and *position* are the
                same as for *find*

        Returns:
            An iterator over the dictionaries representing the clients
        """
        self._check_size(kwargs.get("size", self.MAX_PAGE_SIZE))

        return self._search(self._account_url(acme_id, "client"), self._client_params_to_api, kwargs)

    def deactivate_client(self, acme_id, client_id):
        """Deactivate a client that uses an acme account.

        Args:
            acme_id: The ID of the acme account
            client_id: The UUID of the client, which *list_clients* returns as *accountId*

        Returns:
            Boolean indicating deactivation success or failure
        """
        return self._client.put(self._account_url(acme_id, "client", client_id)).ok


class ACMEAccount(_Accounts):
    """Query the Sectigo Cert Manager REST API for ACME Account data.

    These accounts issue public certificates. Sectigo only documents "v2" of this API. An older version is only used by
    *all*, *find*, *get*, *create*, *update*, *delete*, *add_domains*, and *remove_domains*. All others always use "v2".
    """

    DOCUMENTED_VERSION = "v2"
    PATH = ("account",)

    _find_params_to_api = {
        "org_id": "organizationId",
        "name": "name",
        "acme_server": "acmeServer",
        "cert_validation_type": "certValidationType",
        "size": "size",
        "position": "position",
    }
    _client_params_to_api = {**_Accounts._client_params_to_api, "contacts": "contacts"}
    _domain_params_to_api = {
        "name": "name",
        "expires_within_next_days": "expiresWithinNextDays",
        "sticky_expires_within_next_days": "stickyExpiresWithinNextDays",
        "size": "size",
        "position": "position",
    }

    def __init__(self, client, api_version="v2"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v2"
        """
        super().__init__(client=client, api_version=api_version)

        if self._api_version == "v1":
            self._find_params_to_api = {**self._find_params_to_api, "status": "status"}

    def create(self, name, acme_server, org_id, ev_details=None, cert_validation_type=None, validation_id=None):  # noqa: PLR0913,PLR0917
        """Create an acme account.

        Args:
            name: The account name
            acme_server: The acme account server name (URL)
            org_id: The ID of the organization to associate the acme account with
            ev_details: The EV details for the acme account; only for "v1". Use *validation_id* instead
            cert_validation_type: The type of validation, which is "DV", "OV", or "EV"; requires "v2"
            validation_id: The ID of the validation of the organization to use; requires "v2"

        Returns:
            A dictionary representing the creation result
        """
        data = {
            "name": name,
            "acmeServer": acme_server,
            "organizationId": org_id,
        }
        newer = {"certValidationType": cert_validation_type, "validationId": validation_id}
        newer = {key: value for key, value in newer.items() if value is not None}
        if self._api_version == "v1":
            if newer:
                raise ValueError(
                    "cert_validation_type and validation_id require ACMEAccount(client, api_version='v2')"
                )
            data["evDetails"] = ev_details or {}
        elif ev_details:
            raise ValueError("ev_details requires ACMEAccount(client, api_version='v1').  Use validation_id instead.")
        data.update(newer)

        return self._created_id(self._client.post(self._api_url, data=data), ACMEAccountCreationResponseError)

    def _domains_url(self, acme_id):
        """Build the URL for the domains of an acme account, which was renamed after "v1"."""
        return self._url(str(acme_id), "domains" if self.api_version == "v1" else "domain")

    @staticmethod
    def _domains_data(domains):
        """Return the API field for a list of domains."""
        return {"domains": [{"name": domain} if isinstance(domain, str) else domain for domain in domains]}

    def list_domains(self, acme_id, **kwargs):
        """Return an iterator over the domains of an acme account.

        Args:
            acme_id: The ID of the acme account to query
            kwargs: The fields to search for, which are name (a regular expression), expires_within_next_days, and
                sticky_expires_within_next_days. The last two are a number of days, which is negative for domains that
                already expired. *size* and *position* are the same as for *find*

        Returns:
            An iterator over the dictionaries representing the domains
        """
        self._check_size(kwargs.get("size", self.MAX_PAGE_SIZE))

        return self._search(self._account_url(acme_id, "domain"), self._domain_params_to_api, kwargs)

    def add_domains(self, acme_id, domains):
        """Add domains to an acme account.

        Args:
            acme_id: The ID of the acme account to add domains to
            domains: The domains to add. Each of these is a name, or a dictionary containing *name* and *validationId*,
                which is the ID of the validation to use

        Returns:
            A dictionary containing a list of domains not added
        """
        result = self._client.post(self._domains_url(acme_id), data=self._domains_data(domains))

        return result.json()

    def remove_domains(self, acme_id, domains):
        """Remove domains from an acme account.

        Args:
            acme_id: The ID of the acme account to remove domains from
            domains: The domains to remove

        Returns:
            A dictionary containing a list of domains not removed
        """
        result = self._client.delete(self._domains_url(acme_id), data=self._domains_data(domains))

        return result.json()

    def list_servers(self, **kwargs):
        """Return an iterator over the servers that an account can be created for.

        Args:
            kwargs: Any of page, size, sort, and filter, which is an expression such as "certValidationType=OV" or a
                list of them. See https://scm.devx.sectigo.com/reference/get-public-acme-servers-list

        Returns:
            An iterator over the dictionaries representing the servers. *create* needs the *url* of one
        """
        self._check_page_params(kwargs, self.PAGED_PARAMS)

        return self._list_by_page(self._version_url(self.DOCUMENTED_VERSION, "server"), **kwargs)


class UniversalACMEAccount(_Accounts):
    """Query the Sectigo Cert Manager REST API for Universal ACME Account data.

    These accounts are similar to public ones, but are for a certificate profile, and do not have a list of domains.
    """

    DOCUMENTED_VERSION = "v1"
    PATH = ("pca", "account")

    _find_params_to_api = {
        "org_id": "organizationId",
        "name": "name",
        "acme_server": "acmeServer",
        "size": "size",
        "position": "position",
    }

    def __init__(self, client, api_version="v1"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v1"
        """
        super().__init__(client=client, api_version=api_version)

    def create(self, name, acme_server, org_id, profile_name):
        """Create a universal acme account.

        Args:
            name: The account name
            acme_server: The acme account server name (URL)
            org_id: The ID of the organization to associate the acme account with
            profile_name: The name of the certificate profile to use

        Returns:
            A dictionary containing the ID of the new account
        """
        data = {"name": name, "acmeServer": acme_server, "organizationId": org_id, "profileName": profile_name}

        return self._created_id(self._client.post(self._api_url, data=data), ACMEAccountCreationResponseError)
