"""Define the cert_manager.domain.Domain class."""

import logging

from ._endpoint import Endpoint
from ._helpers import CreationResponseError

LOGGER = logging.getLogger(__name__)


class DomainCreationResponseError(CreationResponseError):
    """An error (other than HTTPError) occurred while processing Domain Creation API response."""


class Domain(Endpoint):
    """Query the Sectigo Cert Manager REST API for Domain data.

    Sectigo only documents "v2" of this API. *update_monitoring* and *delegate_many* always use that version.
    """

    PAGED_VERSION = "v2"
    PAGED_PARAMS = Endpoint.PAGED_PARAMS | {"orgId"}
    MAX_DELEGATE = 1000

    def __init__(self, client, api_version="v2"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v2"
        """
        super().__init__(client=client, endpoint="/domain", api_version=api_version)

        self._domains = None

    def all(self, force=False):
        """Return a list of domains from Sectigo.

        Args:
            force: If set to True, force refreshing the data from the API

        Returns:
            A list of dictionaries representing the domains
        """
        if (self._domains) and (not force):
            return self._domains

        self._domains = self.find()

        return self._domains

    def find(self, **kwargs):
        """Return a list of domains matching the given parameters from Sectigo.

        Args:
            kwargs: A dictionary of parameters that will be passed to the API to execute the search
                These are orgId, page, size, sort, and filter, which is an expression such as "name=example.com" or a
                list of them. See https://scm.devx.sectigo.com/reference/list-domains
                "v1" has position instead of page, and a parameter for each field instead of filter

        Returns:
            A list of dictionaries representing the domains that match the given parameters
        """
        return self._find(self._api_url, **kwargs)

    def count(self, **kwargs):
        """Return a count of domains matching the given parameters from Sectigo.

        If no parameters are given, the count will be of all domains.

        Args:
            kwargs: A dictionary of parameters that will be passed to the API to execute the search

        Returns:
            A dictionary containing the count of domains matching the given parameters
        """
        self._check_list_params(kwargs)
        if self._is_paged:
            return {"count": self._count_by_page(self._api_url, **kwargs)}

        url = self._url("/count")
        result = self._client.get(url, params=kwargs)

        return result.json()

    def create(self, name, org_id, cert_types, **kwargs):
        """Create a domain.

        Args:
            name: Name of domain to create
            org_id: Organization Id to delegate the newly created domain to
            cert_types: Certificate types to delegate, allowed values are "SSL", "SMIME", "CodeSign", and "Mark"
            kwargs: A dictionary of additional fields to pass to the API. *delegations* replaces the one for *org_id*
                and *cert_types*, for example to delegate the domain to more than one organization. See
                https://scm.devx.sectigo.com/reference/create-domain

        Returns:
            A dictionary containing the ID of the newly created domain
        """
        data = {
            "name": name,
            "delegations": [
                {
                    "orgId": org_id,
                    "certTypes": cert_types
                }
            ]
        }
        for key, value in kwargs.items():
            data[key] = value

        with self._explain_errors():
            result = self._client.post(self._api_url, data=data)

        return self._created_id(result, DomainCreationResponseError)

    def get(self, domain_id):
        """Return a dictionary of domain information.

        Args:
            domain_id: The ID of the domain to query

        Returns:
            A dictionary containing the domain information
        """
        url = self._url(str(domain_id))
        result = self._client.get(url)

        return result.json()

    def delete(self, domain_id):
        """Delete a domain.

        Args:
            domain_id: The ID of the domain to delete

        Returns:
            bool: Deletion success or failure
        """
        url = self._url(str(domain_id))
        result = self._client.delete(url)

        return result.ok

    def activate(self, domain_id):
        """Activate a domain.

        Args:
            domain_id: The ID of the domain to activate

        Returns:
            bool: Activation success or failure
        """
        url = self._url(str(domain_id), "activate")
        result = self._client.put(url)

        return result.ok

    def suspend(self, domain_id):
        """Suspend a domain.

        Args:
            domain_id: The ID of the domain to suspend

        Returns:
            bool: Suspension success or failure
        """
        url = self._url(str(domain_id), "suspend")
        result = self._client.put(url)

        return result.ok

    def update_monitoring(self, domain_id, enabled, bucket_id=None, include_subdomains=None):
        """Change whether the Certificate Transparency (CT) logs are monitored for certificates of a domain.

        Args:
            domain_id: The ID of the domain to update
            enabled: Boolean on whether to monitor the logs
            bucket_id: The ID of the certificate bucket to use, which is required to enable monitoring
            include_subdomains: Boolean on whether to also monitor subdomains

        Returns:
            bool: Update success or failure
        """
        # The API documents these flags as strings
        data = {"enabled": str(bool(enabled)).lower()}
        if bucket_id is not None:
            data["bucketId"] = str(bucket_id)
        if include_subdomains is not None:
            data["includeSubdomains"] = str(bool(include_subdomains)).lower()

        with self._explain_errors():
            result = self._client.put(self._version_url(self.PAGED_VERSION, domain_id, "monitoring"), data=data)

        return result.ok

    def delegate(self, domain_id, org_id, cert_types, **kwargs):
        """Delegate a domain.

        Args:
            domain_id: The ID of the domain to delegate
            org_id: The ID of the organization to delegate the domain to
            cert_types: List of certificate types to delegate, allowed values are "SSL", "SMIME", "CodeSign", and "Mark"
            kwargs: A dictionary of additional fields to pass to the API, which are *status* and
                *domainCertificateRequestPrivileges*

        Returns:
            bool: Delegation success or failure
        """
        url = self._url(str(domain_id), "delegation")
        data = {
            "orgId": org_id,
            "certTypes": cert_types,
            **kwargs,
        }
        result = self._client.post(url, data=data)

        return result.ok

    def delegate_many(self, domain_ids, org_id, cert_types, **kwargs):
        """Delegate up to 1000 domains.

        Args:
            domain_ids: List of the IDs of the domains to delegate
            org_id: The ID of the organization to delegate the domains to
            cert_types: List of certificate types to delegate, allowed values are "SSL", "SMIME", "CodeSign", and "Mark"
            kwargs: A dictionary of additional fields to pass to the API, which are the same as for *delegate*

        Returns:
            bool: Delegation success or failure
        """
        domain_ids = list(domain_ids)
        if not 1 <= len(domain_ids) <= self.MAX_DELEGATE:
            raise ValueError(f"Sectigo limit: between 1 and {self.MAX_DELEGATE} domains can be delegated at a time")

        data = {"domainIds": domain_ids, "orgId": org_id, "certTypes": cert_types, **kwargs}
        with self._explain_errors():
            result = self._client.post(self._version_url(self.PAGED_VERSION, "delegation"), data=data)

        return result.ok

    def remove_delegation(self, domain_id, org_id, cert_types):
        """Remove a delegation for a domain.

        Args:
            domain_id: The ID of the domain to remove delegation for
            org_id: The ID of the organization to remove delegation from
            cert_types: List of certificate types to remove delegation for,
            allowed values are "SSL", "SMIME", "CodeSign", and "Mark"

        Returns:
            bool: Delegation removal success or failure
        """
        url = self._url(str(domain_id), "delegation")
        data = {
            "orgId": org_id,
            "certTypes": cert_types
        }
        result = self._client.delete(url, data=data)

        return result.ok

    def approve_delegation(self, domain_id, org_id):
        """Approve a requested delegation.

        Args:
            domain_id: The ID of the domain to approve
            org_id: The ID of the organization requesting the delegation

        Returns:
            bool: approval success or failure
        """
        url = self._url(str(domain_id), "delegation", "approve")
        data = {
            "orgId": org_id
        }
        result = self._client.post(url, data=data)

        return result.ok

    def reject_delegation(self, domain_id, org_id):
        """Reject a requested delegation.

        Args:
            domain_id: The ID of the domain to reject
            org_id: The ID of the organization requesting the delegation

        Returns:
            bool: True if request was rejected, False otherwise
        """
        url = self._url(str(domain_id), "delegation", "reject")
        data = {
            "orgId": org_id
        }
        result = self._client.post(url, data=data)

        return result.ok
