"""Define the cert_manager.dcv.DomainControlValidation class."""

from ._endpoint import Endpoint


class DomainControlValidation(Endpoint):
    """Query the Sectigo Cert Manager REST API for Domain Control Validation (DCV) data.

    Sectigo only documents "v3" of this API. An older version is only used by *search*, *get_validation_status*, and
    the methods for CNAME. All others always use "v3".
    """

    PAGED_VERSION = "v3"
    PAGED_PARAMS = frozenset({"filter", "page", "size"})

    def __init__(self, client, api_version="v3"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v3"
        """
        super().__init__(client=client, endpoint="/dcv", api_version=api_version)

    def search(self, **kwargs):
        """Search the DCV statuses of domains.

        See https://scm.devx.sectigo.com/reference/list-all-dcv

        Args:
            kwargs: The supported search keys are page, size, and filter, which is an expression such as
                "dcvStatus=EXPIRED" or a list of them.
                For older versions these are:
                position, size, domain, org, department, dcvStatus, orderStatus, expiresIn

        Returns:
            A list of DCV statuses. For "v3" this is every status that matches, and for older versions it is limited
            by *size*
        """
        return self._find(self._url("validation"), **kwargs)

    def _post(self, version, *args, params=None, **kwargs):
        """Submit data to the API.

        Args:
            version: The API version to use
            args: A list of suffixes of the URL
            params: A dictionary with any parameters to add to the request URL
            kwargs: The data to submit; anything set to None is left out

        Returns:
            The decoded response, or an empty dictionary if there is none
        """
        url = self._version_url(version, "validation", *args)
        data = {key: value for key, value in kwargs.items() if value is not None}
        with self._explain_errors():
            result = self._client.post(url, data=data, params=params)

        return result.json() if result.content else {}

    def get_validation_status(self, domain: str):
        """Get the DCV status of a domain.

        Args:
            domain: The domain to query

        Returns:
            A dictionary with the details of its validation, such as *status*, *expirationDate*, and *orderStatus*
        """
        return self._post(self.api_version, "status", domain=domain)

    def start_validation_cname(self, domain: str):
        """Start Domain Control Validation using the CNAME method.

        See https://scm.devx.sectigo.com/reference/start-cname-dcv

        Args:
            domain: The domain to validate

        Returns:
            A dictionary containing:
                host: Where the validation will expect the CNAME to live on the server
                point: Where the CNAME should point to
        """
        return self._post(self.api_version, "start", "domain", "cname", domain=domain)

    def submit_validation_cname(self, domain: str):
        """Finish Domain Control Validation using the CNAME method.

        See https://scm.devx.sectigo.com/reference/submit-cname-dcv

        Args:
            domain: The domain to validate

        Returns:
            A dictionary containing:
                status: The status of the validation
                orderStatus: The status of the validation request
                message: An optional message to help with debugging
        """
        return self._post(self.api_version, "submit", "domain", "cname", domain=domain)

    def start_validation_http(self, domain: str):
        """Start Domain Control Validation using the HTTP method.

        See https://scm.devx.sectigo.com/reference/start-http-dcv

        Args:
            domain: The domain to validate

        Returns:
            A dictionary containing:
                url: Where the validation will expect to find the file
                firstLine: The first line of the file
                secondLine: The second line of the file
        """
        return self._post("v3", "start", "domain", "http", domain=domain)

    def submit_validation_http(self, domain: str):
        """Finish Domain Control Validation using the HTTP method.

        See https://scm.devx.sectigo.com/reference/submit-http-dcv

        Args:
            domain: The domain to validate

        Returns:
            A dictionary containing:
                status: The status of the validation
                orderStatus: The status of the validation request
                message: An optional message to help with debugging
        """
        return self._post("v3", "submit", "domain", "http", domain=domain)

    def start_validation_https(self, domain: str):
        """Start Domain Control Validation using the HTTPS method.

        See https://scm.devx.sectigo.com/reference/start-https-dcv

        Args:
            domain: The domain to validate

        Returns:
            A dictionary with the same keys as for *start_validation_http*
        """
        return self._post("v3", "start", "domain", "https", domain=domain)

    def submit_validation_https(self, domain: str):
        """Finish Domain Control Validation using the HTTPS method.

        See https://scm.devx.sectigo.com/reference/submit-https-dcv

        Args:
            domain: The domain to validate

        Returns:
            A dictionary with the same keys as for *submit_validation_http*
        """
        return self._post("v3", "submit", "domain", "https", domain=domain)

    def start_validation_email(self, domain: str):
        """Start Domain Control Validation using the email method.

        See https://scm.devx.sectigo.com/reference/start-email-dcv

        Args:
            domain: The domain to validate

        Returns:
            A dictionary containing:
                emails: A list of the addresses that *submit_validation_email* accepts
                dcvEmails: A list of dictionaries that show where the addresses of each domain were found
        """
        return self._post("v3", "start", "domain", "email", domain=domain)

    def submit_validation_email(self, domain: str, email: str):
        """Send the message for Domain Control Validation using the email method.

        See https://scm.devx.sectigo.com/reference/submit-email-dcv

        Args:
            domain: The domain to validate
            email: The address to use, which must be one that *start_validation_email* returned

        Returns:
            A dictionary with the same keys as for *start_validation_email*
        """
        return self._post("v3", "submit", "domain", "email", domain=domain, email=email)

    def submit_validation_email_bulk(self, domains, email: str):
        """Send the message for Domain Control Validation of several domains using the email method.

        See https://scm.devx.sectigo.com/reference/submit-bulk-email-dcv

        Args:
            domains: A list of the domains to validate
            email: The address to use, which must be one that *start_validation_email* returned for each domain

        Returns:
            A dictionary with the same keys as for *start_validation_email*
        """
        return self._post("v3", "submit-bulk", "domain", "email", domains=list(domains), email=email)

    def submit_validation_txt(self, domain: str, dns_agent_uuid=None, dns_provider_name=None):
        """Perform Domain Control Validation using the DNS TXT method.

        This method has no separate step to start it; the record to create is part of the result.

        See https://scm.devx.sectigo.com/reference/submit-txt-dcv

        Args:
            domain: The domain to validate
            dns_agent_uuid: The UUID of a DNS agent
            dns_provider_name: The name of a DNS provider (for example "cloudflare")

        Returns:
            A dictionary containing:
                status: The status of the validation
                orderStatus: The status of the validation request
                host: The name of the TXT record
                point: The value of the TXT record
                message: An optional message to help with debugging
        """
        return self._post(
            "v3", "submit", "domain", "txt",
            domain=domain, dnsAgentUUID=dns_agent_uuid, dnsProviderName=dns_provider_name,
        )

    def submit_validation_persistent_txt(self, domain: str):
        """Perform Domain Control Validation using a DNS TXT record that can stay in place for later validations.

        The record is named *_validation-persist* and contains the URI of your account. Like for the DNS TXT method,
        there is no separate step to start it.

        See https://scm.devx.sectigo.com/reference/submit-persistent-txt-dcv

        Args:
            domain: The domain to validate

        Returns:
            A dictionary with the same keys as for *submit_validation_txt*
        """
        return self._post("v3", "submit", "domain", "persistent-txt", domain=domain)

    def submit_validation_persistent_txt_bulk(self, domains):
        """Perform Domain Control Validation of several domains using persistent DNS TXT records.

        The value of the record is the same for every domain.

        See https://scm.devx.sectigo.com/reference/submit-bulk-persistent-txt-dcv

        Args:
            domains: A list of the domains to validate

        Returns:
            A dictionary with the same keys as for *submit_validation_http*
        """
        return self._post("v3", "submit-bulk", "domain", "persistent-txt", domains=list(domains))

    def clear_validation(self, domain: str):
        """Reset the validation of a domain and its status to the initial values.

        See https://scm.devx.sectigo.com/reference/clear-domain-dcv

        Args:
            domain: The domain to reset

        Returns:
            A dictionary with the same keys as for *submit_validation_http*
        """
        return self._post("v3", "clear", domain=domain)

    def delete_validation(self, domain: str):
        """Delete the validation of a domain.

        See https://scm.devx.sectigo.com/reference/delete-dcv

        Args:
            domain: The domain whose validation to delete

        Returns:
            An empty dictionary on success
        """
        return self._post("v3", "delete", domain=domain)

    def sync_validation(self, domain: str, force=None):
        """Update the status of a domain with the one that the CA has.

        See https://scm.devx.sectigo.com/reference/sync-dcv

        Args:
            domain: The domain to update
            force: Boolean that Sectigo does not explain in its documentation; it is only sent if provided

        Returns:
            A dictionary containing the *status* of the validation
        """
        params = None if force is None else {"force": str(bool(force)).lower()}

        return self._post("v3", "sync", params=params, domain=domain)
