"""Define the cert_manager._certificate.Certificates base class."""

import logging
from http import HTTPStatus

from requests.exceptions import HTTPError

from ._endpoint import Endpoint
from ._helpers import CustomFieldsError, PendingError

LOGGER = logging.getLogger(__name__)

# These say something about the caller or the service, never about the state of a certificate
NOT_PENDING_CODES = (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN, HTTPStatus.TOO_MANY_REQUESTS)


class Certificates(Endpoint):
    """Act as a superclass for all certificate-related classes.

    This is due to the fact that several of the API endpoints have almost identical functions, so this allows code
    to be shared.
    """

    V3 = "v3"
    PAGED_VERSION = V3
    # The version of the API that has the requests to import, delete, and locate certificates
    INVENTORY_VERSION = V3
    MAX_MESSAGE_LEN = 512
    MAX_DELETE = 100

    # The CRL reason codes that Sectigo accepts, as named by RFC 5280
    REASON_CODES = {
        "0": "unspecified",
        "1": "keyCompromise",
        "3": "affiliationChanged",
        "4": "superseded",
        "5": "cessationOfOperation",
    }

    # Sent instead of the default header if the response is a file. An error would still be JSON
    FILE_HEADERS = {"Accept": "application/octet-stream, application/json"}

    valid_formats = [
        "x509",     # for X509, Base64 encoded
        "x509CO",   # for X509 Certificate only, Base64 encoded
        "x509IO",   # for X509 Intermediates/root only, Base64 encoded
        "base64",   # for PKCS#7 Base64 encoded,
        "bin",      # for PKCS#7 Bin encoded
        "x509IOR",  # for X509 Intermediates/root only Reverse, Base64 encoded
        "pem",      # for Certificate (w/ chain), PEM encoded
        "pemco",    # for Certificate only, PEM encoded
        "pemia",    # for Certificate (w/ issuer after), PEM encoded
    ]

    def __init__(self, client, endpoint, api_version="v1"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            endpoint: The URL of the API endpoint (ex. "/ssl")
            api_version: The API version to use; the default is "v1"
        """
        super().__init__(client=client, endpoint=endpoint, api_version=api_version)

        # Set to None initially.  Will be filled in by methods later.
        self._cert_types = None
        self._custom_fields = None

    @property
    def _is_v3(self):
        """Return True if this object was created for version 3 of the API."""
        return self._api_version == self.V3

    def _require_v3(self, **kwargs):
        """Raise a ValueError if an argument was provided that only version 3 of the API is known to accept.

        An older version might ignore the argument without an error, for example revoking a certificate without
        recording that its key was compromised.
        """
        used = [name for name, value in kwargs.items() if value is not None]
        if used and not self._is_v3:
            raise ValueError(f"{', '.join(used)} requires {type(self).__name__}(client, api_version='v3')")

    def _check_message(self, name, message):
        """Raise a ValueError if a message is blank or too long for the API."""
        if not message or len(message) > self.MAX_MESSAGE_LEN:
            raise ValueError(f"Sectigo limit: {name} must be between 1 and {self.MAX_MESSAGE_LEN} characters")

    def _reason_code_data(self, reason_code):
        """Validate a CRL reason code and return the matching API field."""
        if reason_code is None:
            return {}
        if str(reason_code) not in self.REASON_CODES:
            codes = ", ".join(f"{code} ({name})" for code, name in self.REASON_CODES.items())
            raise ValueError(f"Invalid reason code {reason_code}.  Valid codes are {codes}.")

        return {"reasonCode": str(reason_code)}

    def _revoke_data(self, reason, reason_code):
        """Validate the revocation arguments and return the matching API fields."""
        self._check_message("reason", reason)

        return {"reason": reason, **self._reason_code_data(reason_code)}

    @property
    def types(self):
        """Retrieve all certificate types that are currently available.

        Returns:
            A list of dictionaries of certificate types
        """
        # Only go to the API if we haven't done the API call yet, or if someone
        # specifically wants to refresh the internal cache
        if not self._cert_types:
            url = self._url("/types")
            result = self._client.get(url)

            # Build a dictionary instead of a flat list of dictionaries
            self._cert_types = {}
            for res in result.json():
                name = res["name"]
                self._cert_types[name] = {}
                self._cert_types[name]["id"] = res["id"]
                self._cert_types[name]["terms"] = res["terms"]

        return self._cert_types

    @property
    def custom_fields(self):
        """Retrieve all custom fields defined for SSL certificates.

        Returns:
            A list of dictionaries of custom fields
        """
        # Only go to the API if we haven't done the API call yet, or if someone
        # specifically wants to refresh the internal cache
        if not self._custom_fields:
            url = self._url("/customFields")
            result = self._client.get(url)

            self._custom_fields = result.json()

        return self._custom_fields

    def _validate_custom_fields(self, custom_fields):
        """Check the structure and contents of a list of custom fields dicts. Raise exceptions if validation fails.

        Args:
            custom_fields: A list of dictionaries representing custom fields

        Raises:
            CustomFieldsError: if any of the validation steps fail
        """
        # Make sure all custom fields are valid if present
        custom_field_names = [f['name'] for f in self.custom_fields]
        for custom_field in custom_fields:
            if not isinstance(custom_field, dict):
                msg = "Values in the custom_fields list must be dictionaries, not {}"
                raise CustomFieldsError(msg.format(type(custom_field)))
            if not ('name' in custom_field and 'value' in custom_field):
                raise CustomFieldsError(
                    "Dictionaries in the custom_fields list must contain both a 'name' key and 'value' key"
                )
            if custom_field.get('name') not in custom_field_names:
                msg = "Custom field {} not defined for your account. defined custom fields are {}"
                raise CustomFieldsError(msg.format(custom_field.get('name'), custom_field_names))
        mandatory_fields = [f['name'] for f in self.custom_fields if f['mandatory'] is True]
        for field_name in mandatory_fields:
            # for each mandatory field, there should be exactly one dict in the custom_fields list
            # whose name matches that mandatory field name
            matching_fields = [f for f in custom_fields if f['name'] == field_name]
            if len(matching_fields) < 1:
                raise CustomFieldsError(f"Missing mandatory custom field {field_name}")
            if len(matching_fields) > 1:
                raise CustomFieldsError(f"Too many custom field objects with name {field_name}")

    def collect(self, cert_id, cert_format):
        """Retrieve an existing certificate from the API.

        This method will raise a PendingError exception if the certificate is still in a pending state. Failures that
        have nothing to do with the certificate (authentication, rate limiting, and server errors) are raised as the
        original HTTPError so that callers do not wait for a certificate that will never arrive.

        Args:
            cert_id: The certificate ID
            cert_format: The format in which to retreive the certificate. Allowed values: *self.valid_formats*
        Returns:
            The string representing the certificate in the requested format, or bytes if the format is "bin"
        """
        if cert_format not in self.valid_formats:
            raise ValueError(f"Invalid cert format {cert_format} provided")

        try:
            result = self._collect(cert_id, cert_format)
        except HTTPError as exc:
            status_code = exc.response.status_code
            if status_code in NOT_PENDING_CODES or status_code >= HTTPStatus.INTERNAL_SERVER_ERROR:
                raise
            raise PendingError(f"certificate {cert_id} still in 'pending' state") from exc

        # The certificate is ready for collection
        if cert_format == "bin":
            return result.content

        encoding = result.encoding or "ascii"
        return result.content.decode(encoding)

    def _collect(self, cert_id, cert_format):
        """Request a certificate from the API.

        Args:
            cert_id: The certificate ID
            cert_format: The format in which to retreive the certificate

        Returns:
            The requests.Response object
        """
        return self._client.get(self._url(f"/collect/{cert_id}/{cert_format}"))

    def enroll(self, **kwargs):
        """Enroll a certificate request with Sectigo to generate a certificate.

        Args:
            kwargs: A dictionary of arguments to pass to the API.
            Required fields are:
            cert_type_name: The full cert type name
                Note: the name must match names returned from the get_types() method
            csr: The Certificate Signing Request (CSR)
            term: The length, in days, for the certificate to be issued
            org_id: The ID of the organization in which to enroll the certificate
            subject_alt_names: A list of Subject Alternative Names
            external_requester: One or more e-mail addresses
            custom_fields: zero or more objects representing custom fields and their values
                Note: each object must have a 'name' key and a 'value' key
            dcv_mode: The DCV method to use for the certificate. Allowed values are "EMAIL",
                "CNAME", and "HTTP" and "HTTPS". If not provided, "CNAME" is the default.
            comments: A comment to store with the certificate. If not provided, the user agent is used.

        Returns:
            The certificate_id and the normal status messages for errors
        """
        result = self._client.post(self._url("/enroll"), data=self._enroll_data(**kwargs))

        return result.json()

    def _enroll_data(self, **kwargs):
        """Validate the arguments to *enroll* and return the matching API fields."""
        # Retrieve all the arguments
        cert_type_name = kwargs.get("cert_type_name")
        csr = kwargs.get("csr")
        term = kwargs.get("term")
        org_id = kwargs.get("org_id")
        subject_alt_names = kwargs.get("subject_alt_names", None)
        external_requester = kwargs.get("external_requester", None)
        custom_fields = kwargs.get("custom_fields", [])
        dcv_mode = kwargs.get("dcv_mode", "CNAME")
        comments = kwargs.get("comments", f"Enrolled by {self._client.user_agent}")

        type_id = self._type_id(cert_type_name, term)
        self._validate_custom_fields(custom_fields)

        # SAN field needs to be a comma-separated string, not a list, opposite to replace
        final_san = subject_alt_names
        if isinstance(subject_alt_names, list):
            final_san = ",".join(subject_alt_names)

        data = {
            "orgId": org_id, "csr": csr.rstrip(), "subjAltNames": final_san, "certType": type_id,
            "numberServers": 1, "serverType": -1, "term": term, "comments": comments,
            "externalRequester": external_requester, "dcvMode": dcv_mode,
        }
        if custom_fields:
            data['customFields'] = custom_fields

        return data

    def _type_id(self, cert_type_name, term):
        """Return the ID of a certificate type after checking that it exists and is available for a term."""
        # Make sure a valid certificate type name was provided
        if cert_type_name not in self.types:
            raise ValueError(f"Incorrect certificate type specified: '{cert_type_name}'")

        # Make sure a valid term is specified
        terms = self.types[cert_type_name]["terms"]
        if term not in terms:
            raise ValueError(f"Incorrect term specified: {term}.  Valid terms are {', '.join(map(str, terms))}.")

        return self.types[cert_type_name]["id"]

    def replace(self, **kwargs):
        """Replace a pre-existing certificate.

        Args:
            kwargs: A dictionary of arguments to pass to the API.
            Required fields are:
                cert_id: The certificate ID
                csr: The Certificate Signing Request (CSR)
                common_name: Certificate common name.
                reason: Reason for replacement (up to 512 characters), can be blank: "", but must exist.
                subject_alt_names: A list of Subject Alternative Names.

        Returns:
            An empty dictionary on success
        """
        # Retrieve all the arguments
        cert_id = kwargs.get("cert_id")
        csr = kwargs.get("csr")
        common_name = kwargs.get("common_name")
        reason = kwargs.get("reason")
        subject_alt_names = kwargs.get("subject_alt_names", None)

        # SAN field needs to be a list, different than enroll
        final_san = subject_alt_names
        if subject_alt_names and not isinstance(subject_alt_names, list):
            final_san = subject_alt_names.split(",")

        url = self._url(f"/replace/{cert_id}")
        data = {"csr": csr, "commonName": common_name, "subjectAlternativeNames": final_san, "reason": reason}

        result = self._client.post(url, data=data)
        result.raise_for_status()

        return {}

    def revoke(self, cert_id, reason=""):
        """Revoke the certificate specified by the certificate ID.

        Args:
            cert_id: The certificate ID
            reason: The Reason for revocation.
                Reason can be up to 512 characters and cannot be blank (i.e. empty string)

        Returns:
            An empty dictionary on success
        """
        url = self._url(f"/revoke/{cert_id}")
        self._check_message("reason", reason)

        data = {"reason": reason}

        result = self._client.post(url, data=data)
        result.raise_for_status()

        return {}

    def mark_revoked(self, cert_id=None, serial_number=None, issuer=None, revoke_date=None, reason_code=None):  # noqa: PLR0913,PLR0917
        """Record in SCM that a certificate is revoked. Use *revoke* to have the CA revoke it.

        Provide either *cert_id*, or both *serial_number* and *issuer*.

        Args:
            cert_id: The certificate ID
            serial_number: The serial number of the certificate
            issuer: The issuer of the certificate
            revoke_date: When the certificate was revoked, as an ISO 8601 date and time
            reason_code: The CRL reason code, which must be a key of *REASON_CODES*

        Returns:
            An empty dictionary on success
        """
        if cert_id is None and (serial_number is None or issuer is None):
            raise ValueError("Provide either cert_id, or both serial_number and issuer")

        data = {"certId": cert_id, "serialNumber": serial_number, "issuer": issuer, "revokeDate": revoke_date}
        data = {key: value for key, value in data.items() if value is not None}
        data.update(self._reason_code_data(reason_code))
        self._client.post(self._version_url(self.V3, "revoke", "manual"), data=data)

        return {}

    def import_certs(self, certs):
        """Import certificates that were not issued through SCM.

        Args:
            certs: A list of dictionaries, each of which contains the fields of a certificate, named as they are in the
                API. The required ones are *orgID*, and *cert*, which is the certificate in DER format, encoded as
                Base64. See https://scm.devx.sectigo.com/reference/import-ssl-certificates-extended

        Returns:
            A list of dictionaries with the result of each certificate. The API does not raise an error if it could not
            import some of them. *successful* is False for these, and *errorMessage* contains the reason
        """
        result = self._client.post(self._version_url(self.INVENTORY_VERSION, "import"), data=certs)

        return result.json()

    def delete(self, cert_id):
        """Delete a certificate from SCM. This cannot be undone.

        The API refuses this if the certificate is still valid (unless it was imported or discovered), is exempted from
        deletion, or has not been stored for as long as its CA requires.

        Args:
            cert_id: The certificate ID

        Returns:
            An empty dictionary on success
        """
        self._client.delete(self._version_url(self.INVENTORY_VERSION, cert_id))

        return {}

    def delete_many(self, cert_ids):
        """Delete up to 100 certificates from SCM. This cannot be undone. The same rules apply as for *delete*.

        Args:
            cert_ids: A list of certificate IDs

        Returns:
            A list of dictionaries with the result of each certificate. The API does not raise an error if it could not
            delete some of them, so check that *outcome* is "DELETED". Otherwise *description* contains the reason
        """
        cert_ids = list(cert_ids)
        if not 1 <= len(cert_ids) <= self.MAX_DELETE:
            raise ValueError(f"Sectigo limit: between 1 and {self.MAX_DELETE} certificates can be deleted at a time")

        result = self._client.post(self._version_url(self.INVENTORY_VERSION, "delete"), data={"ids": cert_ids})

        return result.json()

    def exempt_from_deletion(self, cert_id):
        """Prevent a certificate from being deleted until *remove_deletion_exemption* is used.

        Args:
            cert_id: The certificate ID

        Returns:
            An empty dictionary on success
        """
        self._client.put(self._version_url(self.INVENTORY_VERSION, cert_id, "deletion-exemption"))

        return {}

    def remove_deletion_exemption(self, cert_id):
        """Allow a certificate to be deleted again after *exempt_from_deletion*. This does not delete it.

        Args:
            cert_id: The certificate ID

        Returns:
            An empty dictionary on success
        """
        self._client.delete(self._version_url(self.INVENTORY_VERSION, cert_id, "deletion-exemption"))

        return {}

    def list_locations(self, cert_id):
        """Return a list of the locations in which a certificate is stored or was found.

        Args:
            cert_id: The certificate ID

        Returns:
            A list of dictionaries representing the locations
        """
        return self._client.get(self._version_url(self.INVENTORY_VERSION, cert_id, "location")).json()

    def get_location(self, cert_id, location_id):
        """Return a dictionary of location information.

        Args:
            cert_id: The certificate ID
            location_id: The ID of the location

        Returns:
            A dictionary representing the location
        """
        return self._client.get(self._version_url(self.INVENTORY_VERSION, cert_id, "location", location_id)).json()

    def create_location(self, cert_id, details):
        """Add a custom location to a certificate.

        Args:
            cert_id: The certificate ID
            details: A dictionary describing the location, which can have any keys

        Returns:
            A dictionary containing the ID of the new location
        """
        url = self._version_url(self.INVENTORY_VERSION, cert_id, "location")

        return self._created_id(self._client.post(url, data={"details": details}))

    def update_location(self, cert_id, location_id, details):
        """Replace the details of a custom location.

        Args:
            cert_id: The certificate ID
            location_id: The ID of the location
            details: A dictionary describing the location, which can have any keys

        Returns:
            An empty dictionary on success
        """
        url = self._version_url(self.INVENTORY_VERSION, cert_id, "location", location_id)
        self._client.put(url, data={"details": details})

        return {}

    def delete_location(self, cert_id, location_id):
        """Remove a custom location from a certificate.

        Args:
            cert_id: The certificate ID
            location_id: The ID of the location

        Returns:
            An empty dictionary on success
        """
        self._client.delete(self._version_url(self.INVENTORY_VERSION, cert_id, "location", location_id))

        return {}
