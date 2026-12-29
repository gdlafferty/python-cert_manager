"""Define the cert_manager.certificates.smime.SMIME class."""
import logging

from requests.exceptions import HTTPError

from ._certificates import Certificates
from ._helpers import PendingError, RevokedError, reject_unknown, version_hack

LOGGER = logging.getLogger(__name__)


class SMIME(Certificates):
    """Query the Sectigo Cert Manager REST API for S/MIME data.

    Sectigo documents "v3" of this API, and "v2" for the requests that "v3" does not have. An older version is only used
    by the methods that this library had before it supported "v3": *types*, *custom_fields*, *list*, *enroll*,
    *collect*, *revoke*, and *revoke_by_email*. All others always use the documented version.

    A certificate has two IDs. *cert_id* is the integer that *enroll* and *list* return as *id*. The *backendCertId* is
    the string that identifies the certificate at the CA, and only the methods with "backend_id" in their name use it.
    """

    PAGED_PARAMS = Certificates.PAGED_PARAMS | {"email"}
    INVENTORY_VERSION = "v2"

    # What *get_p12* can use to encrypt the file
    ENCRYPTION_TYPES = ("AES256-SHA256", "TripleDES-SHA1")

    _ENROLL_ARGS = (
        "cert_type_name", "csr", "email", "phone", "secondary_emails", "first_name", "middle_name", "last_name",
        "common_name", "eppn", "upn", "term", "org_id", "custom_fields", "comments",
    )
    _REPLACE_ARGS = ("cert_id", "csr", "reason", "revoke")

    def __init__(self, client, api_version="v3"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v3"
        """
        super().__init__(client=client, endpoint="/smime", api_version=api_version)

        self.valid_formats = [*self.valid_formats, "x509R"]

    def _check_cert_id(self, cert_id):
        """Raise a ValueError if a certificate ID is missing, or is not the kind that the API version expects.

        Older versions used the *backendCertId* where "v3" uses the *id*. Both are numbers, so using the wrong one could
        for example revoke the certificate of someone else.
        """
        if not cert_id:
            raise ValueError("Argument 'cert_id' can't be None")
        if self._is_v3 and not isinstance(cert_id, int):
            raise ValueError(
                f"Argument 'cert_id' must be the integer that the API returns as 'id', not {cert_id!r}.  Use "
                "collect_by_backend_id or revoke_by_backend_id for a 'backendCertId'."
            )

    def list(self, **kwargs):
        """Return a list of all clients certificates from Sectigo.

        The 'size' and 'position' parameters passed as arguments to this function will be used
        by the pagination wrapper to page through results.  All other filtering parameters can be
        referenced at:
        https://sectigo.com/knowledge-base/detail/SCM-Sectigo-Certificate-Manager-REST-API/kA01N000000XDkE

        For "v3", use 'page' instead of 'position'. The only other parameters are 'email', 'sort', and 'filter', which
        is an expression such as "status=issued" or a list of them. The available fields are at:
        https://scm.devx.sectigo.com/reference/get-client-certificate-list-v3

        Args:
            kwargs: A dictionary of arguments to pass to the API

        Returns:
            iter: An iterator object is returned to cycle through the certificates
        """
        return self._list(self._api_url, **kwargs)

    def list_by_email(self, **kwargs):
        """Return a list of all client certificates for a person with given email.

        Args:
            kwargs: A dictionary of arguments to pass to the API

        Returns:
            iter: An iterator object is returned to cycle through the certificates
        """
        email = kwargs["email"]

        if self._is_v3:
            url = self._version_url(self.V3, "byPersonEmail", email)
        else:
            url = f"{self._version_url('v2', 'byPersonEmail')}/{email}"

        return self._client.get(url).json()

    def list_by_person(self, person_id):
        """Return a list of all client certificates for a person with given ID.

        Args:
            person_id: The person's ID

        Returns:
            A list of dictionaries representing the certificates
        """
        return self._client.get(self._version_url(self.V3, "byPersonId", person_id)).json()

    def get(self, cert_id, includes=None):
        """Return the details of a client certificate.

        Args:
            cert_id: The certificate ID
            includes: Comma-separated names of additional fields to return, such as "usage" for data about licensing

        Returns:
            A dictionary of the certificate's details
        """
        params = None if includes is None else {"includes": includes}

        return self._client.get(self._version_url(self.V3, cert_id), params=params).json()

    def update(self, cert_id, **kwargs):
        """Update the details of a client certificate.

        Args:
            cert_id: The certificate ID
            kwargs: The fields to update, named as they are in the API: *comments* and *customFields*

        Returns:
            A dictionary of the certificate's details
        """
        return self._client.put(self._version_url(self.V3, cert_id), data=kwargs).json()

    def enroll(self, **kwargs):
        """Enroll a client certificate request with Sectigo to generate a certificate.

        Args:
            kwargs: A dictionary of arguments to pass to the API.
            Allowed fields are:
                cert_type_name: The full cert type name
                    Note: the name must match names returned from the get_types() method
                csr: The Certificate Signing Request (CSR)
                email: The person's e-mail
                phone: The person's phone number
                secondary_emails: The person's secondary e-mail(s)
                first_name: The person's first name
                middle_name: The person's middle name
                last_name: The person's last name
                common_name: The person's common name.
                    If ommited, constructed from person's full name
                eppn: The person's EPPN
                upn: The person's UPN (User Principal Name)
                term: The length, in days, for the certificate to be issued
                org_id: The ID of the organization in which to enroll the certificate
                custom_fields: zero or more objects representing custom fields and their values
                    Note: each object must have a 'name' key and a 'value' key
                comments: A comment to store with the certificate; requires "v3"

        Returns:
            A dictionary containing the *id* and *backendCertId* of the new certificate. "v1" returns *orderNumber*
            instead of *id*
        """
        # Ignoring a misspelled argument would mean that the certificate is not what was asked for
        reject_unknown(kwargs, self._ENROLL_ARGS)

        # Retrieve all the arguments
        cert_type_name = kwargs.get("cert_type_name")
        csr = kwargs.get("csr")
        email = kwargs.get("email")
        phone = kwargs.get("phone")
        secondary_emails = kwargs.get("secondary_emails", None)
        first_name = kwargs.get("first_name")
        middle_name = kwargs.get("middle_name")
        last_name = kwargs.get("last_name")
        common_name = kwargs.get("common_name")
        term = kwargs.get("term")
        org_id = kwargs.get("org_id")
        custom_fields = kwargs.get("custom_fields", [])
        eppn = kwargs.get("eppn")
        upn = kwargs.get("upn")
        comments = kwargs.get("comments")
        self._require_v3(comments=comments)

        type_id = self._type_id(cert_type_name, term)
        self._validate_custom_fields(custom_fields)

        url = self._url("/enroll")
        data = {
            "orgId": org_id, "csr": csr.rstrip(), "certType": type_id, "term": term,
            "email": email, "phone": phone, "secondaryEmails": secondary_emails,
            "firstName": first_name, "middleName": middle_name, "lastName": last_name,
            "commonName": common_name, "eppn": eppn, "upn": upn,
        }
        if custom_fields:
            data['customFields'] = custom_fields
        if self._is_v3:
            data["comments"] = comments
            data = {key: value for key, value in data.items() if value is not None}
        result = self._client.post(url, data=data)

        return result.json()

    def collect(self, cert_id, cert_format=None):
        """Retrieve an existing client certificate from the API.

        This method will raise a PendingError exception if the certificate is still in a pending state.

        Args:
            cert_id: The Certificate ID given on enroll success
            cert_format: The format in which to retrieve the certificate. Allowed values: *self.valid_formats*. The
                default is "base64". Any other requires "v3"

        Returns:
            The string representing the certificate in the requested format, or bytes if the format is "bin"
        """
        self._check_cert_id(cert_id)
        self._require_v3(cert_format=cert_format)
        if not self._is_v3:
            return self._collect_from(self._url(f"/collect/{cert_id}"), cert_id)

        # "v3" does not have this request, and "v2" uses the same ID for it
        url = self._version_url("v2", "collect", cert_id)

        return self._collect_from(url, cert_id, cert_format, headers=self.FILE_HEADERS)

    def collect_by_backend_id(self, backend_cert_id, cert_format=None):
        """Retrieve an existing client certificate from the API. See *collect* for the details.

        Args:
            backend_cert_id: The *backendCertId* of the certificate
            cert_format: The format in which to retrieve the certificate. Allowed values: *self.valid_formats*

        Returns:
            The string representing the certificate in the requested format, or bytes if the format is "bin"
        """
        url = self._version_url("v2", "collect", "order", backend_cert_id)

        return self._collect_from(url, backend_cert_id, cert_format, headers=self.FILE_HEADERS)

    def _collect_from(self, url, cert_id, cert_format=None, headers=None):
        """Request a certificate from a URL.

        Args:
            url: The URL to use
            cert_id: The ID to use in error messages
            cert_format: The format in which to retrieve the certificate, or None for the default
            headers: A dictionary with any extra headers to add to the request

        Returns:
            The certificate as a string, or bytes if the format is "bin"
        """
        if cert_format is not None and cert_format not in self.valid_formats:
            raise ValueError(f"Invalid cert format {cert_format} provided")
        params = None if cert_format is None else {"format": cert_format}

        try:
            result = self._client.get(url, headers=headers, params=params)
        except HTTPError as exc:
            try:
                err_code = exc.response.json().get("code")
            except ValueError:
                # This is not from the API itself, but for example from a proxy
                raise exc from None
            if err_code == RevokedError.CODE:
                raise RevokedError(f"certificate {cert_id} in 'revoked' state") from exc
            if err_code == PendingError.CODE:
                raise PendingError(f"certificate {cert_id} still in 'pending' state") from exc
            raise exc

        # The certificate is ready for collection
        if cert_format == "bin":
            return result.content

        encoding = result.encoding or "ascii"
        return result.content.decode(encoding)

    def get_p12(self, cert_id, passphrase=None, encryption_type=None):
        """Download a client certificate and its private key as a PKCS#12 file.

        Args:
            cert_id: The certificate ID
            passphrase: The password to protect the file with
            encryption_type: The encryption to use, which must be one of *SMIME.ENCRYPTION_TYPES*

        Returns:
            The contents of the file as bytes
        """
        if encryption_type is not None and encryption_type not in self.ENCRYPTION_TYPES:
            types = ", ".join(self.ENCRYPTION_TYPES)
            raise ValueError(f"Invalid encryption type {encryption_type}.  Valid types are {types}.")

        data = {"passphrase": passphrase, "encryptionType": encryption_type}
        data = {key: value for key, value in data.items() if value is not None}
        url = self._version_url(self.V3, "keystore", cert_id)

        return self._client.post(url, headers=self.FILE_HEADERS, data=data).content

    @version_hack(service="smime", version="v2")
    def replace(self, **kwargs):
        """Replace a pre-existing client certificate.

        Note: Sectigo no longer documents this request for any version of the API.

        Args:
            kwargs: A dictionary of arguments to pass to the API.
            Allowed fields are:
                cert_id: The certificate ID
                csr: The Certificate Signing Request (CSR)
                reason: Reason for replacement (up to 512 characters), can be blank: "", but must exist.
                revoke: Revoke previous certificate if true. Default is True
        """
        reject_unknown(kwargs, self._REPLACE_ARGS)

        # Retrieve all the arguments
        cert_id = kwargs["cert_id"]
        csr = kwargs["csr"]
        reason = kwargs.get("reason")
        revoke = kwargs.get("revoke", True)

        url = self._url(f"/replace/order/{cert_id}")
        data = {"csr": csr, "reason": reason, "revoke": revoke}
        self._client.post(url, data=data)

        return {}

    @version_hack(service="smime", version="v2")
    def renew(self, order_num="", serial_num=""):
        """Renew a client certificate with the specified order or serial number.

        Args:
            order_num: The certificate order number
            serial_num: The certificate serial number
                You can provide either the order or serial number, not both.

        Returns:
            dict: A dictionary containing the new order number and cert ID
        """
        if order_num and serial_num:
            raise ValueError("Cannot provide both order number and serial number")

        if order_num:
            url = self._url(f"/renew/order/{order_num}")
        else:
            url = self._url(f"/renew/serial/{serial_num}")
        ret = self._client.post(url)

        return ret.json()

    def revoke(self, cert_id, reason="", reason_code=None):
        """Revoke a client certificate specified by the certificate ID.

        Args:
            cert_id: The certificate ID, which is the *id* returned by *enroll*. If using an older version than "v3",
                this is the *backendCertId* instead
            reason: The Reason for revocation.
                Reason can be up to 512 characters and cannot be blank (i.e. empty string)
            reason_code: The CRL reason code, which must be a key of *SMIME.REASON_CODES*; requires "v3"

        Returns:
            An empty dictionary on success
        """
        self._check_cert_id(cert_id)
        self._require_v3(reason_code=reason_code)

        url = self._url(f"/revoke/{cert_id}") if self._is_v3 else self._url(f"/revoke/order/{cert_id}")
        self._client.post(url, data=self._revoke_data(reason, reason_code))

        return {}

    def revoke_by_backend_id(self, backend_cert_id, reason, reason_code=None):
        """Revoke a client certificate specified by the ID that it has at the CA.

        Args:
            backend_cert_id: The *backendCertId* of the certificate
            reason: The reason for revocation, from 1 to 512 characters
            reason_code: The CRL reason code, which must be a key of *SMIME.REASON_CODES*

        Returns:
            An empty dictionary on success
        """
        url = self._version_url("v2", "revoke", "order", backend_cert_id)
        self._client.post(url, data=self._revoke_data(reason, reason_code))

        return {}

    def revoke_by_serial(self, serial_number, reason, reason_code=None):
        """Revoke a client certificate specified by the serial number.

        Args:
            serial_number: The serial number of the certificate
            reason: The reason for revocation, from 1 to 512 characters
            reason_code: The CRL reason code, which must be a key of *SMIME.REASON_CODES*

        Returns:
            An empty dictionary on success
        """
        url = self._version_url(self.V3, "revoke", "serial", serial_number)
        self._client.post(url, data=self._revoke_data(reason, reason_code))

        return {}

    def revoke_by_email(self, email, reason="", reason_code=None):
        """Revoke all client certificate related to an email.

        Args:
            email: The person email address
            reason: The Reason for revocation.
                Reason can be up to 512 characters and cannot be blank (i.e. empty string)
            reason_code: The CRL reason code, which must be a key of *SMIME.REASON_CODES*; requires "v3"

        Returns:
            An empty dictionary on success
        """
        if not email:
            raise ValueError("Argument 'email' can't be empty or None")
        self._require_v3(reason_code=reason_code)

        data = {"email": email, **self._revoke_data(reason, reason_code)}
        self._client.post(self._url("/revoke"), data=data)

        return {}
