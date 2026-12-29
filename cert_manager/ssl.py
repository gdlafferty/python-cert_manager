"""Define the cert_manager.certificates.ssl.SSL class."""

import logging
from urllib.parse import quote

from ._certificates import Certificates
from ._helpers import paginate

LOGGER = logging.getLogger(__name__)


class SSL(Certificates):
    """Query the Sectigo Cert Manager REST API for SSL data.

    Sectigo currently documents "v3" of this API, which differs from "v1" and "v2" in more than its URL. Set
    *api_version* to "v3" to use it for every method. The *approve*, *decline*, *revoke_by_serial*, and *update*
    methods are only documented for "v3", so they always use it.
    """

    V3 = "v3"
    MAX_PAGE_SIZE = 200
    MAX_MESSAGE_LEN = 512

    DCV_MODES = ("EMAIL", "CNAME", "HTTP", "HTTPS", "AUTO", "TXT", "PERSISTENT_TXT")

    # The CRL reason codes that Sectigo accepts, as named by RFC 5280
    REASON_CODES = {
        "0": "unspecified",
        "1": "keyCompromise",
        "3": "affiliationChanged",
        "4": "superseded",
        "5": "cessationOfOperation",
    }

    def __init__(self, client, api_version="v1"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v1"
        """
        super().__init__(client=client, endpoint="/ssl", api_version=api_version)

        if self._is_v3:
            self.valid_formats = [*self.valid_formats, "x509R"]

    @property
    def _is_v3(self):
        """Return True if this object was created for version 3 of the API."""
        return self._api_version == self.V3

    def _v3_url(self, *args):
        """Build a version 3 URL regardless of the version this object was created for."""
        base = self.create_api_url(self._client.base_url, "/ssl", self.V3)
        return "/".join([base, *args])

    def _require_v3(self, **kwargs):
        """Raise a ValueError if an argument was provided that only version 3 of the API is known to accept.

        An older version might ignore the argument without an error, for example revoking a certificate without
        recording that its key was compromised.
        """
        used = [name for name, value in kwargs.items() if value is not None]
        if used and not self._is_v3:
            raise ValueError(f"{', '.join(used)} requires SSL(client, api_version='v3')")

    def _check_message(self, name, message):
        """Raise a ValueError if a message is blank or too long for the API."""
        if not message or len(message) > self.MAX_MESSAGE_LEN:
            raise ValueError(f"Sectigo limit: {name} must be between 1 and {self.MAX_MESSAGE_LEN} characters")

    def _dcv_data(self, dcv_mode, dcv_email):
        """Validate the DCV arguments and return the matching API fields."""
        if dcv_mode is not None and dcv_mode not in self.DCV_MODES:
            raise ValueError(f"Invalid DCV mode {dcv_mode}.  Valid modes are {', '.join(self.DCV_MODES)}.")

        data = {"dcvMode": dcv_mode, "dcvEmail": dcv_email}
        return {key: value for key, value in data.items() if value is not None}

    def _revoke_data(self, reason, reason_code):
        """Validate the revocation arguments and return the matching API fields."""
        self._check_message("reason", reason)

        data = {"reason": reason}
        if reason_code is not None:
            if str(reason_code) not in self.REASON_CODES:
                codes = ", ".join(f"{code} ({name})" for code, name in self.REASON_CODES.items())
                raise ValueError(f"Invalid reason code {reason_code}.  Valid codes are {codes}.")
            data["reasonCode"] = str(reason_code)

        return data

    def list(self, **kwargs):
        """Return a list of all certificates from Sectigo.

        The available filters can be found at:
        https://scm.devx.sectigo.com/reference/get-ssl-certificates-list

        Args:
            kwargs: A dictionary of arguments to pass to the API. The *size* argument sets how many certificates are
                requested at a time. The first result is set by *page* for "v3", and by *position* for older versions.

        Returns:
            iter: An iterator object is returned to cycle through the certificates
        """
        if not self._is_v3:
            return self._list_by_position(**kwargs)

        # Check these here rather than in the generator, which would not raise until the first result is requested
        if "position" in kwargs:
            raise ValueError("Version v3 of the API uses 'page' (starting at 0) instead of 'position'")
        size = kwargs.pop("size", self.MAX_PAGE_SIZE)
        if not 1 <= size <= self.MAX_PAGE_SIZE:
            raise ValueError(f"Sectigo limit: size must be between 1 and {self.MAX_PAGE_SIZE}")

        return self._list_by_page(size=size, page=kwargs.pop("page", 0), **kwargs)

    @paginate
    def _list_by_position(self, **kwargs):
        """Return one set of results, starting at *position*."""
        return self._client.get(self._api_url, params=kwargs).json()

    def _list_by_page(self, size, page, **kwargs):
        """Yield every result, starting at *page*."""
        while True:
            certs = self._client.get(self._api_url, params={**kwargs, "size": size, "page": page}).json()
            yield from certs
            if len(certs) < size:
                return
            page += 1

    def get(self, cert_id):
        """Retrieve a certificate corresponding to the given certificate ID.

        Args:
            cert_id: The Certificate ID given on enroll success

        Returns:
            The certificate details returned by the API
        """
        url = self._url(f"/{cert_id}")
        result = self._client.get(url)

        return result.json()

    def _collect(self, cert_id, cert_format):
        """Request a certificate from the API. The format moved from the path to a parameter in "v3"."""
        if not self._is_v3:
            return super()._collect(cert_id, cert_format)

        return self._client.get(self._url(f"/collect/{cert_id}"), params={"format": cert_format})

    def enroll(self, **kwargs):
        """Enroll a certificate request with Sectigo to generate a certificate.

        Args:
            kwargs: The arguments accepted by Certificates.enroll, and the following if using "v3":
                dcv_mode: Also accepts "AUTO", "TXT", and "PERSISTENT_TXT"
                dcv_email: The address to use if *dcv_mode* is "EMAIL"
                auto_renew_details: A dictionary with any of the keys "state", "daysBeforeExpiration", and
                    "generatePrivateKey"

        Returns:
            A dictionary containing the *sslId* and *renewId* of the new certificate
        """
        self._require_v3(**{name: kwargs.get(name) for name in ("dcv_email", "auto_renew_details")})

        return super().enroll(**kwargs)

    def _prepare_enroll(self, data, **kwargs):
        """Convert the enrollment data to the fields documented for "v3"."""
        if not self._is_v3:
            return data

        data = {
            key: value for key, value in data.items()
            if value is not None and key not in {"dcvMode", "numberServers", "serverType"}
        }
        data.update(self._dcv_data(kwargs.get("dcv_mode", "CNAME"), kwargs.get("dcv_email")))
        if kwargs.get("auto_renew_details") is not None:
            data["autoRenewDetails"] = kwargs["auto_renew_details"]

        return data

    def replace(self, **kwargs):
        """Replace a pre-existing certificate.

        Args:
            kwargs: The arguments accepted by Certificates.replace, and *dcv_mode* and *dcv_email* if using "v3".
                Note: *reason* cannot be blank if using "v3"

        Returns:
            An empty dictionary on success
        """
        dcv_mode, dcv_email = kwargs.pop("dcv_mode", None), kwargs.pop("dcv_email", None)
        self._require_v3(dcv_mode=dcv_mode, dcv_email=dcv_email)
        if not self._is_v3:
            return super().replace(**kwargs)

        self._check_message("reason", kwargs.get("reason"))
        sans = kwargs.get("subject_alt_names")
        if isinstance(sans, str):
            sans = [san.strip() for san in sans.split(",")]

        data = {
            "csr": kwargs["csr"], "reason": kwargs["reason"], "commonName": kwargs.get("common_name"),
            "subjectAlternativeNames": sans, **self._dcv_data(dcv_mode, dcv_email),
        }
        data = {key: value for key, value in data.items() if value is not None}
        self._client.post(self._url(f"/replace/{kwargs['cert_id']}"), data=data)

        return {}

    def renew(self, cert_id, csr=None, dcv_mode=None, dcv_email=None):
        """Renew the certificate specified by the certificate ID.

        Args:
            cert_id: The certificate ID
            csr: A new Certificate Signing Request; requires "v3"
            dcv_mode: The DCV method to use; requires "v3"
            dcv_email: The address to use if *dcv_mode* is "EMAIL"; requires "v3"

        Returns:
            dict: The renewal result. For "v3" this contains the *sslId* of the new certificate
        """
        self._require_v3(csr=csr, dcv_mode=dcv_mode, dcv_email=dcv_email)

        data = ""
        if self._is_v3:
            data = self._dcv_data(dcv_mode, dcv_email)
            if csr is not None:
                data["csr"] = csr

        url = self._url(f"/renewById/{cert_id}")
        result = self._client.post(url, data=data)
        if result.text:
            return result.json()
        return {}

    def revoke(self, cert_id, reason="", reason_code=None):
        """Revoke the certificate specified by the certificate ID.

        Args:
            cert_id: The certificate ID
            reason: The reason for revocation, from 1 to 512 characters
            reason_code: The CRL reason code, which must be a key of *SSL.REASON_CODES*; requires "v3"

        Returns:
            An empty dictionary on success
        """
        self._require_v3(reason_code=reason_code)
        self._client.post(self._url(f"/revoke/{cert_id}"), data=self._revoke_data(reason, reason_code))

        return {}

    def revoke_by_serial(self, serial_number, reason, reason_code=None):
        """Revoke the certificate specified by the serial number.

        Args:
            serial_number: The serial number of the certificate
            reason: The reason for revocation, from 1 to 512 characters
            reason_code: The CRL reason code, which must be a key of *SSL.REASON_CODES*

        Returns:
            An empty dictionary on success
        """
        url = self._v3_url("revoke", "serial", quote(serial_number, safe=""))
        self._client.post(url, data=self._revoke_data(reason, reason_code))

        return {}

    def approve(self, cert_id, message):
        """Approve a requested certificate.

        Args:
            cert_id: The certificate ID
            message: A message to store with the approval, from 1 to 512 characters

        Returns:
            An empty dictionary on success
        """
        self._check_message("message", message)
        self._client.post(self._v3_url("approve", str(cert_id)), data={"message": message})

        return {}

    def decline(self, cert_id, message):
        """Decline a requested certificate.

        Args:
            cert_id: The certificate ID
            message: A message to store with the refusal, from 1 to 512 characters

        Returns:
            An empty dictionary on success
        """
        self._check_message("message", message)
        self._client.post(self._v3_url("decline", str(cert_id)), data={"message": message})

        return {}

    def update(self, cert_id, **kwargs):
        """Update the details of a certificate.

        Note: Sectigo does not document whether fields that are left out keep their current value.

        Args:
            cert_id: The certificate ID
            kwargs: The fields to update, named as they are in the API (for example *externalRequester*). See
                https://scm.devx.sectigo.com/reference/update-ssl-certificate-details

        Returns:
            The certificate details returned by the API
        """
        result = self._client.put(self._v3_url(), data={**kwargs, "sslId": cert_id})

        return result.json()

    def count(self, **kwargs) -> int:
        """Retrieve the number of certifictes.

        Args:
            kwargs: A dictionary of arguments to pass to the API

        Returns:
            The number of certificates
        """
        if self._is_v3:
            # Only GET is documented for "v3", so ask for as little as possible
            result = self._client.get(self._api_url, params={**kwargs, "size": 1})
        else:
            result = self._client.head(self._api_url, params=kwargs)

        return int(result.headers['X-Total-Count'])
