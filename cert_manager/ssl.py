"""Define the cert_manager.certificates.ssl.SSL class."""

import logging

from ._certificates import Certificates
from ._helpers import reject_unknown

LOGGER = logging.getLogger(__name__)


class SSL(Certificates):
    """Query the Sectigo Cert Manager REST API for SSL data.

    Sectigo only documents "v3" of this API, which differs from "v1" and "v2" in more than its URL. An older version is
    only used by the methods that this library had before it supported "v3": *types*, *custom_fields*, *list*, *count*,
    *get*, *collect*, *enroll*, *replace*, *renew*, and *revoke*. All others always use "v3".
    """

    DCV_MODES = ("EMAIL", "CNAME", "HTTP", "HTTPS", "AUTO", "TXT", "PERSISTENT_TXT")

    # What *get_keystore_link* can return: only the private key, or the certificate as well
    KEYSTORE_FORMATS = ("key", "p12", "p12aes", "jks", "pem")

    _REPLACE_ARGS = ("cert_id", "csr", "common_name", "reason", "subject_alt_names", "dcv_mode", "dcv_email")

    # The arguments that *enroll_with_keygen* shares with *enroll*, and the API fields of the others
    _ENROLL_ARGS = (
        "cert_type_name", "term", "org_id", "subject_alt_names", "external_requester", "custom_fields", "comments",
        "dcv_mode", "dcv_email", "auto_renew_details",
    )
    _KEYGEN_FIELDS = {
        "common_name": "commonName",
        "algorithm": "algorithm",
        "key_param": "keyParam",
        "key_generation_method": "keyGenerationMethod",
        "passphrase": "passPhrase",
        "azure_key_vault": "azureKeyVault",
        "reuse_key": "reuseKey",
        "exportable_key": "exportableKey",
        "hsm_only": "hsmOnly",
        "sog_auto_install": "sogAutoInstall",
    }

    def __init__(self, client, api_version="v3"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v3"
        """
        super().__init__(client=client, endpoint="/ssl", api_version=api_version)

        if self._is_v3:
            self.valid_formats = [*self.valid_formats, "x509R"]

    def _dcv_data(self, dcv_mode, dcv_email):
        """Validate the DCV arguments and return the matching API fields."""
        if dcv_mode is not None and dcv_mode not in self.DCV_MODES:
            raise ValueError(f"Invalid DCV mode {dcv_mode}.  Valid modes are {', '.join(self.DCV_MODES)}.")

        data = {"dcvMode": dcv_mode, "dcvEmail": dcv_email}
        return {key: value for key, value in data.items() if value is not None}

    def _renew_data(self, csr, dcv_mode, dcv_email):
        """Validate the renewal arguments and return the matching API fields."""
        data = self._dcv_data(dcv_mode, dcv_email)
        if csr is not None:
            data["csr"] = csr

        return data

    def list(self, **kwargs):
        """Return a list of all certificates from Sectigo.

        Args:
            kwargs: A dictionary of arguments to pass to the API. The *size* argument sets how many certificates are
                requested at a time.
                For "v3", the first result is set by *page*, and the only other arguments are *sort* and *filter*,
                which is an expression such as "status=Issued" or a list of them. The available fields are at:
                https://scm.devx.sectigo.com/reference/get-ssl-certificates-list
                For older versions, the first result is set by *position*, and each field has an argument of its own.
                These are at: https://scm.devx.sectigo.com/reference/get-ssl-certificates-list-v2

        Returns:
            iter: An iterator object is returned to cycle through the certificates
        """
        return self._list(self._api_url, **kwargs)

    def get(self, cert_id, includes=None):
        """Retrieve a certificate corresponding to the given certificate ID.

        Args:
            cert_id: The Certificate ID given on enroll success
            includes: Comma-separated names of additional fields to return, such as "usage" for data about licensing;
                requires "v3"

        Returns:
            The certificate details returned by the API
        """
        self._require_v3(includes=includes)
        url = self._url(f"/{cert_id}")
        result = self._client.get(url, params=None if includes is None else {"includes": includes})

        return result.json()

    def _collect(self, cert_id, cert_format):
        """Request a certificate from the API. The format moved from the path to a parameter in "v3"."""
        if not self._is_v3:
            return super()._collect(cert_id, cert_format)

        url = self._url(f"/collect/{cert_id}")

        return self._client.get(url, headers=self.FILE_HEADERS, params={"format": cert_format})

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
        # Ignoring a misspelled argument could for example mean that the certificate is not valid for some of the names
        reject_unknown(kwargs, ["csr", *self._ENROLL_ARGS])
        self._require_v3(**{name: kwargs.get(name) for name in ("dcv_email", "auto_renew_details")})

        return super().enroll(**kwargs)

    def _enroll_data(self, **kwargs):
        """Validate the arguments to *enroll* and return the matching API fields."""
        if not self._is_v3:
            return super()._enroll_data(**kwargs)

        return self._enroll_data_v3(**kwargs)

    def _enroll_data_v3(self, **kwargs):
        """Validate the arguments to *enroll* and return the fields documented for "v3"."""
        data = {
            key: value for key, value in super()._enroll_data(**kwargs).items()
            if value is not None and key not in {"dcvMode", "numberServers", "serverType"}
        }
        data.update(self._dcv_data(kwargs.get("dcv_mode", "CNAME"), kwargs.get("dcv_email")))
        if kwargs.get("auto_renew_details") is not None:
            data["autoRenewDetails"] = kwargs["auto_renew_details"]

        return data

    def enroll_with_keygen(self, **kwargs):
        """Enroll a certificate with a private key that is generated by Sectigo's software, instead of with a CSR.

        Args:
            kwargs: The arguments accepted by *enroll*, except for *csr*, and:
                common_name: The common name of the certificate; this is required
                algorithm: The algorithm of the key, for example "RSA"
                key_param: The size of an RSA key (for example "2048"), or the name of the curve of an EC key.
                    Note: this only applies if *algorithm* is provided
                key_generation_method: Where to generate the key, which is "PK_AGENT" (the default),
                    "AZURE_KEY_VAULT", or "SOG_AUTO_INSTALL"
                passphrase: The password for the PKCS#12 file, from 8 to 64 characters; only for "PK_AGENT"
                azure_key_vault: A dictionary with the keys "azureAccountId" and "vaultKey"; required for
                    "AZURE_KEY_VAULT"
                reuse_key: Boolean on whether to use the key that already exists; only for "AZURE_KEY_VAULT"
                exportable_key: Boolean on whether the key can be exported; only for "AZURE_KEY_VAULT"
                hsm_only: Boolean on whether to generate the key on an HSM; only for "AZURE_KEY_VAULT"
                sog_auto_install: A dictionary with the keys "keystoreId", "items", "schedule", and "autoRestart",
                    of which the first two are required; required for "SOG_AUTO_INSTALL". See
                    https://scm.devx.sectigo.com/reference/enroll-ssl-certificate-with-keygen

        Returns:
            A dictionary containing the *sslId* and *renewId* of the new certificate
        """
        # Ignoring a misspelled argument could for example mean that the key is not generated on an HSM
        reject_unknown(kwargs, [*self._ENROLL_ARGS, *self._KEYGEN_FIELDS])

        data = self._enroll_data_v3(csr="", **kwargs)
        del data["csr"]
        data.update({
            field: kwargs[arg] for arg, field in self._KEYGEN_FIELDS.items() if kwargs.get(arg) is not None
        })
        result = self._client.post(self._version_url(self.V3, "enroll-keygen"), data=data)

        return result.json()

    def get_keystore_link(self, cert_id, key_format, passphrase=None):
        """Request a link to download the private key of a certificate from the Private Key Agent.

        Args:
            cert_id: The certificate ID
            key_format: The format of the download, which must be one of *SSL.KEYSTORE_FORMATS*. All of them include the
                certificate except for "key"
            passphrase: The password to protect the download with, up to 32 characters

        Returns:
            A dictionary containing the *link*
        """
        if key_format not in self.KEYSTORE_FORMATS:
            formats = ", ".join(self.KEYSTORE_FORMATS)
            raise ValueError(f"Invalid keystore format {key_format}.  Valid formats are {formats}.")

        data = {} if passphrase is None else {"passphrase": passphrase}
        result = self._client.post(self._version_url(self.V3, "keystore", cert_id, key_format), data=data)

        return result.json()

    def replace(self, **kwargs):
        """Replace a pre-existing certificate.

        Args:
            kwargs: The arguments accepted by Certificates.replace, and *dcv_mode* and *dcv_email* if using "v3".
                Note: *reason* cannot be blank if using "v3"

        Returns:
            An empty dictionary on success
        """
        reject_unknown(kwargs, self._REPLACE_ARGS)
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

        data = self._renew_data(csr, dcv_mode, dcv_email) if self._is_v3 else ""
        url = self._url(f"/renewById/{cert_id}")
        result = self._client.post(url, data=data)
        if result.text:
            return result.json()
        return {}

    def renew_by_renew_id(self, renew_id, csr=None, dcv_mode=None, dcv_email=None):
        """Renew the certificate specified by the renew ID.

        Args:
            renew_id: The *renewId* returned by *enroll*
            csr: A new Certificate Signing Request
            dcv_mode: The DCV method to use
            dcv_email: The address to use if *dcv_mode* is "EMAIL"

        Returns:
            An empty dictionary on success. Use *renew* if you need the ID of the new certificate
        """
        data = self._renew_data(csr, dcv_mode, dcv_email)
        self._client.post(self._version_url(self.V3, "renew", renew_id), data=data)

        return {}

    def mark_renewed(self, cert_id, new_cert_id=None, order_number=None):
        """Record in SCM that a certificate is renewed. Use *renew* to have the CA issue a new one.

        Args:
            cert_id: The ID of the certificate that is renewed
            new_cert_id: The ID of the certificate that replaces it
            order_number: The order number of the certificate that replaces it

        Returns:
            An empty dictionary on success
        """
        data = {}
        if new_cert_id is not None:
            data["id"] = new_cert_id
        if order_number is not None:
            # The API returns this as a number, but only accepts a string
            data["orderNumber"] = str(order_number)
        self._client.post(self._version_url(self.V3, "renew", "manual", cert_id), data=data)

        return {}

    def get_renewal_history(self, cert_id):
        """Return the certificates that a certificate was renewed from and to.

        Args:
            cert_id: The certificate ID

        Returns:
            A dictionary containing:
                parentChain: A list of the earlier certificates
                currentCert: The requested certificate
                children: A list of the certificates that renewed it
        """
        return self._client.get(self._version_url(self.V3, cert_id, "renew-tree-history")).json()

    def get_dcv(self, cert_id):
        """Return the state of Domain Control Validation for a certificate, and what is needed to complete it.

        Args:
            cert_id: The certificate ID

        Returns:
            A list of dictionaries, each of which contains *dcvLog* and *instructions*
        """
        return self._client.get(self._version_url(self.V3, cert_id, "dcv")).json()

    def recheck_dcv(self, cert_id):
        """Request that Domain Control Validation for a certificate is checked again.

        Args:
            cert_id: The certificate ID

        Returns:
            An empty dictionary on success. Use *get_dcv* for the result, as the check is not finished yet
        """
        self._client.post(self._version_url(self.V3, cert_id, "dcv", "recheck"))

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
        url = self._version_url(self.V3, "revoke", "serial", serial_number)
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
        self._client.post(self._version_url(self.V3, "approve", cert_id), data={"message": message})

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
        self._client.post(self._version_url(self.V3, "decline", cert_id), data={"message": message})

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
        result = self._client.put(self._version_url(self.V3), data={**kwargs, "sslId": cert_id})

        return result.json()

    def count(self, **kwargs) -> int:
        """Retrieve the number of certifictes.

        Args:
            kwargs: A dictionary of arguments to pass to the API, which are the same as for *list*

        Returns:
            The number of certificates
        """
        self._check_list_params(kwargs)
        if self._is_paged:
            return self._count_by_page(self._api_url, **kwargs)

        result = self._client.head(self._api_url, params=kwargs)

        return int(result.headers['X-Total-Count'])
