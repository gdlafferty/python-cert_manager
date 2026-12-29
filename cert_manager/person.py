"""Define the cert_manager.person.Person class."""

import base64
import logging
from urllib.parse import quote

from ._endpoint import Endpoint
from ._helpers import reject_unknown

LOGGER = logging.getLogger(__name__)


class Person(Endpoint):
    """Query the Sectigo Cert Manager REST API for Person data.

    Sectigo documents "v3" of this API, except for invitations, for which it is "v2". An older version is only used by
    *list*, *find*, *get*, *create*, *update*, and *delete*. All others always use the documented version.
    """

    PAGED_VERSION = "v3"
    INVITATION_VERSION = "v2"

    # The arguments that describe a person, and the names that these have in the API
    _FIELDS = {
        "first_name": "firstName",
        "middle_name": "middleName",
        "last_name": "lastName",
        "email": "email",
        "validation_type": "validationType",
        "org_id": "organizationId",
        "phone": "phone",
        "common_name": "commonName",
        "secondary_emails": "secondaryEmails",
        "eppn": "eppn",
        "upn": "upn",
    }

    def __init__(self, client, api_version="v3"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v3"
        """
        super().__init__(client=client, endpoint="/person", api_version=api_version)

    def list(self, **kwargs):
        """Return a list of people in sectigo.

        Args:
            kwargs: A dictionary of arguments to pass to the API. The *size* argument sets how many people are requested
                at a time, and *page* sets which of these to start with. The only other arguments are *sort* and
                *filter*, which is an expression such as "commonName?smith" or a list of them. The available fields
                are at: https://scm.devx.sectigo.com/reference/list-persons
                For older versions, the first result is set by *position*, and each field has an argument of its own

        Returns:
            iter: An iterator object is returned to cycle through the people
        """
        return self._list(self._api_url, **kwargs)

    def find(self, email):
        """Return the ID of the person with the given email from the Sectigo API.

        Args:
            email: The email address for which we are searching

        Returns:
            dict: A dictionary containing the *personId*
        """
        quoted_email = quote(email)

        url = self._url(f"/id/byEmail/{quoted_email}")

        result = self._client.get(url)

        return result.json()

    def get(self, person_id):
        """Returns the details of a person.

        Args:
            person_id: The person's ID

        Returns:
            dict: A dictionary of the person's details
        """
        url = self._url(str(person_id))
        result = self._client.get(url)
        return result.json()

    def _person_data(self, **kwargs):
        """Validate the details of a person and return the matching API fields."""
        # An argument with another name was ignored before, so for example a middle name could be missing unnoticed
        reject_unknown(kwargs, self._FIELDS)
        data = {field: kwargs.get(arg) for arg, field in self._FIELDS.items()}
        if not self._is_paged:
            return data

        # "v1" constructs this if it is missing, but this version requires it
        if data["commonName"] is None:
            names = [data["firstName"], data["middleName"], data["lastName"]]
            data["commonName"] = " ".join(name for name in names if name) or None

        return {field: value for field, value in data.items() if value is not None}

    def create(self, **kwargs) -> dict:
        """Create a person.

        Args:
            kwargs: A dictionary of arguments to pass to the API.
            Allowed fields are:
                first_name: The person's first name
                middle_name: The person's middle name
                last_name: The person's last name
                email: The person's e-mail
                validation_type: Person's validation type. Values: [STANDARD, HIGH]
                org_id: The ID of the organization in which to enroll the certificate
                phone: The person's phone number
                common_name: The person's common name. If ommited, constructed from person's full name
                    Note: "v2" requires this
                secondary_emails: The person's secondary e-mail(s)
                eppn: The person's EPPN
                upn: The person's UPN (User Principal Name)

        Returns:
            dict: A dict containing the 'personId' of the created person
        """
        result = self._client.post(self.api_url, data=self._person_data(**kwargs))
        # Sectigo api returns the created person's location in a header
        created_id = result.headers.get("Location").split("/")[-1]

        # Use personId to be consistent with the API return of the 'find' method
        return {"personId": created_id}

    def update(self, **kwargs) -> None:
        """Update a person.

        Args:
            kwargs: A dictionary of arguments to pass to the API.
            Allowed fields are:
                person_id: The person's ID
                first_name: The person's first name
                middle_name: The person's middle name
                last_name: The person's last name
                email: The person's e-mail
                validation_type: Person's validation type. Values: [STANDARD, HIGH]
                org_id: The ID of the organization in which to enroll the certificate
                phone: The person's phone number
                common_name: The person's common name. If ommited, constructed from person's full name
                    Note: "v2" requires this
                secondary_emails: The person's secondary e-mail(s)
                eppn: The person's EPPN
                upn: The person's UPN (User Principal Name)
        """
        person_id = kwargs.pop("person_id", None)
        self._client.put(self._url(str(person_id)), data=self._person_data(**kwargs))

    def delete(self, **kwargs):
        """Delete a person.

        Args:
            kwargs: A dictionary of arguments to pass to the API.
            Allowed fields are:
                person_id: The person's ID
        """
        person_id = kwargs.get("person_id")
        self._client.delete(self._url(str(person_id)))

    def import_key(self, person_id, p12, password=None, custom_fields=None):
        """Store the private key of a client certificate that was not issued through SCM.

        Args:
            person_id: The ID of the person that the certificate is for
            p12: The contents of a PKCS#12 file that contains the certificate and its private key. If this is a string
                instead of bytes, it has to be encoded as Base64 already
            password: The password of the PKCS#12 file
            custom_fields: A list of dictionaries containing the *name* and *value* of a custom field

        Returns:
            A dictionary containing the *id* of the certificate, which the methods of *SMIME* use as *cert_id*
        """
        if not isinstance(p12, str):
            p12 = base64.b64encode(p12).decode("ascii")

        data = {"p12": p12, "password": password, "customFields": custom_fields}
        data = {key: value for key, value in data.items() if value is not None}
        url = self._version_url(self.PAGED_VERSION, person_id, "import-key")

        return self._client.post(url, data=data).json()

    def list_invitation_endpoints(self, person_id):
        """Return a list of the enrollment forms that a person can be invited to.

        Args:
            person_id: The person's ID

        Returns:
            A list of dictionaries containing the *id*, *name*, and *url* of each form
        """
        return self._client.get(self._version_url(self.INVITATION_VERSION, person_id, "invitation", "endpoint")).json()

    def list_invitation_accounts(self, person_id, endpoint_id):
        """Return a list of the accounts of an enrollment form that a person can be invited to.

        Args:
            person_id: The person's ID
            endpoint_id: The *id* that *list_invitation_endpoints* returned for the form

        Returns:
            A list of dictionaries containing the *id*, *name*, and *profiles* of each account
        """
        url = self._version_url(
            self.INVITATION_VERSION, person_id, "invitation", "endpoint", endpoint_id, "account"
        )

        return self._client.get(url).json()

    def send_invitation(self, person_id, account_id=None) -> None:
        """Send a message to a person with a link to an enrollment form.

        Args:
            person_id: The person's ID
            account_id: The *id* that *list_invitation_accounts* returned for the account to use
        """
        url = self._version_url(self.INVITATION_VERSION, person_id, "invitation", "send")
        self._client.post(url, data={} if account_id is None else {"accountId": account_id})
