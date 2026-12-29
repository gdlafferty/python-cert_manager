"""Define the cert_manager.admin.Admin class."""

import logging

from ._endpoint import Endpoint
from ._helpers import CreationResponseError

LOGGER = logging.getLogger(__name__)


class AdminCreationResponseError(CreationResponseError):
    """An error (other than HTTPError) occurred while processing Admin Creation API response."""


class Admin(Endpoint):
    """Query the Sectigo Cert Manager REST API for Admin data.

    Sectigo documents "v2" of this API for *all*, *find*, *create*, *get*, *update*, and *delete*, and only "v1" for all
    others. These always use that version, whichever one is provided.
    """

    PAGED_VERSION = "v2"

    def __init__(self, client, api_version="v2"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v2"
        """
        super().__init__(client=client, endpoint="/admin", api_version=api_version)

        self._admins = None
        self.all()

    def all(self, force=False):
        """Return a list of admins from Sectigo.

        Args:
            force: If set to True, force refreshing the data from the API

        Returns:
            A list of dictionaries representing the admins
        """
        if (self._admins) and (not force):
            return self._admins

        self._admins = self._find(self._api_url)

        return self._admins

    def find(self, **kwargs):
        """Return a list of admins matching the given parameters from Sectigo.

        Args:
            kwargs: Any of page, size, sort, and filter, which is an expression such as "role=RAO_SSL" or a list of
                them. See https://scm.devx.sectigo.com/reference/list-admin-users
                "v1" has position instead of page, and a parameter for each field instead of filter

        Returns:
            A list of dictionaries representing the admins that match the given parameters
        """
        return self._find(self._api_url, **kwargs)

    def create(self, login, email, forename, surname, password, credentials, **kwargs):  # noqa: PLR0913,PLR0917
        """Create a new administrator.

        Formating for "Credentials" can be found in the Sectigo API Documentation.
        Additional request fields are documented in Sectigo API Documentation
        https://sectigo.com/faqs/detail/Sectigo-Certificate-Manager-SCM-REST-API/kA01N000000XDkE

        Other parameters that may be useful are privileges, identityProviderId, and idpPersonId

        Args:
            login: Login name of admin to create
            email: Email of admin to create
            forename: Fore/First name of admin
            surname: Sur/Last name of admin
            password: Password for the admin
            credentials: List of Credentials to apply to admin
            kwargs: Additional fields that will be passed to the API

        Returns:
            A dictionary containing the id of the created admin
        """
        data = {
            "login": login,
            "email": email,
            "forename": forename,
            "surname": surname,
            "password": password,
            "credentials": credentials,
        }

        for key, value in kwargs.items():
            data[key] = value

        with self._explain_errors():
            result = self._client.post(self._api_url, data=data)

        return self._created_id(result, AdminCreationResponseError)

    def get(self, admin_id):
        """Return a dictionary of admin information.

        Args:
            admin_id: The ID of the admin to query

        Returns:
            A dictionary representing the admin information
        """
        url = self._url(str(admin_id))
        result = self._client.get(url)

        return result.json()

    def get_idps(self):
        """Return a list of IDPs.

        Returns:
            A list of dictionaries representing the IDPs
        """
        url = self._version_url("v1", "idp")
        result = self._client.get(url)

        return result.json()

    def get_roles(self, for_edit=None):
        """Return a list of the roles that you can assign to other admins.

        Args:
            for_edit: Boolean on whether to return the roles for editing another admin

        Returns:
            A list of names, such as "RAO_SSL"
        """
        params = None if for_edit is None else {"isForEdit": str(bool(for_edit)).lower()}

        return self._client.get(self._version_url("v1", "roles"), params=params).json()

    def get_privileges(self, roles):
        """Return a list of the privileges that you can assign to other admins.

        Args:
            roles: The role that the other admin has, or a list of them. See *get_roles*

        Returns:
            A list of dictionaries containing the *name* and *description* of each privilege
        """
        return self._client.get(self._version_url("v1", "privileges"), params={"role": roles}).json()

    def get_password_state(self):
        """Return the state of your own password. This is available for Standard and API admins.

        Returns:
            A dictionary containing the *state* and *expirationDate* of the password
        """
        return self._client.get(self._version_url("v1", "password")).json()

    def change_password(self, new_password, current_password=None):
        """Change your own password. This is available for Standard and API admins.

        If the client uses a password, it will use the new one from now on.

        Args:
            new_password: The new password, which has to comply with the password policy
            current_password: The current password. This is only needed if the client does not use a password itself

        Returns:
            Boolean indicating update success or failure
        """
        uses_password = "password" in self._client.headers
        if current_password is None and not uses_password:
            raise ValueError("Argument 'current_password' is required, because this client does not use a password")

        headers = None if current_password is None else {"password": current_password}
        with self._explain_errors():
            result = self._client.post(
                self._version_url("v1", "changepassword"), headers=headers, data={"newPassword": new_password}
            )
        if uses_password:
            self._client.set_password(new_password)

        return result.ok

    def send_email_confirmation(self, admin_id):
        """Send a message with a code for *confirm_email* to the address of an admin.

        Args:
            admin_id: The ID of the admin

        Returns:
            Boolean indicating success or failure
        """
        with self._explain_errors():
            result = self._client.post(self._version_url("v1", admin_id, "send-email-confirmation"))

        return result.ok

    def confirm_email(self, admin_id, code):
        """Confirm the address of an admin.

        Args:
            admin_id: The ID of the admin
            code: The code of 6 digits that *send_email_confirmation* sent, as a string

        Returns:
            Boolean indicating success or failure
        """
        with self._explain_errors():
            result = self._client.post(self._version_url("v1", admin_id, "confirm-email"), data={"code": code})

        return result.ok

    def unlink_from_template(self, admin_id):
        """Stop managing an IdP admin through an IdP template.

        Args:
            admin_id: The ID of the admin

        Returns:
            Boolean indicating success or failure
        """
        with self._explain_errors():
            result = self._client.put(self._version_url("v1", admin_id, "unlink"))

        return result.ok

    def delete(self, admin_id, replacing_requester_id=None):
        """Delete an admin.

        Args:
            admin_id: The ID of the admin to delete
            replacing_requester_id: The ID of the admin who becomes the requester of the certificates that the deleted
                one requested; requires "v2". If this is not provided, the requester does not change

        Returns:
            Boolean indicating deletion success or failure
        """
        params = None
        if replacing_requester_id is not None:
            if not self._is_paged:
                raise ValueError(f"replacing_requester_id requires Admin(client, api_version='{self.PAGED_VERSION}')")
            params = {"replacingRequesterId": replacing_requester_id}
        url = self._url(str(admin_id))
        result = self._client.delete(url, params=params)

        return result.ok

    def update(self, admin_id, **kwargs):
        """Update an admin.

        Args:
            admin_id: The ID of the admin to update
            kwargs: A dictionary of properties to update

        Returns:
            Boolean indicating update success or failure
        """
        data = {}
        for key, value in kwargs.items():
            data[key] = value
        url = self._url(str(admin_id))

        with self._explain_errors():
            result = self._client.put(url, data=data)

        return result.ok
