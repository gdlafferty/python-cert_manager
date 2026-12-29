"""Define the cert_manager.organization.Organization and cert_manager.organization.OrganizationValidation classes."""

import logging

from ._endpoint import Endpoint

LOGGER = logging.getLogger(__name__)


class Organization(Endpoint):
    """Query the Sectigo Cert Manager REST API for Organization data."""

    def __init__(self, client, api_version="v1"):
        """Initialize the class.

        Note: The *all* method will be run on object instantiation to fetch all organizations

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v1"
        """
        super().__init__(client=client, endpoint="/organization", api_version=api_version)

        self._orgs = None
        self.all()

    def all(self, force=False):
        """Return a list of organizations from Sectigo.

        Args:
            force: If set to True, force refreshing the data from the API

        Returns:
            list: A list of dictionaries representing the organizations
        """
        if (self._orgs) and (not force):
            return self._orgs

        result = self._client.get(self._api_url)

        self._orgs = result.json()

        return self._orgs

    def find(self, org_name=None, dept_name=None):
        """Return a dictionary of organization information.

        If only an *org_name* is provided, a dictionary representing the organization will be returned if found.

        If only a *dept_name* is provided, all organizations will be searched for that department name, and a
        dictionary representing the department will be returned if found.

        If *both* parameters are provided, the organization specified will be search, and a dictionary representing
        the department will be returned if found.

        If *neither* parameter is provided, all organizations will be returned (i.e. an alias for *all*)

        Args:
            org_name: The name of the organization for which to search
            dept_name: The name of the department for which to search

        Returns:
            list: A list of dictionaries representing the organization or department
        """
        ret = {}

        # Use .all to get the data in case it still needs to be fetched
        result = self.all()

        # If we don't search for something, just return everything
        if (not org_name) and (not dept_name):
            return result

        # Start out with everything
        org_data = result
        if org_name:
            # If we are searching for an org name, start out with nothing
            org_data = []
            for res in result:
                # Only add to the org data if we find the org we were looking for
                if res["name"] == org_name:
                    org_data.append(res)

        ret = org_data
        if dept_name:
            ret = []
            # Go through all the remaining orgs
            for org in org_data:
                # If there's no department field, we can't check departments, so move on
                if "departments" not in org:
                    continue

                # Search through all departments for the provided department name
                for dept in org["departments"]:
                    if dept["name"] == dept_name:
                        ret.append(dept)

        return ret

    def find_by_role(self, role):
        """Return a list of the organizations that are delegated to a role.

        Args:
            role: The role of an admin, such as "RAO_SSL". *Admin.get_roles* returns these

        Returns:
            list: A list of dictionaries representing the organizations
        """
        return self._client.get(self._url("managed-by", role)).json()

    def find_by_cert_type(self, cert_type):
        """Return a list of the organizations that can use a type of certificate.

        Args:
            cert_type: The type of certificate, allowed values are "SSL", "Client", "Device", and "CodeSign"

        Returns:
            list: A list of dictionaries representing the organizations
        """
        return self._client.get(self._url("report-type", cert_type)).json()

    def get(self, org_id):
        """Return a dictionary of organization information.

        Args:
            org_id: The ID of the organization or department to query

        Returns:
            A dictionary representing the organization, with more details than *all* and *find* return
        """
        return self._client.get(self._url(str(org_id))).json()

    def create(self, name, address1, country, client_certificate, **kwargs):
        """Create an organization or department.

        Args:
            name: The name of the organization or department
            address1: The first line of the address
            country: The ISO 3166-1 code of the country, which has 2 letters
            client_certificate: A dictionary of who can recover the private keys of client certificates. Its keys are
                *allowKeyRecoveryByMasterAdmins*, *allowKeyRecoveryByOrgAdmins*, and
                *allowKeyRecoveryByDepartmentAdmins*, and its values are booleans
            kwargs: Additional fields that will be passed to the API. Use *parentOrgName* to create a department. See
                https://scm.devx.sectigo.com/reference/create-organization

        Returns:
            A dictionary containing the ID of the new organization
        """
        data = {
            "name": name, "address1": address1, "country": country, "clientCertificate": client_certificate, **kwargs,
        }
        with self._explain_errors():
            result = self._client.post(self._api_url, data=data)
        self._orgs = None

        return self._created_id(result)

    def update(self, org_id, **kwargs):
        """Update an organization or department.

        Args:
            org_id: The ID of the organization or department to update
            kwargs: The fields to update, named as they are in the API. See
                https://scm.devx.sectigo.com/reference/update-organization

        Returns:
            A dictionary representing the updated organization
        """
        with self._explain_errors():
            result = self._client.put(self._url(str(org_id)), data=kwargs)
        self._orgs = None

        return result.json()

    def delete(self, org_id):
        """Delete an organization or department.

        Args:
            org_id: The ID of the organization or department to delete

        Returns:
            Boolean indicating deletion success or failure
        """
        result = self._client.delete(self._url(str(org_id)))
        self._orgs = None

        return result.ok


class OrganizationValidation(Endpoint):
    """Query the Sectigo Cert Manager REST API for the validations of organizations.

    A CA validates an organization before it issues OV and EV certificates for it.
    """

    def __init__(self, client, api_version="v2"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v2"
        """
        super().__init__(client=client, endpoint="/organization", api_version=api_version)

    def _validation_url(self, org_id, *args):
        """Build a URL below the validations of an organization."""
        return self._version_url(self.api_version, org_id, "validations", *args)

    @classmethod
    def _to_params(cls, values, prefix=""):
        """Convert values to URL parameters, which is how the API documents them, even for changes.

        Args:
            values: The dictionary to convert, which can contain other ones
            prefix: What to add to the start of each name

        Returns:
            A flat dictionary, in which the name of a nested value is its path, such as "general.city"
        """
        params = {}
        for key, value in values.items():
            if isinstance(value, dict):
                params.update(cls._to_params(value, f"{prefix}{key}."))
            elif value is not None:
                params[f"{prefix}{key}"] = str(value).lower() if isinstance(value, bool) else value

        return params

    def list(self, org_id):
        """Return a list of the validations of an organization.

        Args:
            org_id: The ID of the organization to query

        Returns:
            A list of dictionaries representing the validations
        """
        return self._client.get(self._validation_url(org_id)).json()

    def get(self, org_id, validation_id):
        """Return the details of a validation.

        Args:
            org_id: The ID of the organization
            validation_id: The ID of the validation to query

        Returns:
            A dictionary representing the validation
        """
        return self._client.get(self._validation_url(org_id, validation_id)).json()

    def submit(self, org_id, validation_level, backend_id, details, alternative=None, overwrite_if_exists=None):  # noqa: PLR0913,PLR0917
        """Request a validation.

        Note: the API documents that all of this is part of the URL, so it might end up in the logs of a proxy.

        Args:
            org_id: The ID of the organization to validate
            validation_level: The level of validation, allowed values are "OV_SSL", "OV_SMIME", "EV_SSL", "QWAC_SSL",
                and "QWAC_PSD2_SSL"
            backend_id: The ID of the CA backend that will validate the organization
            details: A dictionary describing the organization, named as in the API. It has to contain *generalDetails*,
                which is a dictionary containing at least *legalName*, *address1*, and *country*. See
                https://scm.devx.sectigo.com/reference/submit-organization-validation
            alternative: Boolean on whether this is for the secondary set of validations
            overwrite_if_exists: Boolean on whether to replace a validation that already exists

        Returns:
            A dictionary containing the ID of the new validation
        """
        params = self._to_params({
            "validationLevel": validation_level, "backendId": backend_id, "alternative": alternative,
            "overwriteIfExists": overwrite_if_exists, "organizationDetails": details,
        })
        with self._explain_errors():
            result = self._client.post(self._validation_url(org_id, "submit"), params=params)

        return self._created_id(result)

    def resubmit(self, org_id, validation_id, details):
        """Reset a validation and request it again.

        Args:
            org_id: The ID of the organization
            validation_id: The ID of the validation to request again
            details: A dictionary describing the organization, which is the same as for *submit*

        Returns:
            A dictionary representing the validation
        """
        params = self._to_params({"organizationDetails": details})
        with self._explain_errors():
            result = self._client.put(self._validation_url(org_id, validation_id, "revalidate"), params=params)

        return result.json()

    def sync(self, org_id, validation_id):
        """Update a validation with the status and details that the CA has.

        Args:
            org_id: The ID of the organization
            validation_id: The ID of the validation to update

        Returns:
            A dictionary representing the validation
        """
        return self._client.post(self._validation_url(org_id, validation_id, "sync")).json()

    def delete(self, org_id, validation_id):
        """Reset and remove a validation.

        Args:
            org_id: The ID of the organization
            validation_id: The ID of the validation to remove

        Returns:
            Boolean indicating deletion success or failure
        """
        return self._client.delete(self._validation_url(org_id, validation_id)).ok

    def change_validator(self, org_id, validation_id, admin_id):
        """Change the admin who is responsible for a validation.

        Args:
            org_id: The ID of the organization
            validation_id: The ID of the validation to update
            admin_id: The ID of the admin

        Returns:
            Boolean indicating update success or failure
        """
        with self._explain_errors():
            result = self._client.put(
                self._validation_url(org_id, validation_id, "validator"), params={"adminId": admin_id}
            )

        return result.ok

    def create_assignment(  # noqa: PLR0913,PLR0917
        self, org_id, validation_level, backend_id, external_org_id, external_org_name, alternative=None,
        overwrite_if_exists=None,
    ):
        """Assign a validation that an external CA already did.

        Args:
            org_id: The ID of the organization
            validation_level: The level of validation, allowed values are "OV_SSL" and "EV_SSL"
            backend_id: The ID of the backend of the external CA
            external_org_id: The ID that the organization has at the external CA
            external_org_name: The name that the organization has at the external CA
            alternative: Boolean on whether this is for the secondary set of validations
            overwrite_if_exists: Boolean on whether to replace a validation that already exists

        Returns:
            Boolean indicating success or failure
        """
        params = self._to_params({
            "validationLevel": validation_level, "caBackendId": backend_id, "externalOrgId": external_org_id,
            "externalOrgName": external_org_name, "alternative": alternative,
            "overwriteIfExists": overwrite_if_exists,
        })
        with self._explain_errors():
            result = self._client.post(self._validation_url(org_id, "assignment"), params=params)

        return result.ok

    def update_assignment(self, org_id, validation_id, external_org_id, external_org_name):
        """Change which organization of an external CA is assigned to a validation.

        Args:
            org_id: The ID of the organization
            validation_id: The ID of the validation to update
            external_org_id: The ID that the organization has at the external CA
            external_org_name: The name that the organization has at the external CA

        Returns:
            Boolean indicating update success or failure
        """
        params = {"externalOrgId": external_org_id, "externalOrgName": external_org_name}
        with self._explain_errors():
            result = self._client.put(self._validation_url(org_id, "assignment", validation_id), params=params)

        return result.ok
