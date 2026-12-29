"""Compare the requests that this library sends with Sectigo's own definition of the API.

*sectigo_api.json* is a copy of the parts of that definition that matter here. *scripts/update_api_definition.py*
replaces it with the current one. If a test in this module fails after that, Sectigo changed something that affects this
library, and the message says what it is.
"""

import inspect
import io
import json
import os
from pathlib import Path
from unittest.mock import call
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from requests.adapters import HTTPAdapter
from urllib3 import HTTPResponse

import cert_manager
from cert_manager import (
    SMIME,
    SSL,
    ACMEAccount,
    Admin,
    Client,
    Domain,
    DomainControlValidation,
    Organization,
    OrganizationValidation,
    Person,
    Report,
    SSLAutoInstall,
    UniversalACMEAccount,
)
from cert_manager._endpoint import Endpoint

OPERATIONS = json.loads(Path(__file__).with_name("sectigo_api.json").read_text(encoding="utf-8"))["operations"]

# The type that JSON values are decoded to
TYPES = {"array": list, "boolean": bool, "integer": int, "object": dict, "string": str}

# What the API responds with if an empty list or dictionary is not enough
RESPONSES = {
    "GET /api/organization/v1": [{"id": 5, "name": "Example"}],
    "GET /api/smime/v3/customFields": [{"id": 4, "name": "Example", "mandatory": False}],
    "GET /api/smime/v3/types": [{"id": 3, "name": "Example", "terms": [365]}],
    "GET /api/ssl/v3/customFields": [{"id": 4, "name": "Example", "mandatory": False}],
    "GET /api/ssl/v3/types": [{"id": 3, "name": "Example", "terms": [199]}],
}


def example(schema):
    """Return a value that is valid for a schema, including every field that it documents."""
    if "enum" in schema:
        return schema["enum"][0]
    if schema["type"] == "object":
        return {name: example(field) for name, field in schema.get("properties", {}).items() if not is_old(field)}
    if schema["type"] == "array":
        return [example(schema["items"])]

    return {"boolean": True, "integer": schema.get("minimum", 1), "string": "x" * schema.get("minLength", 1)}[
        schema["type"]
    ]


def is_old(schema):
    """Return True if Sectigo says that a field should not be used any more."""
    return schema.get("deprecated", False)


def fields(name, *others):
    """Return an example of every field in the body of a request, except for those that are provided in another way.

    This is for the methods that pass on any field, so that a new one does not require a change to this module.
    """
    return {field: value for field, value in example(OPERATIONS[name]["body"]).items() if field not in others}


def option(name, field, value):
    """Return an example of the body of a request that has alternatives, which are selected by the value of a field."""
    options = OPERATIONS[name]["body"]["oneOf"]

    return example(next(option for option in options if option["properties"][field]["enum"] == [value]))


def details(name):
    """Return an example of the details of an organization, each of which is documented as a separate parameter."""
    result = {}
    for path, schema in OPERATIONS[name]["query"].items():
        parent, *parts, last = path.split(".") if "." in path else ("", path)
        if parent:
            target = result
            for part in parts:
                target = target.setdefault(part, {})
            target[last] = example(schema)

    return result


PAGE = {"filter": ["name=value"], "page": 0, "size": 200, "sort": "id,desc"}
POSITION = {"position": 0, "size": 200}
CUSTOM_FIELDS = [{"name": "Example", "value": "1"}]
CSR = "-----BEGIN CERTIFICATE REQUEST-----"
KEYGEN = "POST /api/ssl/v3/enroll-keygen"
ENROLL = {
    "cert_type_name": "Example", "term": 199, "org_id": 5, "subject_alt_names": ["a.example.com"],
    "external_requester": "fry@example.com", "custom_fields": CUSTOM_FIELDS, "comments": "CHG123",
    "dcv_mode": "EMAIL", "dcv_email": "admin@example.com",
    "auto_renew_details": {"state": "Scheduled", "daysBeforeExpiration": 30, "generatePrivateKey": False},
}
KEYGEN_ARGS = {**ENROLL, "common_name": "example.com", "algorithm": "RSA", "key_param": "2048"}
SUBMIT = "POST /api/organization/v2/{orgId}/validations/submit"
RESUBMIT = "PUT /api/organization/v2/{orgId}/validations/{validationId}/revalidate"
DETAILS = {"generalDetails": {"legalName": "Example", "address1": "Street 1", "country": "US"}}
REPORT = "POST /api/report/v2/stream"
PERSON = {
    "first_name": "Philip", "middle_name": "J.", "last_name": "Fry", "email": "fry@example.com",
    "validation_type": "STANDARD", "org_id": 5, "phone": "555-0100", "common_name": "Philip J. Fry",
    "secondary_emails": ["philip@example.com"], "eppn": "fry@example.com", "upn": "fry@example.com",
}


def inventory(path, cert_id, types):
    """Return the samples for the methods that SSL and SMIME share. Only the start of the path is different."""
    cert, location = f"{path}/{{{cert_id}}}", f"{path}/{{{types}}}/location"

    return {
        "import_certs": {f"POST {path}/import": call([example(OPERATIONS[f"POST {path}/import"]["body"]["items"])])},
        "delete": {f"DELETE {cert}": call(12)},
        "delete_many": {f"POST {path}/delete": call([12, 13])},
        "exempt_from_deletion": {f"PUT {path}/{{id}}/deletion-exemption": call(12)},
        "remove_deletion_exemption": {f"DELETE {path}/{{id}}/deletion-exemption": call(12)},
        "list_locations": {f"GET {location}": call(12)},
        "get_location": {f"GET {location}/{{locationId}}": call(12, 34)},
        "create_location": {f"POST {location}": call(12, {"host": "a.example.com"})},
        "update_location": {f"PUT {location}/{{locationId}}": call(12, 34, {"host": "a.example.com"})},
        "delete_location": {f"DELETE {location}/{{locationId}}": call(12, 34)},
    }


def report(report_type):
    """Return the samples for a method that returns a type of report, with each of its filters."""
    filters = option(REPORT, "type", report_type)
    del filters["type"]

    return {REPORT: call(**filters)}


# For every method, the operations that it is for, and arguments with which it uses them. If there is more than one set
# of arguments, the first only has those that are required. The others have to include every argument that the method
# has, because test_fields finds out from them which fields of the API it does not support.
SAMPLES = {
    ACMEAccount: {
        "all": {"GET /api/acme/v2/account": call(5)},
        "find": {
            "GET /api/acme/v2/account": call(
                5, name="a", acme_server="https://acme.example.com", cert_validation_type="OV", **POSITION
            ),
        },
        "get": {"GET /api/acme/v2/account/{id}": call(12)},
        "create": {
            "POST /api/acme/v2/account": [
                call("a", "https://acme.example.com", 5),
                call("a", "https://acme.example.com", 5, cert_validation_type="OV", validation_id="34"),
            ],
        },
        "update": {"PUT /api/acme/v2/account/{id}": call(12, "b")},
        "delete": {"DELETE /api/acme/v2/account/{id}": call(12)},
        "list_clients": {
            "GET /api/acme/v2/account/{id}/client": [
                call(12),
                call(
                    12, contacts="a@example.com", user_agent="certbot", ip_address="192.0.2.1", status=["valid"],
                    last_activity_within_prev_days=30, **POSITION,
                ),
            ],
        },
        "deactivate_client": {"PUT /api/acme/v2/account/{id}/client/{clientId}": call(12, "0a1b-2c3d")},
        "list_domains": {
            "GET /api/acme/v2/account/{id}/domain": [
                call(12),
                call(
                    12, name=r"example\.com", expires_within_next_days=30, sticky_expires_within_next_days=-1,
                    **POSITION,
                ),
            ],
        },
        "add_domains": {
            "POST /api/acme/v2/account/{id}/domain": call(
                12, ["example.com", {"name": "example.org", "validationId": "34"}]
            ),
        },
        "remove_domains": {
            "DELETE /api/acme/v2/account/{id}/domain": call(
                12, ["example.com", {"name": "example.org", "validationId": "34"}]
            ),
        },
        "list_servers": {"GET /api/acme/v2/server": [call(), call(**PAGE)]},
    },
    UniversalACMEAccount: {
        "all": {"GET /api/acme/v1/pca/account": call(5)},
        "find": {
            "GET /api/acme/v1/pca/account": call(5, name="a", acme_server="https://acme.example.com", **POSITION),
        },
        "get": {"GET /api/acme/v1/pca/account/{id}": call(12)},
        "create": {"POST /api/acme/v1/pca/account": call("a", "https://acme.example.com", 5, "Example")},
        "update": {"PUT /api/acme/v1/pca/account/{id}": call(12, "b")},
        "delete": {"DELETE /api/acme/v1/pca/account/{id}": call(12)},
        "list_clients": {
            "GET /api/acme/v1/pca/account/{id}/client": [
                call(12),
                call(
                    12, user_agent="certbot", ip_address="192.0.2.1", status=["valid"],
                    last_activity_within_prev_days=30, **POSITION,
                ),
            ],
        },
        "deactivate_client": {"PUT /api/acme/v1/pca/account/{id}/client/{clientId}": call(12, "0a1b-2c3d")},
    },
    Admin: {
        "all": {"GET /api/admin/v2": call(force=True)},
        "find": {"GET /api/admin/v2": call(**PAGE)},
        "get": {"GET /api/admin/v2/{id}": call(12)},
        "create": {
            "POST /api/admin/v2": call(
                "fry", "fry@example.com", "Philip", "Fry", "secret", fields("POST /api/admin/v2")["credentials"],
                **fields("POST /api/admin/v2", "login", "email", "forename", "surname", "password", "credentials"),
            ),
        },
        "update": {"PUT /api/admin/v2/{id}": call(12, **fields("PUT /api/admin/v2/{id}"))},
        "delete": {"DELETE /api/admin/v2/{id}": [call(12), call(12, replacing_requester_id=13)]},
        "get_idps": {"GET /api/admin/v1/idp": call()},
        "get_roles": {"GET /api/admin/v1/roles": [call(), call(for_edit=True)]},
        "get_privileges": {"GET /api/admin/v1/privileges": call(["RAO_SSL", "DRAO_SSL"])},
        "get_password_state": {"GET /api/admin/v1/password": call()},
        "change_password": {"POST /api/admin/v1/changepassword": [call("n3w"), call("n3w", current_password="0ld")]},
        "send_email_confirmation": {"POST /api/admin/v1/{id}/send-email-confirmation": call(12)},
        "confirm_email": {"POST /api/admin/v1/{id}/confirm-email": call(12, "012345")},
        "unlink_from_template": {"PUT /api/admin/v1/{id}/unlink": call(12)},
    },
    DomainControlValidation: {
        "search": {"GET /api/dcv/v3/validation": call(filter=["dcvStatus=EXPIRED"], page=0, size=200)},
        "get_validation_status": {"POST /api/dcv/v3/validation/status": call("example.com")},
        "start_validation_cname": {"POST /api/dcv/v3/validation/start/domain/cname": call("example.com")},
        "submit_validation_cname": {"POST /api/dcv/v3/validation/submit/domain/cname": call("example.com")},
        "start_validation_http": {"POST /api/dcv/v3/validation/start/domain/http": call("example.com")},
        "submit_validation_http": {"POST /api/dcv/v3/validation/submit/domain/http": call("example.com")},
        "start_validation_https": {"POST /api/dcv/v3/validation/start/domain/https": call("example.com")},
        "submit_validation_https": {"POST /api/dcv/v3/validation/submit/domain/https": call("example.com")},
        "start_validation_email": {"POST /api/dcv/v3/validation/start/domain/email": call("example.com")},
        "submit_validation_email": {
            "POST /api/dcv/v3/validation/submit/domain/email": call("example.com", "admin@example.com"),
        },
        "submit_validation_email_bulk": {
            "POST /api/dcv/v3/validation/submit-bulk/domain/email": call(
                ["a.example.com", "b.example.com"], "admin@example.com"
            ),
        },
        "submit_validation_txt": {
            "POST /api/dcv/v3/validation/submit/domain/txt": [
                call("example.com"),
                call("example.com", dns_agent_uuid="0a1b-2c3d", dns_provider_name="cloudflare"),
            ],
        },
        "submit_validation_persistent_txt": {
            "POST /api/dcv/v3/validation/submit/domain/persistent-txt": call("example.com"),
        },
        "submit_validation_persistent_txt_bulk": {
            "POST /api/dcv/v3/validation/submit-bulk/domain/persistent-txt": call(["example.com", "example.org"]),
        },
        "clear_validation": {"POST /api/dcv/v3/validation/clear": call("example.com")},
        "delete_validation": {"POST /api/dcv/v3/validation/delete": call("example.com")},
        "sync_validation": {
            "POST /api/dcv/v3/validation/sync": [call("example.com"), call("example.com", force=True)],
        },
    },
    Domain: {
        "all": {"GET /api/domain/v2": call()},
        "find": {"GET /api/domain/v2": call(orgId=5, **PAGE)},
        "count": {"GET /api/domain/v2": call(orgId=5, filter="status=ACTIVE")},
        "get": {"GET /api/domain/v2/{id}": call(12)},
        "create": {
            "POST /api/domain/v2": [
                call("example.com", 5, ["SSL"]),
                call("example.com", 5, ["SSL"], **fields("POST /api/domain/v2", "name")),
            ],
        },
        "delete": {"DELETE /api/domain/v2/{id}": call(12)},
        "activate": {"PUT /api/domain/v2/{id}/activate": call(12)},
        "suspend": {"PUT /api/domain/v2/{id}/suspend": call(12)},
        "update_monitoring": {
            "PUT /api/domain/v2/{id}/monitoring": [
                call(12, False), call(12, True, bucket_id=34, include_subdomains=False),
            ],
        },
        "delegate": {
            "POST /api/domain/v2/{id}/delegation": [
                call(12, 5, ["SSL"]),
                call(12, 5, ["SSL"], **fields("POST /api/domain/v2/{id}/delegation", "orgId", "certTypes")),
            ],
        },
        "delegate_many": {
            "POST /api/domain/v2/delegation": [
                call([12], 5, ["SSL"]),
                call(
                    [12, 13], 5, ["SSL"],
                    **fields("POST /api/domain/v2/delegation", "domainIds", "orgId", "certTypes"),
                ),
            ],
        },
        "remove_delegation": {"DELETE /api/domain/v2/{id}/delegation": call(12, 5, ["SSL"])},
        "approve_delegation": {"POST /api/domain/v2/{id}/delegation/approve": call(12, 5)},
        "reject_delegation": {"POST /api/domain/v2/{id}/delegation/reject": call(12, 5)},
    },
    Organization: {
        "all": {"GET /api/organization/v1": call(force=True)},
        # This only searches what *all* returned
        "find": {None: call("Example")},
        "find_by_role": {"GET /api/organization/v1/managed-by/{role}": call("RAO_SSL")},
        "find_by_cert_type": {"GET /api/organization/v1/report-type/{report-type}": call("SSL")},
        "get": {"GET /api/organization/v1/{id}": call(5)},
        "create": {
            "POST /api/organization/v1": [
                call("Example", "Street 1", "US", {"allowKeyRecoveryByMasterAdmins": True}),
                call(
                    "Example", "Street 1", "US", fields("POST /api/organization/v1")["clientCertificate"],
                    **fields("POST /api/organization/v1", "name", "address1", "country", "clientCertificate"),
                ),
            ],
        },
        "update": {"PUT /api/organization/v1/{id}": call(5, **fields("PUT /api/organization/v1/{id}"))},
        "delete": {"DELETE /api/organization/v1/{id}": call(5)},
    },
    OrganizationValidation: {
        "list": {"GET /api/organization/v2/{orgId}/validations": call(5)},
        "get": {"GET /api/organization/v2/{orgId}/validations/{validationId}": call(5, 12)},
        "submit": {
            SUBMIT: [
                call(5, "OV_SSL", 1, DETAILS),
                call(5, "OV_SSL", 1, details(SUBMIT), alternative=False, overwrite_if_exists=True),
            ],
        },
        "resubmit": {RESUBMIT: [call(5, 12, DETAILS), call(5, 12, details(RESUBMIT))]},
        "sync": {"POST /api/organization/v2/{orgId}/validations/{validationId}/sync": call(5, 12)},
        "delete": {"DELETE /api/organization/v2/{orgId}/validations/{validationId}": call(5, 12)},
        "change_validator": {"PUT /api/organization/v2/{orgId}/validations/{validationId}/validator": call(5, 12, 34)},
        "create_assignment": {
            "POST /api/organization/v2/{orgId}/validations/assignment": [
                call(5, "OV_SSL", 1, "A-1", "Example"),
                call(5, "OV_SSL", 1, "A-1", "Example", alternative=False, overwrite_if_exists=True),
            ],
        },
        "update_assignment": {
            "PUT /api/organization/v2/{orgId}/validations/assignment/{validationId}": call(5, 12, "A-1", "Example"),
        },
    },
    Person: {
        "list": {"GET /api/person/v3": call(**PAGE)},
        "find": {"GET /api/person/v3/id/byEmail/{email}": call("fry@example.com")},
        "get": {"GET /api/person/v3/{id}": call(12)},
        "create": {
            "POST /api/person/v3": [
                call(first_name="Philip", last_name="Fry", email="fry@example.com"), call(**PERSON),
            ],
        },
        "update": {
            "PUT /api/person/v3/{id}": [
                call(person_id=12, common_name="Philip J. Fry", email="fry@example.com"), call(person_id=12, **PERSON),
            ],
        },
        "delete": {"DELETE /api/person/v3/{id}": call(person_id=12)},
        "import_key": {
            "POST /api/person/v3/{personId}/import-key": [
                call(12, b"\x30\x82"), call(12, b"\x30\x82", password="secret", custom_fields=CUSTOM_FIELDS),
            ],
        },
        "list_invitation_endpoints": {"GET /api/person/v2/{id}/invitation/endpoint": call(12)},
        "list_invitation_accounts": {
            "GET /api/person/v2/{id}/invitation/endpoint/{endpointId}/account": call(12, 34),
        },
        "send_invitation": {"POST /api/person/v2/{id}/invitation/send": [call(12), call(12, account_id=56)]},
    },
    Report: {
        "get": {
            REPORT: [
                call("ADMINS"),
                call("ACTIVITY_LOG", dates={"type": "RANGE", "from": "2026-01-01", "to": "2026-01-31"}),
            ],
        },
        "download": {REPORT: call("ACTIVITY_LOG", os.devnull, dates={"type": "LAST", "days": 30})},
        "get_ssl_certs": report("SSL_CERTS"),
        "get_client_certs": report("CLIENT_CERTS"),
        "get_device_certs": report("DEVICE_CERTS"),
        "get_code_signing_certs": report("CS_CERTS"),
        "get_mark_certs": report("MARK_CERTS"),
        "get_deleted_certs": report("DELETED_CERTIFICATES"),
        "get_domains": report("DOMAINS"),
        "get_admins": report("ADMINS"),
        "get_activity": report("ACTIVITY_LOG"),
        "get_notifications": report("NOTIFICATION_ACTIVITY_LOG"),
        "get_private_key_activity": report("PK_CONTROLLER_ACTIVITY_LOG"),
    },
    SMIME: {
        "types": {"GET /api/smime/v3/types": None},
        "custom_fields": {"GET /api/smime/v3/customFields": None},
        "list": {"GET /api/smime/v3": call(email="fry@example.com", **PAGE)},
        "list_by_email": {"GET /api/smime/v3/byPersonEmail/{email}": call(email="fry@example.com")},
        "list_by_person": {"GET /api/smime/v3/byPersonId/{pid}": call(12)},
        "get": {"GET /api/smime/v3/{id}": [call(12), call(12, includes="usage")]},
        "update": {"PUT /api/smime/v3/{id}": call(12, **fields("PUT /api/smime/v3/{id}"))},
        "enroll": {
            "POST /api/smime/v3/enroll": [
                call(
                    cert_type_name="Example", csr=CSR, term=365, org_id=5, email="fry@example.com",
                    first_name="Philip", last_name="Fry",
                ),
                call(
                    cert_type_name="Example", csr=CSR, term=365, org_id=5, email="fry@example.com", phone="555-0100",
                    secondary_emails=["philip@example.com"], first_name="Philip", middle_name="J.", last_name="Fry",
                    common_name="Philip J. Fry", eppn="fry@example.com", upn="fry@example.com",
                    custom_fields=CUSTOM_FIELDS, comments="CHG123",
                ),
            ],
        },
        "collect": {"GET /api/smime/v2/collect/{id}": [call(12), call(12, "pem")]},
        "collect_by_backend_id": {
            "GET /api/smime/v2/collect/order/{backendCertId}": [call("1234"), call("1234", "pem")],
        },
        "get_p12": {"POST /api/smime/v3/keystore/{id}": [call(12), call(12, "secret", "AES256-SHA256")]},
        # Sectigo does not document this for any version
        "replace": None,
        "renew": {
            "POST /api/smime/v2/renew/order/{backendCertId}": call(order_num="1234"),
            "POST /api/smime/v2/renew/serial/{serialNumber}": call(serial_num="00AB"),
        },
        "revoke": {"POST /api/smime/v3/revoke/{id}": [call(12, "Leaked"), call(12, "Leaked", reason_code="1")]},
        "revoke_by_backend_id": {
            "POST /api/smime/v2/revoke/order/{backendCertId}": [
                call("1234", "Leaked"), call("1234", "Leaked", reason_code="1"),
            ],
        },
        "revoke_by_serial": {
            "POST /api/smime/v3/revoke/serial/{serialNumber}": [
                call("00AB", "Leaked"), call("00AB", "Leaked", reason_code="1"),
            ],
        },
        "revoke_by_email": {
            "POST /api/smime/v3/revoke": [
                call("fry@example.com", "Leaked"), call("fry@example.com", "Leaked", reason_code="1"),
            ],
        },
        "mark_revoked": {
            "POST /api/smime/v3/revoke/manual": [
                call(12), call(12, "00AB", "CN=Example", "2026-01-31T12:00:00.000Z", "1"),
            ],
        },
        **inventory("/api/smime/v2", "id", "certId"),
    },
    SSL: {
        "types": {"GET /api/ssl/v3/types": None},
        "custom_fields": {"GET /api/ssl/v3/customFields": None},
        "list": {"GET /api/ssl/v3": call(**PAGE)},
        "count": {"GET /api/ssl/v3": call(filter="status=Issued")},
        "get": {"GET /api/ssl/v3/{sslId}": [call(12), call(12, includes="usage")]},
        "update": {"PUT /api/ssl/v3": call(12, **fields("PUT /api/ssl/v3", "sslId"))},
        "enroll": {
            "POST /api/ssl/v3/enroll": [
                call(cert_type_name="Example", csr=CSR, term=199, org_id=5), call(csr=CSR, **ENROLL),
            ],
        },
        "enroll_with_keygen": {
            KEYGEN: [
                call(cert_type_name="Example", term=199, org_id=5, common_name="example.com"),
                call(**KEYGEN_ARGS, passphrase="longsecret"),
                call(
                    **KEYGEN_ARGS, key_generation_method="AZURE_KEY_VAULT", reuse_key=False, exportable_key=True,
                    hsm_only=False,
                    azure_key_vault=option(KEYGEN, "keyGenerationMethod", "AZURE_KEY_VAULT")["azureKeyVault"],
                ),
                call(
                    **KEYGEN_ARGS, key_generation_method="SOG_AUTO_INSTALL",
                    sog_auto_install=option(KEYGEN, "keyGenerationMethod", "SOG_AUTO_INSTALL")["sogAutoInstall"],
                ),
            ],
        },
        "get_keystore_link": {
            "POST /api/ssl/v3/keystore/{sslId}/{formatType}": [call(12, "key"), call(12, "p12aes", "secret")],
        },
        "collect": {"GET /api/ssl/v3/collect/{sslId}": call(12, "pem")},
        "replace": {
            "POST /api/ssl/v3/replace/{sslId}": [
                call(cert_id=12, csr=CSR, reason="New key"),
                call(
                    cert_id=12, csr=CSR, reason="New key", common_name="example.com",
                    subject_alt_names=["a.example.com"], dcv_mode="EMAIL", dcv_email="admin@example.com",
                ),
            ],
        },
        "renew": {
            "POST /api/ssl/v3/renewById/{sslId}": [
                call(12), call(12, csr=CSR, dcv_mode="EMAIL", dcv_email="admin@example.com"),
            ],
        },
        "renew_by_renew_id": {
            "POST /api/ssl/v3/renew/{renewId}": [
                call("Ab1-"), call("Ab1-", csr=CSR, dcv_mode="EMAIL", dcv_email="admin@example.com"),
            ],
        },
        "mark_renewed": {
            "POST /api/ssl/v3/renew/manual/{id}": [call(12), call(12, new_cert_id=13, order_number=1234)],
        },
        "get_renewal_history": {"GET /api/ssl/v3/{sslId}/renew-tree-history": call(12)},
        "get_dcv": {"GET /api/ssl/v3/{sslId}/dcv": call(12)},
        "recheck_dcv": {"POST /api/ssl/v3/{sslId}/dcv/recheck": call(12)},
        "approve": {"POST /api/ssl/v3/approve/{id}": call(12, "CHG123")},
        "decline": {"POST /api/ssl/v3/decline/{id}": call(12, "CHG123")},
        "revoke": {"POST /api/ssl/v3/revoke/{id}": [call(12, "Leaked"), call(12, "Leaked", reason_code="1")]},
        "revoke_by_serial": {
            "POST /api/ssl/v3/revoke/serial/{serialNumber}": [
                call("00AB", "Leaked"), call("00AB", "Leaked", reason_code="1"),
            ],
        },
        "mark_revoked": {
            "POST /api/ssl/v3/revoke/manual": [
                call(12), call(12, "00AB", "CN=Example", "2026-01-31T12:00:00.000Z", "1"),
            ],
        },
        **inventory("/api/ssl/v3", "sslId", "sslId"),
    },
    SSLAutoInstall: {
        "get": {"GET /api/ssl/v3/{sslId}/auto-install/sog": call(12)},
        "install": {"POST /api/ssl/v3/{sslId}/auto-install/sog/install": call(12)},
        "install_item": {"POST /api/ssl/v3/{sslId}/auto-install/sog/items/{itemId}/install": call(12, 34)},
        "retry_item": {"POST /api/ssl/v3/{sslId}/auto-install/sog/items/{itemId}/retry": call(12, 34)},
        "retry_keystore": {"POST /api/ssl/v3/{sslId}/auto-install/sog/keystore-retry": call(12)},
        "restart_endpoint": {
            "POST /api/ssl/v3/{sslId}/auto-install/sog/endpoints/{endpointId}/restart": call(12, 56),
        },
        "add_items": {
            "POST /api/ssl/v3/{sslId}/auto-install/sog/items": call(12, [{"nodeId": 78, "newPort": 443}]),
        },
        "update_port": {"PATCH /api/ssl/v3/{sslId}/auto-install/sog/items/{itemId}": call(12, 34, 8443)},
        "delete_item": {"DELETE /api/ssl/v3/{sslId}/auto-install/sog/items/{itemId}": call(12, 34)},
        "delete_endpoint_items": {
            "DELETE /api/ssl/v3/{sslId}/auto-install/sog/endpoints/{endpointId}/items": call(12, 56),
        },
        "update_schedule": {
            "PATCH /api/ssl/v3/{sslId}/auto-install/sog/schedule": [
                call(12, auto_restart=False),
                call(
                    12, schedule=fields("PATCH /api/ssl/v3/{sslId}/auto-install/sog/schedule")["schedule"],
                    auto_restart=True,
                ),
            ],
        },
    },
}

# The operations that no method uses, and why
NOT_SUPPORTED = {
    "POST /api/dcv/v3/validation/start/domain/txt": "The documentation says that it does nothing",
}

# The fields that no method can send, and why
NOT_SENT = {
    # These describe a delegation, but only the organization and types are needed to find the one to remove
    "DELETE /api/domain/v2/{id}/delegation": {"domainCertificateRequestPrivileges", "status"},
    # The documentation does not say what this is for, or how it differs from "domain"
    "POST /api/dcv/v3/validation/start/domain/email": {"domains"},
    # Sectigo sets these
    "POST /api/person/v3": {"created", "createdBy", "id", "modified", "modifiedBy"},
    "PUT /api/person/v3/{id}": {"created", "createdBy", "id", "modified", "modifiedBy"},
}


class DocumentedAPI(HTTPAdapter):
    """Act as the API: refuse a request that is not documented, and otherwise send the response that is documented."""

    def __init__(self):
        """Initialize the class."""
        super().__init__()

        # The operation of each request, and the fields that it contained
        self.requests = []

    def send(self, request, timeout=None, **kwargs):
        """Respond to a request instead of sending it."""
        url = urlsplit(request.url)
        name = find_operation(request.method, url.path)
        operation = OPERATIONS[name]
        body = json.loads(request.body) if request.body else None
        query = parse_qs(url.query, keep_blank_values=True)

        errors = [*request_errors(name, operation, query, body), *header_errors(operation, request.headers)]
        if not timeout:
            errors.append("it has no timeout")
        assert not errors, f"{name}: {'; '.join(errors)}"
        self.requests.append((name, {*query, *paths(body)}))

        return self.build_response(request, respond(name, operation["response"]))


def find_operation(method, path):
    """Return the name of the operation that a request is for."""
    names = [name for name in OPERATIONS if name.split(" ")[0] == method and is_match(name, path)]
    assert names, f"{method} {path} is not documented"

    # A path such as "/api/ssl/v3/types" also matches "/api/ssl/v3/{sslId}"
    return min(names, key=lambda name: name.count("{"))


def is_match(name, path):
    """Return True if a path belongs to an operation."""
    parts, values = name.split(" ")[1].split("/"), path.split("/")
    if len(parts) != len(values):
        return False
    for part, value in zip(parts, values, strict=True):
        if part.startswith("{"):
            schema = OPERATIONS[name].get("path", {}).get(part[1:-1], {"type": "string"})
            if list(errors(from_text([unquote(value)], schema), schema, part)):
                return False
        elif part != value:
            return False

    return True


def from_text(values, schema):
    """Convert the text of a URL parameter to the type that it is documented as, if that is possible."""
    if schema["type"] == "array":
        return [from_text([value], schema["items"]) for value in values]
    if len(values) > 1:
        return values
    if schema["type"] == "integer" and values[0].removeprefix("-").isdigit():
        return int(values[0])
    if schema["type"] == "boolean":
        return {"true": True, "false": False}.get(values[0], values[0])

    return values[0]


def request_errors(name, operation, query, body):
    """Yield everything about a request that is not as documented."""
    if operation.get("deprecated"):
        yield "it is deprecated"
        return
    if name != newest(name):
        yield f"{newest(name)} is newer"

    parameters = operation.get("query", {})
    yield from (f"parameter {name} is unknown" for name in query.keys() - parameters.keys())
    for parameter, schema in parameters.items():
        if parameter in query:
            yield from errors(from_text(query[parameter], schema), schema, parameter)
        elif schema.get("required"):
            yield f"parameter {parameter} is missing"

    if "body" in operation:
        yield from errors(body, operation["body"], "the body")
    elif body is not None:
        yield "it should not have a body"


def header_errors(operation, headers):
    """Yield everything about the headers of a request that is not as documented."""
    for name in operation.get("header", {}):
        if name not in headers:
            yield f"header {name} is missing"

    # A server can refuse to send a type that a request does not accept
    content = operation.get("response", {}).get("content")
    if content and content not in headers["Accept"]:
        yield f"it accepts {headers['Accept']} instead of {content}"


def errors(value, schema, name):
    """Yield everything about a value that does not match its schema."""
    if "oneOf" in schema:
        yield from min((list(errors(value, option, name)) for option in schema["oneOf"]), key=len)
        return
    if type(value) is not TYPES[schema["type"]]:
        yield f"{name} is {value!r} instead of type {schema['type']}"
        return

    if "enum" in schema and value not in schema["enum"]:
        yield f"{name} is {value!r} instead of one of {schema['enum']}"
    size = value if schema["type"] in {"boolean", "integer"} else len(value)
    if size < max(schema.get(limit, size) for limit in ("minimum", "minLength", "minItems")):
        yield f"{name} is too small"
    if size > min(schema.get(limit, size) for limit in ("maximum", "maxLength", "maxItems")):
        yield f"{name} is too large"

    if schema["type"] == "array":
        for item in value:
            yield from errors(item, schema["items"], name)
    # An object without any fields can have whatever the user wants
    if schema["type"] == "object" and "properties" in schema:
        yield from (f"{name} is missing {field}" for field in schema.get("required", []) if field not in value)
        for field, item in value.items():
            if field in schema["properties"]:
                yield from errors(item, schema["properties"][field], field)
            else:
                yield f"{name} has the unknown field {field}"


def paths(value, path=""):
    """Yield the path of every field that a value contains, such as "domains.name"."""
    if isinstance(value, list):
        for item in value:
            yield from paths(item, path)
    elif isinstance(value, dict):
        for name, item in value.items():
            yield f"{path}{name}"
            yield from paths(item, f"{path}{name}.")


def documented_fields(schema, path=""):
    """Yield the path and schema of every field that a schema has, except for those that should not be used any more."""
    for part in [*schema.get("oneOf", []), *([schema["items"]] if "items" in schema else [])]:
        yield from documented_fields(part, path)
    for name, field in schema.get("properties", {}).items():
        if not is_old(field):
            yield f"{path}{name}", field
            yield from documented_fields(field, f"{path}{name}.")


def version(name):
    """Return the version of the API that an operation belongs to, and what identifies it in every version."""
    method, path = name.split(" ")
    _, _, service, number, *parts = path.split("/")

    return int(number[1:]), (method, service, *("{}" if part.startswith("{") else part for part in parts))


def newest(name):
    """Return the name of the newest version of an operation that is not deprecated."""
    names = [other for other in OPERATIONS if version(other)[1] == version(name)[1]]

    return max((other for other in names if not OPERATIONS[other].get("deprecated")), key=version, default=None)


def respond(name, response):
    """Return the documented response of an operation, with as little content as possible."""
    headers = {}
    if "Location" in response.get("headers", []):
        headers["Location"] = "https://certs.example.com/api/example/123"
    if "X-Total-Count" in response.get("headers", []):
        headers["X-Total-Count"] = "0"

    body = b""
    if "content" in response:
        headers["Content-Type"] = response["content"]
        default = {"array": [], "object": {}, "any": {}}.get(response["type"])
        body = b"example" if default is None else json.dumps(RESPONSES.get(name, default)).encode()

    return HTTPResponse(io.BytesIO(body), headers, response["status"], preload_content=False)


def public_methods(cls):
    """Return the name of everything that a class has in addition to its base class, except for its constants."""
    return {
        name for name, value in inspect.getmembers(cls)
        if not name.startswith("_") and (inspect.isroutine(value) or isinstance(value, property))
        and not hasattr(Endpoint, name)
    }


def run(cls, name, sample):
    """Use a method and return the requests that were sent for it, not including those of the constructor."""
    api = DocumentedAPI()
    client = Client(base_url="https://certs.example.com/api", login_uri="Example", username="fry", password="0ld")
    client.session.mount("https://", api)
    endpoint = cls(client=client)
    api.requests.clear()

    if sample is None:
        getattr(endpoint, name)
    else:
        result = getattr(endpoint, name)(*sample.args, **sample.kwargs)
        if inspect.isgenerator(result):
            list(result)

    return api.requests


ALL_SAMPLES = [
    pytest.param(cls, method, operation, sample, id=f"{cls.__name__}.{method}")
    for cls, methods in SAMPLES.items()
    for method, operations in methods.items() if operations is not None
    for operation, samples in operations.items()
    for sample in (samples if isinstance(samples, list) else [samples])
]


@pytest.mark.parametrize(("cls", "method", "operation", "sample"), ALL_SAMPLES)
def test_requests(cls, method, operation, sample):
    """Only send documented requests, and use the intended operation for the last one."""
    requests = run(cls, method, sample)

    assert [name for name, _ in requests][-1:] == ([] if operation is None else [operation])


def test_every_method():
    """Have a sample for each method, because one without a sample is not compared with the definition."""
    exported = {getattr(cert_manager, name) for name in cert_manager.__all__}
    classes = {cls for cls in exported if issubclass(cls, Endpoint)}

    assert classes == SAMPLES.keys()
    for cls, methods in SAMPLES.items():
        assert public_methods(cls) == methods.keys(), cls.__name__


def test_every_operation():
    """Have a method for each operation, unless there is a reason not to."""
    used = {name for methods in SAMPLES.values() for operations in methods.values() for name in operations or {}}
    documented = {newest(name) for name in OPERATIONS} - {None}

    assert documented - used - NOT_SUPPORTED.keys() == set(), "No method uses these operations"
    assert NOT_SUPPORTED.keys() - (documented - used) == set(), "These can be removed from NOT_SUPPORTED"


def test_fields():
    """Be able to send each field, unless there is a reason not to."""
    sent = {}
    for cls, method, _, sample in (param.values for param in ALL_SAMPLES):
        for name, names in run(cls, method, sample):
            sent.setdefault(name, set()).update(names)

    messages = []
    for name, names in sorted(sent.items()):
        operation = OPERATIONS[name]
        documented = {field for field, schema in operation.get("query", {}).items() if not is_old(schema)}
        documented.update(field for field, _ in documented_fields(operation.get("body", {})))
        expected = NOT_SENT.get(name, set())
        missing = documented - names
        messages.extend(f"{name}: no sample has {field}" for field in sorted(missing - expected))
        messages.extend(f"{name}: {field} can be removed from NOT_SENT" for field in sorted(expected - missing))

    assert not messages, "\n".join(messages)


@pytest.mark.parametrize(("cls", "constant", "field", "keyword"), [
    (ACMEAccount, "MAX_PAGE_SIZE", "size", "maximum"),
    (UniversalACMEAccount, "MAX_PAGE_SIZE", "size", "maximum"),
    (Domain, "MAX_DELEGATE", "domainIds", "maxItems"),
    (SMIME, "ENCRYPTION_TYPES", "encryptionType", "enum"),
    (SMIME, "MAX_DELETE", "ids", "maxItems"),
    (SMIME, "MAX_MESSAGE_LEN", "reason", "maxLength"),
    (SMIME, "REASON_CODES", "reasonCode", "enum"),
    (SSL, "DCV_MODES", "dcvMode", "enum"),
    (SSL, "KEYSTORE_FORMATS", "formatType", "enum"),
    (SSL, "MAX_DELETE", "ids", "maxItems"),
    (SSL, "MAX_MESSAGE_LEN", "reason", "maxLength"),
    (SSL, "REASON_CODES", "reasonCode", "enum"),
])
def test_constants(cls, constant, field, keyword):
    """Have the values and limits that are documented, because the library refuses all others."""
    value = getattr(cls, constant)
    if keyword == "enum":
        value = sorted(value)

    documented = {}
    for name in {name for operations in SAMPLES[cls].values() for name in operations or {}} - {None}:
        operation = OPERATIONS[name]
        parameters = [*operation.get("path", {}).items(), *operation.get("query", {}).items()]
        for path, schema in [*parameters, *documented_fields(operation.get("body", {}))]:
            if path == field and keyword in schema:
                documented[name] = schema[keyword]
    messages = [f"{name}: {field} has {other}" for name, other in sorted(documented.items()) if other != value]

    assert documented, f"No operation has {field}"
    assert not messages, "\n".join([f"{cls.__name__}.{constant} has {value}", *messages])


def test_reports():
    """Have every type of report, and all of its filters."""
    documented = {}
    for schema in OPERATIONS[REPORT]["body"]["oneOf"]:
        filters = {name for name, field in schema["properties"].items() if not is_old(field)}
        documented[example(schema["properties"]["type"])] = sorted(filters - {"dates", "type"})
    messages = [
        f"{name}: documented with {documented.get(name)}, but Report.FILTERS has {Report.FILTERS.get(name)}"
        for name in sorted(documented.keys() | Report.FILTERS.keys())
        if name not in documented or name not in Report.FILTERS or documented[name] != sorted(Report.FILTERS[name])
    ]

    assert not messages, "\n".join(messages)
