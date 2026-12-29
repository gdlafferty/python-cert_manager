"""Update the copy of Sectigo's API definition that the tests compare this library with.

Run this from the root of the repository, and then the test that uses the copy:

    python scripts/update_api_definition.py
    pytest tests/test_api_definition.py

A new operation, a newer version of one, or a changed field makes that test fail if it affects this library.
"""

import json
from pathlib import Path

import requests

SOURCE = "https://admin.enterprise.sectigo.com/api/v3/api-docs"
TARGET = Path(__file__).parents[1] / "tests" / "sectigo_api.json"

# The parts of the API that this library supports, which are the first part of the path
SERVICES = ("acme", "admin", "dcv", "domain", "organization", "person", "report", "smime", "ssl")

LIMITS = ("minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems")
# These are in the definition where there is no limit
NO_LIMIT = (0, 2**31 - 1)


def combine(first, second):
    """Combine two schemas that apply to the same value."""
    result = {**first, **second}
    if "enum" in first and "enum" in second:
        # Accept both sets of values if they contradict each other
        result["enum"] = [value for value in first["enum"] if value in second["enum"]] or first["enum"] + second["enum"]
    if "required" in first and "required" in second:
        result["required"] = first["required"] + second["required"]
    if "properties" in first and "properties" in second:
        result["properties"] = dict(first["properties"])
        for name, schema in second["properties"].items():
            result["properties"][name] = combine(first["properties"].get(name, {}), schema)

    return result


class Definition:
    """Reduce an OpenAPI document to what a request can be checked against.

    This leaves out all text, resolves references, and combines the parts of each schema.
    """

    def __init__(self, document):
        """Initialize the class.

        Args:
            document: The decoded OpenAPI document
        """
        self.document = document

    def resolve(self, node):
        """Replace a reference with its target, and apply anything that is next to it."""
        while "$ref" in node:
            target = self.document
            for part in node["$ref"].removeprefix("#/").split("/"):
                target = target[part]
            node = combine(target, {key: value for key, value in node.items() if key != "$ref"})

        return node

    def flatten(self, node):
        """Combine all parts of a schema."""
        node = self.resolve(node)
        for part in node.get("allOf", []):
            node = combine(node, {key: value for key, value in self.flatten(part).items() if key != "allOf"})

        return node

    def options(self, options):
        """Reduce the alternatives for a schema. The value that selects each of them is documented separately."""
        for option in options:
            node = self.flatten(option)
            selector = node.get("discriminator", {})
            values = [value for value, target in selector.get("mapping", {}).items() if target == option.get("$ref")]
            if values:
                node = combine(node, {"properties": {selector["propertyName"]: {"enum": values}}})
            yield self.schema(node)

    def schema(self, node):
        """Reduce a schema."""
        node = self.flatten(node)
        if "oneOf" in node:
            return {"oneOf": list(self.options(node["oneOf"]))}

        result = {"type": node.get("type", "any")}
        if result["type"] == "string" and "minimum" in node:
            # The definition has some numbers as a string, which cannot have a minimum
            result["type"] = "integer"
        if node.get("deprecated"):
            result["deprecated"] = True
        if "enum" in node:
            result["enum"] = sorted(set(node["enum"]))
        result.update({key: node[key] for key in LIMITS if node.get(key, 0) not in NO_LIMIT})
        if "items" in node:
            result["items"] = self.schema(node["items"])
        if "properties" in node:
            result["properties"] = {name: self.schema(value) for name, value in sorted(node["properties"].items())}
        if node.get("required"):
            result["required"] = sorted(set(node["required"]))

        return result

    def parameters(self, operation):
        """Reduce the parameters of an operation, and group them by where they belong in a request."""
        result = {}
        for parameter in map(self.resolve, operation.get("parameters", [])):
            schema = self.schema(parameter.get("schema", {}))
            if parameter.get("required") and parameter["in"] != "path":
                schema["required"] = True
            if parameter.get("deprecated"):
                schema["deprecated"] = True
            result.setdefault(parameter["in"], {})[parameter["name"]] = schema

        return result

    def response(self, operation):
        """Reduce the response to a request that succeeds."""
        status = min(status for status in operation["responses"] if status.startswith("2"))
        response = self.resolve(operation["responses"][status])
        result = {"status": int(status)}
        for content_type, content in response.get("content", {}).items():
            result.update(content=content_type, type=self.resolve(content.get("schema", {})).get("type", "any"))
        if response.get("headers"):
            result["headers"] = sorted(response["headers"])

        return result

    def operation(self, operation):
        """Reduce an operation. Only the name matters if it is deprecated, because it should not be used."""
        if operation.get("deprecated"):
            return {"deprecated": True}

        result = self.parameters(operation)
        body = self.resolve(operation.get("requestBody", {})).get("content", {}).get("application/json")
        if body:
            result["body"] = self.schema(body["schema"])
        result["response"] = self.response(operation)

        return result

    def operations(self):
        """Reduce every operation of the services that this library supports."""
        return {
            f"{method.upper()} {path}": self.operation(operation)
            for path, methods in sorted(self.document["paths"].items())
            for method, operation in sorted(methods.items())
            if path.split("/")[2] in SERVICES
        }


def main():
    """Download the definition and replace the copy."""
    response = requests.get(SOURCE, timeout=60)
    response.raise_for_status()
    document = response.json()

    version = document["info"]["version"]
    operations = Definition(document).operations()
    copy = {"source": SOURCE, "version": version, "operations": operations}
    TARGET.write_text(json.dumps(copy, indent=4) + "\n", encoding="utf-8")
    print(f"{TARGET}: {len(operations)} operations from version {version}")


if __name__ == "__main__":
    main()
