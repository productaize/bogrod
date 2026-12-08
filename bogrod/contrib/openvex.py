import json


class OpenVexStatements:
    """
    A utility class for parsing OpenVEX statements and converting them into the CycloneDX VEX format.
    """

    def __init__(self, path):
        """
        Initialize the parser with a path to an OpenVEX JSON file.

        Args:
            path (str): File system path to the OpenVEX JSON document.
        """
        self.path = path
        self.vuln = {}
        self.statements = []

    def read(self):
        """
        Load and parse the OpenVEX JSON file from disk.

        Extracts the list of statements and builds a lookup dictionary
        mapping vulnerability names (e.g., CVE IDs) to their respective
        statement objects.
        """
        with open(self.path, 'rb') as f:
            self.data = json.load(f)
        self.statements = self.data['statements']
        for stmt in self.statements:
            vuln_id = stmt['vulnerability']['name']
            self.vuln[vuln_id] = stmt

    def get_by_vuln(self, vuln_id):
        """
        Retrieve a specific vulnerability statement by its ID.

        Args:
            vuln_id (str): The vulnerability identifier (e.g., CVE-2023-1234).

        Returns:
            dict or None: The OpenVEX statement dictionary if found, otherwise None.
        """
        return self.vuln.get(vuln_id)

    def match_product(self, vuln_id, product_id):
        """
        Check whether a specific product ID is listed in a vulnerability statement.

        Args:
            vuln_id (str): The vulnerability identifier to look up.
            product_id (str): The product identifier to search for.

        Returns:
            bool: True if the product ID is found in the statement's product list, False otherwise.
        """
        stmt = self.get_by_vuln(vuln_id) or {}
        match = any(product_id in stmt_prod_id for stmt_prod_id in stmt.get('products', []))
        return match

    def as_cyclonedx_vex(self, vuln_id):
        """
        Convert an OpenVEX statement into a CycloneDX VEX format dictionary.

        Translates OpenVEX status codes, justifications, and metadata into
        their corresponding CycloneDX VEX fields.

        Args:
            vuln_id (str): The vulnerability identifier to convert.

        Returns:
            dict: A dictionary formatted according to CycloneDX VEX schema standards.
                  Includes keys like 'state', 'detail', 'justification', 'response',
                  'firstIssued', 'lastUpdated', and 'sources'.
        """
        # OpenVEX status -> CycloneDX analysis state
        STATUS_MAP = {
            "not_affected": "not_affected",
            "affected": "exploitable",
            "fixed": "resolved",
            "under_investigation": "in_triage",
        }
        # OpenVEX justification -> CycloneDX analysis justification
        JUSTIFICATION_MAP = {
            "component_not_present": "requires_dependency",
            "vulnerable_code_not_present": "code_not_present",
            "vulnerable_code_not_in_execute_path": "code_not_reachable",
            "vulnerable_code_cannot_be_controlled_by_adversary": "protected_at_runtime",
            "inline_mitigations_already_exist": "protected_by_mitigating_control",
        }
        stmt = self.get_by_vuln(vuln_id)
        vex = {}
        # -- status => state
        vex['state'] = STATUS_MAP.get(stmt['status'], 'in_triage')
        # -- impact_stmt|status_notes|action_stmt => detail
        detail_parts = []
        if stmt.get("impact_stmt"):
            detail_parts.append(stmt["impact_stmt"])
        if stmt.get("status_notes"):
            detail_parts.append(stmt["status_notes"])
        if vex['state'] == "exploitable" and stmt.get("action_stmt"):
            detail_parts.append(f"Action: {stmt['action_stmt']}")
        if detail_parts:
            vex['detail'] = " ".join(detail_parts)
        # justification => justification
        justification = stmt.get("justification")
        if vex['state'] == "not_affected" and justification:
            vex['justification'] = JUSTIFICATION_MAP.get(justification, 'protected_by_mitigating_control')
        # response
        if vex['state'] == "resolved":
            vex["response"] = ["update"]
        elif vex['state'] == "exploitable":
            vex["response"] = ["can_not_fix"] if not stmt.get("action_statement") else ['update']
        # timestamps
        first_issued = self.data.get("timestamp")
        last_updated = stmt.get("action_statement_timestamp") or stmt.get("last_updated")
        if first_issued:
            vex["firstIssued"] = first_issued
        if last_updated:
            vex["lastUpdated"] = last_updated
        vex['sources'] = [self.path]
        return vex
