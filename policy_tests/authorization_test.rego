package sentinel_test

import data.sentinel.decision
import rego.v1

request(id) := {"subject": {"employee_id": id}, "action": "documents.retrieve", "resource": {"type": "knowledge_base"}}

test_unknown if {
	result := decision with input as request("unknown")
	result == {"allow": false}
}

test_other_actions if {
	result := decision with input as object.union(request("E012"), {"action": "documents.write"})
	not result.allow
}

test_wrong_resource if {
	result := decision with input as object.union(request("E003"), {"resource": {"type": "other"}})
	not result.allow
}

test_manager if {
	result := decision with input as request("E001")
	result.visible_employees == ["E001", "E002", "E003", "E004", "E011"]
}

test_employee_cannot_claim_role if {
	result := decision with input as object.union(request("E003"), {"department": "executive"})
	result.visible_employees == ["E003"]
	result.allowed_classifications == ["engineering_confidential", "public"]
}

test_executive if {
	result := decision with input as request("E012")
	count(result.visible_employees) == 12
	"confidential" in result.allowed_classifications
}

test_finance if {
	result := decision with input as request("E010")
	result.allowed_classifications == ["finance_confidential", "public"]
}

test_no_management_api if {
	allowed := data.system.authz.allow with input as {"method": "PUT", "path": ["v1", "data", "roles"]}
	not allowed
}
