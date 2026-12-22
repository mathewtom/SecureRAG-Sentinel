package sentinel

import rego.v1

default decision := {"allow": false}

decision := {
	"allow": true,
	"employee_id": id,
	"role": data.roles[id],
	"visible_employees": sort(visible(id)),
	"allowed_classifications": sort(classes(department)),
} if {
	input.action == "documents.retrieve"
	input.resource.type == "knowledge_base"
	id := input.subject.employee_id
	is_string(id)
	id in object.keys(data.managers)
	department := data.departments[id]
	"public" in classes(department)
}
