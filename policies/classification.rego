package sentinel

import rego.v1

classes(department) := {label |
	some label, permitted in data.permissions
	department in permitted
}
