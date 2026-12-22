package sentinel

import rego.v1

reports := {manager: children |
	some manager in object.keys(data.managers)
	children := {child | some child, parent in data.managers; parent == manager}
}

visible(id) := graph.reachable(reports, {id})
