package system.authz

import rego.v1

# Restrict the HTTP interface to the single decision and readiness endpoint.
default allow := false

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "sentinel", "decision"]
}

allow if {
	input.method == "GET"
	input.path == ["health"]
}
