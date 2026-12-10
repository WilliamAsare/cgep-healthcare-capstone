# METADATA
# title: EventBridge pattern matcher (test helper)
# description: >
#   Implements the subset of EventBridge content filtering used in
#   detections/data.json (value lists, nested objects, and prefix
#   matching), so detection rules can be unit-tested against sample
#   CloudTrail events. Rego has no recursion, so nesting is unrolled to
#   the three levels the rules use.
package compliance.lib.eventbridge

import rego.v1

value_matches(cond, ev) if {
	not is_object(cond)
	not is_array(ev)
	cond == ev
}

value_matches(cond, ev) if {
	not is_object(cond)
	is_array(ev)
	cond in ev
}

value_matches(cond, ev) if {
	is_object(cond)
	is_string(ev)
	startswith(ev, cond.prefix)
}

leaf_matches(conds, ev) if {
	is_array(conds)
	some cond in conds
	value_matches(cond, ev)
}

matches(pattern, event) if {
	every k, v in pattern {
		field1(v, object.get(event, k, null))
	}
}

field1(v, ev) if leaf_matches(v, ev)

field1(v, ev) if {
	is_object(v)
	is_object(ev)
	every k, v2 in v {
		field2(v2, object.get(ev, k, null))
	}
}

field2(v, ev) if leaf_matches(v, ev)

field2(v, ev) if {
	is_object(v)
	is_object(ev)
	every k, v3 in v {
		leaf_matches(v3, object.get(ev, k, null))
	}
}
