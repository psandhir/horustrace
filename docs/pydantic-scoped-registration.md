# P0-A2c2: Bounded local symbol and registration resolution

For colliding direct Pydantic constructor aliases, resolve exact function
definitions and simple callable aliases inside the same straight-line function
body after the constructor. Only explicit tool/tool_plain registrations with
a known local callable and optional literal approval are recovered. No target
code runs. Unsupported expressions, rebinding, duplicate names, control flow,
and arbitrary calls terminate analysis of the prefix.

Tool metadata records its exact definition line, registration source and
lexical owner. The module-level repository function indexes must not overwrite
nested function evidence or guess transitive effects by bare name.
Transitive effects remain explicitly unresolved until scoped helper analysis.

This slice does not implement general Python name resolution, cross-module
factory resolution, conditional registrations or scoped MCP toolsets. Existing
legacy joins and frozen accuracy gates remain unchanged.
