# P0-A2c1: Scoped registration witnesses

For colliding Pydantic source aliases, the inventory now records exact
registration and tool-definition coordinates when both can be resolved in
the same straight-line lexical body. A unique single constructor with no
recorded branch condition is required. Explicit registrations must name a
unique local function; decorators are resolved using their actual AST node.

Multiple constructor phases, rebindings, nonlocal/global declarations,
ambiguous functions, branches and unsupported receiver forms remain unresolved.
The index is deliberately conservative, including declining cases where
nested definitions shadow a binding. These are source witnesses only;
they do not assert runtime execution or promote tool/MCP authority. Legacy
repository enrichment still requires scoped migration before such promotion.

Cross-method instance resolution, closure/import resolution, factory
instantiation identity and phase-specific effective authority are subsequent
work, not claims of this slice.
