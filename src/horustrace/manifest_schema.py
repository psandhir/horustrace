"""Version 1 manifest schema, including the documented legacy field aliases."""
from __future__ import annotations

from pathlib import PurePosixPath

# Shapes are types, tuples of types, nested mappings, or single-item list schemas.
STRINGS = (str, list)
IDENTITY = dict.fromkeys(
    ('name', 'service_account', 'principal', 'provider', 'resource_scope', 'credential_source'), str
) | dict.fromkeys(('roles', 'permissions', 'oauth_scopes', 'scopes'), STRINGS)
RESOURCE = dict.fromkeys(('kind', 'selector', 'path', 'resource', 'classification'), str) | {'access': STRINGS}
DATA = dict.fromkeys(('name', 'source', 'classification', 'capability', 'selector', 'path', 'resource'), str)
INPUT = dict.fromkeys(('name', 'source', 'trust', 'kind'), str)
NETWORK = dict.fromkeys(('target', 'destination', 'host', 'direction'), str) | {'restricted': bool}
AUTHORITY_SCOPE = dict.fromkeys(
    (
        'capabilities',
        'identities',
        'resources',
        'destinations',
        'iam_roles',
        'permissions',
        'oauth_scopes',
        'mcp_servers',
        'skills',
    ),
    STRINGS,
)
MCP_TOOL_CONTRACT = {'server': str, 'allow': STRINGS, 'deny': STRINGS}
AUTHORITY_CONTRACT = {
    'allow': AUTHORITY_SCOPE,
    'deny': AUTHORITY_SCOPE,
    'require_approval_for': STRINGS,
    'mcp_tools': [MCP_TOOL_CONTRACT],
}
POLICY = dict.fromkeys(
    (
        'required',
        'required_capabilities',
        'deny',
        'denied_capabilities',
        'required_skills',
        'allowed_skills',
        'denied_skills',
        'allowed_resources',
        'resources',
        'allowed_destinations',
        'destinations',
        'require_approval_for',
    ),
    STRINGS,
) | {'max_privileged_capabilities': int, 'authority': AUTHORITY_CONTRACT}
TOOL = dict.fromkeys(('name', 'kind', 'identity'), str) | dict.fromkeys(
    ('capabilities', 'capability', 'destinations', 'destination'), STRINGS
) | dict.fromkeys(('approval', 'human_approval', 'guardrails'), bool) | {'resources': [(str, RESOURCE)]}
DEPLOYMENT = {'workload_id': str, 'name': str}
MCP = dict.fromkeys(('name', 'transport', 'url', 'command', 'identity'), str) | dict.fromkeys(
    ('authenticated', 'approval', 'guardrails'), bool
) | {'args': [str], 'allowed_tools': STRINGS, 'denied_tools': STRINGS}
SOURCE_SELECTOR = {'path': str, 'line': int, 'column': int, 'canonical_agent_id': str}
RELATIONSHIP = {'kind': str, 'target': str, 'source': SOURCE_SELECTOR}
TOOL_POLICY = {'allow': [str], 'deny': [str]}
AGENT = {'name': str, 'data': [(str, DATA)], 'inputs': [(str, INPUT)],
         'identities': [(str, IDENTITY)], 'network': [(str, NETWORK)], 'tools': [TOOL],
         'mcp_servers': [MCP], 'policy': POLICY, 'permissions': POLICY,
         'deployment': DEPLOYMENT,
         'source': SOURCE_SELECTOR, 'relationships': [RELATIONSHIP], 'tool_policy': TOOL_POLICY}
REPOSITORY_SOURCE = {'path': str, 'line': int, 'column': int}
IAM_FIELDS = {
    'provider': str, 'roles': [str], 'permissions': [str], 'oauth_scopes': [str],
    'resource_scope': str, 'credential_source': str,
}
REPOSITORY_COMPONENT = {
    'kind': str, 'name': str, 'source': REPOSITORY_SOURCE, 'iam': IAM_FIELDS,
}
MCP_ENDPOINT = {'name': str, 'source': REPOSITORY_SOURCE}
MCP_LINK = {'kind': str, 'from': MCP_ENDPOINT, 'to': MCP_ENDPOINT,
            'source': REPOSITORY_SOURCE}
ADG_ENDPOINT = {'kind': str, 'name': str, 'source': REPOSITORY_SOURCE}
ADG_ATTRIBUTES = {
    'basis': str, 'access': [str], 'via_kind': str, 'via': str,
    'authority_verified': bool, 'deployment_verified': bool,
    'agent_binding': str, 'destination_key': str, 'resource_key': str,
}
ADG_EDGE = {
    'kind': str, 'from': ADG_ENDPOINT, 'to': ADG_ENDPOINT,
    'source': REPOSITORY_SOURCE, 'attributes': ADG_ATTRIBUTES,
}
REPOSITORY_INVENTORY = {
    'components': [REPOSITORY_COMPONENT], 'mcp_links': [MCP_LINK], 'adg_edges': [ADG_EDGE],
}
SCHEMA = {'version': int, 'agents': [AGENT], 'agent': AGENT, 'identities': [IDENTITY],
          'repository_inventory': REPOSITORY_INVENTORY}


def validate(raw, fail, field='document', shape=SCHEMA):
    if isinstance(shape, dict):
        if not isinstance(raw, dict):
            fail(field, 'must be a mapping')
        for key, value in raw.items():
            child = str(key) if field == 'document' else f'{field}.{key}'
            if key not in shape:
                fail(child, 'is an unknown field')
            validate(value, fail, child, shape[key])
    elif isinstance(shape, list):
        if not isinstance(raw, list):
            fail(field, 'must be a list')
        for index, value in enumerate(raw):
            validate(value, fail, f'{field}[{index}]', shape[0])
    elif isinstance(shape, tuple) and any(isinstance(s, dict) for s in shape):
        if isinstance(raw, str):
            return
        validate(raw, fail, field, next(s for s in shape if isinstance(s, dict)))
    elif shape == STRINGS:
        if not isinstance(raw, str) and not (
            isinstance(raw, list) and all(isinstance(v, str) for v in raw)
        ):
            fail(field, 'must be a string or list of strings')
    elif type(raw) is not shape:
        fail(field, f'must be {shape.__name__}')
    if field.endswith('.source') and isinstance(shape, dict):
        if 'path' not in raw or 'line' not in raw:
            fail(field, 'requires path and line')
        path = raw['path']
        if (
            not path or PurePosixPath(path).is_absolute()
            or '\\' in path or ':' in path or '\x00' in path
            or any(part in {'', '.', '..'} for part in path.split('/'))
        ):
            fail(f'{field}.path', 'must be a normalized repository-relative POSIX path')
        for key in ('line', 'column'):
            if key in raw and raw[key] < 1:
                fail(f'{field}.{key}', 'must be positive')
        if 'canonical_agent_id' in raw and not raw['canonical_agent_id'].strip():
            fail(f'{field}.canonical_agent_id', 'must not be blank')
    if shape is REPOSITORY_INVENTORY and not raw:
        fail(field, 'requires components, mcp_links or adg_edges')
    if shape is REPOSITORY_COMPONENT and raw.get('kind') not in {
        'global_identity', 'unbound_tool', 'unbound_skill', 'unbound_mcp_server',
        'unresolved_mcp_reference', 'mcp_provider', 'mcp_export_declaration',
    }:
        fail(f'{field}.kind', 'must be a supported repository component kind')
    if shape is REPOSITORY_COMPONENT or shape is MCP_ENDPOINT or shape is ADG_ENDPOINT:
        if not raw.get('name', '').strip():
            fail(f'{field}.name', 'requires a nonblank name')
        if 'source' not in raw:
            fail(f'{field}.source', 'requires a source selector')
    if shape is REPOSITORY_COMPONENT and 'iam' in raw and raw['kind'] != 'global_identity':
        fail(f'{field}.iam', 'is only supported for a global identity')
    if shape is IAM_FIELDS or shape is ADG_ATTRIBUTES:
        if not raw:
            fail(field, 'must contain at least one explicit field')
        for key, value in raw.items():
            if isinstance(value, str) and not value.strip():
                fail(f'{field}.{key}', 'must not be blank')
            if isinstance(value, list) and (
                any(not item.strip() for item in value) or len(value) != len(set(value))
            ):
                fail(f'{field}.{key}', 'must contain unique nonblank strings')
    if shape is ADG_ENDPOINT and not raw.get('kind', '').strip():
        fail(f'{field}.kind', 'requires a nonblank ADG node kind')
    if shape is ADG_EDGE:
        if not raw.get('kind', '').strip():
            fail(f'{field}.kind', 'requires a nonblank ADG edge kind')
        for endpoint in ('from', 'to'):
            if endpoint not in raw:
                fail(f'{field}.{endpoint}', 'requires a typed source-qualified endpoint')
    if shape is MCP_LINK:
        if raw.get('kind') not in {'client_provider', 'provider_export', 'agent_call'}:
            fail(f'{field}.kind', 'must be a supported MCP link kind')
        for endpoint in ('from', 'to'):
            if endpoint not in raw:
                fail(f'{field}.{endpoint}', 'requires a source-qualified endpoint')
    if shape is RELATIONSHIP:
        if raw.get('kind') not in {'tool', 'mcp_server', 'skill', 'skill_catalogue', 'delegation'}:
            fail(f'{field}.kind', 'must be a supported effective-authority relationship kind')
        if not raw.get('target', '').strip():
            fail(f'{field}.target', 'requires a nonblank target name')
        if 'source' in raw and raw['kind'] != 'delegation':
            fail(f'{field}.source', 'is only supported for a delegation target')
    if shape is TOOL_POLICY:
        if not raw:
            fail(field, 'requires allow or deny')
        for mode, values in raw.items():
            if any(not value.strip() for value in values):
                fail(f'{field}.{mode}', 'must contain nonblank exact tool names')
            if len(values) != len(set(values)):
                fail(f'{field}.{mode}', 'must not contain duplicate tool names')
    if field.endswith('.trust') and raw not in {'trusted', 'untrusted'}:
        fail(field, 'must be trusted or untrusted')
    if field.endswith('.direction') and raw not in {'inbound', 'outbound'}:
        fail(field, 'must be inbound or outbound')
    if field == 'version' and raw != 1:
        fail(field, 'must be supported schema version 1')
    if field.endswith('max_privileged_capabilities') and raw < 0:
        fail(field, 'must be nonnegative')
    if isinstance(raw, dict) and 'agent' in raw and 'agents' in raw:
        fail(field, 'cannot contain both agent and agents')
